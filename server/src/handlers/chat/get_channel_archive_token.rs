//! `blue.catbird.chat.getChannelArchiveToken` (Spec §7.2 / Dec 28 §5.1).
//!
//! Mints a short-lived (300 s) low-S ES256 channel-membership JWT signed by the
//! channel's canonical `sequencerDid` using its `#mls-receipt-N` key
//! (`typ = "catbird-channel-archive-token+jwt"`), relaying S2S per `D1`
//! (`blue.catbird.mlsDS.getGroupChannelArchiveToken`) when the conversation is
//! sequenced by a remote DS so the Archive Indexer trusts only `sequencerDid`.

use std::sync::Arc;

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use petrel_core::Did;

use crate::{
    atproto_conv::{chrono_to_canonical_datetime, wire_json_bytes},
    blue_catbird::chat::get_channel_archive_token::Output as ChannelArchiveTokenOutput,
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::archive_token::{
            authorize_channel_archive_token_for_admission, ArchiveTokenAuthError,
        },
        validation::{CanonicalHttpMethod, CanonicalUuidV4, MAX_SAFE_INTEGER},
    },
    federation::receipt::I13ReceiptSigner,
    storage::DbPool,
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

const ENDPOINT: ChatEndpoint = ChatEndpoint::GetChannelArchiveToken;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    match get_channel_archive_token(&pool, &runtime, &headers, query.as_deref()).await {
        Ok(response) => response,
        Err(failure) => failure.into_response(),
    }
}

async fn get_channel_archive_token(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Response, ChatFailure> {
    context::require_cutover(runtime, ENDPOINT)?;
    let parsed = parse_query(query)?;
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let (admission, subject) = context::admit_unsigned_read_for_subject(
        pool,
        runtime,
        ENDPOINT,
        method,
        headers,
        &parsed.actor_device_id,
    )
    .await?;

    if let Ok(device_id) = uuid::Uuid::parse_str(&parsed.actor_device_id) {
        use crate::federation::group_relay::{
            try_relay_group_channel_archive_token, GroupRelayError,
        };
        match try_relay_group_channel_archive_token(
            pool,
            &subject,
            device_id,
            parsed.conversation_id,
            parsed.generation,
            parsed.archive_indexer_did.as_deref(),
        )
        .await
        {
            Ok(Some(bytes)) => return Ok(context::json_ok(bytes)),
            Ok(None) => {}
            Err(GroupRelayError::Rejected(code)) => {
                return Err(protocol_failure_with_status(code));
            }
            Err(GroupRelayError::RateLimited { retry_after_secs }) => {
                return Err(ChatFailure::rate_limited(
                    ENDPOINT,
                    std::num::NonZeroU64::new(retry_after_secs.max(1))
                        .unwrap_or(std::num::NonZeroU64::MIN),
                ));
            }
            Err(GroupRelayError::Internal(_)) => return Err(ChatFailure::storage(ENDPOINT)),
            Err(GroupRelayError::Unavailable(_)) => {
                return Err(ChatFailure::protocol(
                    ENDPOINT,
                    ChatProtocolErrorCode::FederationRelayUnavailable,
                ));
            }
        }
    }

    let grant = authorize_channel_archive_token_for_admission(
        pool,
        admission,
        parsed.conversation_id,
        parsed.generation,
    )
    .await
    .map_err(facade_failure)?;

    let audience = parsed
        .archive_indexer_did
        .as_deref()
        .unwrap_or_else(|| runtime.archive_indexer_did());
    mint_token_response(runtime.i13_receipt_signer(), &grant, audience)
}

/// Answer a `getChannelArchiveToken` read relayed over S2S `D1` by a remote
/// member's home DS. Signs exclusively with this sequencer's `#mls-receipt-N` key.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_federated_read(
    pool: &DbPool,
    signer: Option<&I13ReceiptSigner>,
    default_archive_indexer_did: &str,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: uuid::Uuid,
    conversation_id: uuid::Uuid,
    generation: i64,
    archive_indexer_did: Option<&str>,
) -> Result<Response, ChatFailure> {
    if let Some(did) = archive_indexer_did {
        validate_archive_indexer_did(did)?;
    }
    let admission =
        context::admit_federated_read(pool, ENDPOINT, principal, &actor_device_id.to_string())
            .await?;
    let grant =
        authorize_channel_archive_token_for_admission(pool, admission, conversation_id, generation)
            .await
            .map_err(facade_failure)?;
    let audience = archive_indexer_did.unwrap_or(default_archive_indexer_did);
    mint_token_response(signer, &grant, audience)
}

fn mint_token_response(
    signer: Option<&I13ReceiptSigner>,
    grant: &crate::chat_protocol::repository::archive_token::AuthorizedArchiveTokenGrant,
    audience: &str,
) -> Result<Response, ChatFailure> {
    let signer = signer.ok_or_else(|| {
        tracing::error!(
            "getChannelArchiveToken refused: sequencer #mls-receipt-N signer not configured"
        );
        ChatFailure::invariant(ENDPOINT)
    })?;
    let now = crate::sim_hooks::current_utc();
    let minted = signer
        .sign_channel_archive_token(
            grant.conversation_id,
            grant.generation,
            &grant.member_did,
            grant.actor_device_id,
            audience,
            now,
        )
        .map_err(|_| ChatFailure::invariant(ENDPOINT))?;

    let sequencer_did =
        Did::parse(&minted.sequencer_did).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let audience_did =
        Did::parse(&minted.audience).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let expires_at = chrono_to_canonical_datetime(minted.expires_at);
    let output = ChannelArchiveTokenOutput::new(
        minted.token,
        sequencer_did,
        minted.kid,
        audience_did,
        expires_at,
    );
    let bytes = wire_json_bytes(&output).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    Ok(context::json_ok(bytes))
}

fn protocol_failure_with_status(code: ChatProtocolErrorCode) -> ChatFailure {
    let failure = ChatFailure::protocol(ENDPOINT, code);
    match code {
        ChatProtocolErrorCode::ConversationNotFound => failure.with_status(StatusCode::NOT_FOUND),
        ChatProtocolErrorCode::NotMember
        | ChatProtocolErrorCode::AccessOutsideMembershipInterval
        | ChatProtocolErrorCode::NotEntitled => failure.with_status(StatusCode::FORBIDDEN),
        _ => failure,
    }
}

fn facade_failure(error: ArchiveTokenAuthError) -> ChatFailure {
    match error {
        ArchiveTokenAuthError::ConversationNotFound => {
            protocol_failure_with_status(ChatProtocolErrorCode::ConversationNotFound)
        }
        ArchiveTokenAuthError::UnsupportedConversationKind => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::UnsupportedConversationKind)
        }
        ArchiveTokenAuthError::NotMember => {
            protocol_failure_with_status(ChatProtocolErrorCode::NotMember)
        }
        ArchiveTokenAuthError::AccessOutsideMembershipInterval => {
            protocol_failure_with_status(ChatProtocolErrorCode::AccessOutsideMembershipInterval)
        }
        ArchiveTokenAuthError::InvalidRequest => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
        }
        ArchiveTokenAuthError::DeviceRevoked => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::DeviceRevoked)
        }
        ArchiveTokenAuthError::Storage => ChatFailure::storage(ENDPOINT),
        ArchiveTokenAuthError::Invariant => ChatFailure::invariant(ENDPOINT),
    }
}

struct ParsedQuery {
    actor_device_id: String,
    conversation_id: uuid::Uuid,
    generation: i64,
    archive_indexer_did: Option<String>,
}

fn validate_archive_indexer_did(value: &str) -> Result<(), ChatFailure> {
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    if value.is_empty()
        || value.len() > 261
        || value.contains('#')
        || !value.is_ascii()
        || !(value.starts_with("did:web:") || value.starts_with("did:plc:"))
    {
        return Err(invalid());
    }
    Did::parse(value).map_err(|_| invalid())?;
    Ok(())
}

fn parse_query(query: Option<&str>) -> Result<ParsedQuery, ChatFailure> {
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut actor_device_id = None;
    let mut conversation_id = None;
    let mut generation = None;
    let mut archive_indexer_did = None;

    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (raw_key, raw_value) = pair.split_once('=').ok_or_else(invalid)?;
        let key = percent_decode(raw_key).ok_or_else(invalid)?;
        let value = percent_decode(raw_value).ok_or_else(invalid)?;
        match key.as_str() {
            "actorDeviceId" if actor_device_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                actor_device_id = Some(canonical.as_str().to_owned());
            }
            "conversationId" if conversation_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                let uuid = uuid::Uuid::parse_str(canonical.as_str()).map_err(|_| invalid())?;
                conversation_id = Some(uuid);
            }
            "generation" if generation.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(invalid)?;
                generation = Some(n);
            }
            "archiveIndexerDid" if archive_indexer_did.is_none() => {
                validate_archive_indexer_did(&value)?;
                archive_indexer_did = Some(value);
            }
            _ => return Err(invalid()),
        }
    }

    Ok(ParsedQuery {
        actor_device_id: actor_device_id.ok_or_else(invalid)?,
        conversation_id: conversation_id.ok_or_else(invalid)?,
        generation: generation.ok_or_else(invalid)?,
        archive_indexer_did,
    })
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hi = (bytes[index + 1] as char).to_digit(16)?;
                let lo = (bytes[index + 2] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                index += 3;
            }
            byte if byte.is_ascii() => {
                out.push(byte);
                index += 1;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}
