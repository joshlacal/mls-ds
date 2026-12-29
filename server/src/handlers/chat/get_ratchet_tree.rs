//! `blue.catbird.chat.getRatchetTree` (Spec §6.2 / §6.3).
//!
//! Returns immutable raw TLS-serialized RFC 9420 `RatchetTree` bytes
//! (`Content-Type: application/octet-stream`) indexed by
//! `(conversationId, generation, epoch, treeHash)`, relaying S2S per `D1`
//! (`blue.catbird.mlsDS.getGroupRatchetTree`) when the conversation is
//! sequenced by a remote DS.

use std::sync::Arc;

use axum::{
    extract::{RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::ratchet_tree::{
            parse_tree_hash_param, read_ratchet_tree_for_admission, RatchetTreeReadError,
        },
        validation::{CanonicalHttpMethod, CanonicalUuidV4, MAX_SAFE_INTEGER},
    },
    storage::DbPool,
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

const ENDPOINT: ChatEndpoint = ChatEndpoint::GetRatchetTree;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    match get_ratchet_tree(&pool, &runtime, &headers, query.as_deref()).await {
        Ok(response) => response,
        Err(failure) => failure.into_response(),
    }
}

async fn get_ratchet_tree(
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
        use crate::federation::group_relay::{try_relay_group_ratchet_tree, GroupRelayError};
        match try_relay_group_ratchet_tree(
            pool,
            &subject,
            device_id,
            parsed.conversation_id,
            parsed.generation,
            parsed.epoch,
            &parsed.tree_hash,
        )
        .await
        {
            Ok(Some(bytes)) => return Ok(octet_stream_ok(bytes)),
            Ok(None) => {}
            Err(GroupRelayError::Rejected(code)) => {
                return Err(ChatFailure::protocol(ENDPOINT, code));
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

    let bytes = read_ratchet_tree_for_admission(
        pool,
        admission,
        parsed.conversation_id,
        parsed.generation,
        parsed.epoch,
        parsed.tree_hash,
    )
    .await
    .map_err(facade_failure)?;
    Ok(octet_stream_ok(bytes))
}

/// Answer a `getRatchetTree` read relayed over S2S `D1` by the member's home DS.
pub(crate) async fn execute_federated_read(
    pool: &DbPool,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: uuid::Uuid,
    conversation_id: uuid::Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: [u8; 32],
) -> Result<Response, ChatFailure> {
    let admission =
        context::admit_federated_read(pool, ENDPOINT, principal, &actor_device_id.to_string())
            .await?;
    let bytes = read_ratchet_tree_for_admission(
        pool,
        admission,
        conversation_id,
        generation,
        epoch,
        tree_hash,
    )
    .await
    .map_err(facade_failure)?;
    Ok(octet_stream_ok(bytes))
}

fn octet_stream_ok(bytes: Vec<u8>) -> Response {
    let mut response = (StatusCode::OK, bytes).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, immutable, max-age=86400"),
    );
    response
}

fn facade_failure(error: RatchetTreeReadError) -> ChatFailure {
    match error {
        RatchetTreeReadError::ConversationNotFound => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::ConversationNotFound)
        }
        RatchetTreeReadError::RatchetTreeNotFound => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::RatchetTreeNotFound)
        }
        RatchetTreeReadError::RatchetTreeExpired => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::RatchetTreeExpired)
        }
        RatchetTreeReadError::NotEntitled => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::NotEntitled)
        }
        RatchetTreeReadError::AccessOutsideMembershipInterval => ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::AccessOutsideMembershipInterval,
        ),
        RatchetTreeReadError::DeviceRevoked => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::DeviceRevoked)
        }
        RatchetTreeReadError::Storage => ChatFailure::storage(ENDPOINT),
        RatchetTreeReadError::Invariant => ChatFailure::invariant(ENDPOINT),
    }
}

struct ParsedQuery {
    actor_device_id: String,
    conversation_id: uuid::Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: [u8; 32],
}

fn parse_query(query: Option<&str>) -> Result<ParsedQuery, ChatFailure> {
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut actor_device_id = None;
    let mut conversation_id = None;
    let mut generation = None;
    let mut epoch = None;
    let mut tree_hash = None;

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
            "epoch" if epoch.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(invalid)?;
                epoch = Some(n);
            }
            "treeHash" if tree_hash.is_none() => {
                let hash = parse_tree_hash_param(&value).ok_or_else(invalid)?;
                tree_hash = Some(hash);
            }
            _ => return Err(invalid()),
        }
    }

    Ok(ParsedQuery {
        actor_device_id: actor_device_id.ok_or_else(invalid)?,
        conversation_id: conversation_id.ok_or_else(invalid)?,
        generation: generation.ok_or_else(invalid)?,
        epoch: epoch.ok_or_else(invalid)?,
        tree_hash: tree_hash.ok_or_else(invalid)?,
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
