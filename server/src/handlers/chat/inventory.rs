//! The three authenticated clean-chat inventory reads.
//!
//! These handlers are intentionally thin: parsing owns only public query
//! syntax, while admission, session identity, cursor replay, projection, and
//! receipt CAS semantics remain in the inventory repository.

use std::sync::Arc;

use axum::{
    extract::{RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::chat_protocol::{
    error::{ChatEndpoint, ChatProtocolErrorCode},
    repository::inventory::{
        continue_inventory_page_for_admission, create_inventory_snapshot_and_first_page,
        InventoryDomain, InventoryPublicRequestBinding, InventoryRepositoryError,
    },
    validation::{CanonicalHttpMethod, CanonicalUuidV4},
    OsSecureRandom,
};
use crate::federation::group_relay::{append_relayed_inventory_items, RemoteInventory};
use crate::storage::DbPool;

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

pub(super) async fn conversations(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle(
        &pool,
        &runtime,
        &headers,
        query.as_deref(),
        ChatEndpoint::GetConversations,
        InventoryDomain::Conversations,
    )
    .await
}

pub(super) async fn welcomes(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle(
        &pool,
        &runtime,
        &headers,
        query.as_deref(),
        ChatEndpoint::GetPendingWelcomes,
        InventoryDomain::Welcomes,
    )
    .await
}

pub(super) async fn recovery(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle(
        &pool,
        &runtime,
        &headers,
        query.as_deref(),
        ChatEndpoint::GetLeafRecoveryInbox,
        InventoryDomain::Recovery,
    )
    .await
}

async fn handle(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
    endpoint: ChatEndpoint,
    domain: InventoryDomain,
) -> Response {
    serve(pool, runtime, headers, query, endpoint, domain)
        .await
        .unwrap_or_else(ChatFailure::into_response)
}

async fn serve(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
    endpoint: ChatEndpoint,
    domain: InventoryDomain,
) -> Result<Response, ChatFailure> {
    context::require_cutover(runtime, endpoint)?;
    let parsed = QueryParams::parse(query, domain)
        .map_err(|error| ChatFailure::protocol(endpoint, error))?;
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(endpoint))?;
    let (admission, subject) = context::admit_unsigned_read_for_subject(
        pool,
        runtime,
        endpoint,
        method,
        headers,
        &parsed.actor_device_id,
    )
    .await?;
    let sealer = runtime
        .cursor_sealer()
        .ok_or_else(|| ChatFailure::invariant(endpoint))?;
    let request = InventoryPublicRequestBinding::new(
        endpoint.nsid(),
        1,
        domain,
        parsed.limit,
        Sha256::digest([]).into(),
    )
    .map_err(|_| ChatFailure::invariant(endpoint))?
    .with_protocol_versions(parsed.supported_protocol_versions)
    .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;

    let response = if let Some(cursor) = parsed.page_cursor.as_deref() {
        continue_inventory_page_for_admission(
            pool,
            admission,
            cursor,
            request,
            parsed.inventory_session_id.as_deref(),
            sealer,
        )
        .await
    } else {
        let mut random = OsSecureRandom::new();
        create_inventory_snapshot_and_first_page(
            pool,
            admission,
            request,
            parsed.inventory_session_id.as_deref(),
            sealer,
            &mut random,
        )
        .await
    }
    .map_err(|error| {
        tracing::error!(
            "create_inventory_snapshot_and_first_page error: {:?}",
            error
        );
        map_repository_error(endpoint, error)
    })?;
    // Remote groups whose sequencer alone can describe this device's
    // membership are relayed after the inventory transaction, on the final page.
    let relayed = match domain {
        InventoryDomain::Conversations => Some(RemoteInventory::Conversations),
        InventoryDomain::Welcomes => Some(RemoteInventory::Welcomes),
        InventoryDomain::Recovery => None,
    };
    let bytes = match (relayed, Uuid::parse_str(&parsed.actor_device_id)) {
        (Some(inventory), Ok(device_id)) => {
            let bytes = if inventory == RemoteInventory::Conversations {
                annotate_last_seq(pool, &subject, device_id, response.into_bytes()).await
            } else {
                response.into_bytes()
            };
            append_relayed_inventory_items(pool, &subject, device_id, inventory, bytes).await
        }
        _ => response.into_bytes(),
    };
    Ok(context::json_ok(bytes))
}

/// `conversationInventoryState` item `$type` that may carry `lastSeq`.
const CONVERSATION_INVENTORY_STATE: &str = "blue.catbird.chat.defs#conversationInventoryState";

/// Decision D-perf-3 (chat-latency v1, lane F3): add the optional `lastSeq`
/// hint (the conversation's latest allocated entry seq, `next_entry_seq - 1`)
/// and `pendingLeafRecoveryCount` (open, unexpired leaf-recovery requests) to
/// each `conversationInventoryState` item on a `getConversations` page, so a
/// client can skip `getEntries` for conversations it is already caught up on
/// and that have no recovery work. Both come from one statement (one snapshot)
/// for the whole page (no N+1), read at or after the inventory snapshot, so
/// `lastSeq` is never below the item's own state.
///
/// `lastSeq` is only attached where this DS is the sequencer (`NOT
/// is_remote`, so the value is authoritative rather than a lagging mirror),
/// the conversation is active, and the requesting device still holds an
/// active leaf at read time (so a device removed after the inventory snapshot
/// learns nothing new). Any failure leaves the page unchanged: an absent
/// `lastSeq` means "fetch as before", never "nothing new".
async fn annotate_last_seq(
    pool: &DbPool,
    user_did: &str,
    device_id: Uuid,
    response: Vec<u8>,
) -> Vec<u8> {
    let Ok(mut page) = serde_json::from_slice::<serde_json::Value>(&response) else {
        return response;
    };
    let listed: Vec<Uuid> = page
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| {
            item.get("$type").and_then(serde_json::Value::as_str)
                == Some(CONVERSATION_INVENTORY_STATE)
        })
        .filter_map(|item| {
            item.pointer("/state/coordinates/conversationId")?
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
        })
        .collect();
    if listed.is_empty() {
        return response;
    }
    let rows: Vec<(Uuid, i64, i64)> = match sqlx::query_as(
        "SELECT c.conversation_id, c.next_entry_seq - 1, \
                (SELECT count(*) FROM chat.leaf_recovery_requests r \
                  WHERE r.conversation_id = c.conversation_id AND r.status = 'open' \
                    AND r.expires_at > clock_timestamp()) \
           FROM chat.conversations c \
          WHERE c.conversation_id = ANY($1::uuid[]) AND NOT c.is_remote \
            AND c.lifecycle = 'active' AND c.next_entry_seq >= 1 \
            AND EXISTS(SELECT 1 FROM chat.member_devices md \
                 WHERE md.conversation_id = c.conversation_id \
                   AND md.user_did = $2 AND md.device_id = $3 AND md.active)",
    )
    .bind(&listed)
    .bind(user_did)
    .bind(device_id)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, "getConversations lastSeq read failed; omitting hint");
            return response;
        }
    };
    if !apply_last_seq(&mut page, &rows) {
        return response;
    }
    serde_json::to_vec(&page).unwrap_or(response)
}

/// Attach `lastSeq` to the matching `conversationInventoryState` items.
/// Returns whether any item changed.
fn apply_last_seq(page: &mut serde_json::Value, rows: &[(Uuid, i64, i64)]) -> bool {
    let Some(items) = page
        .get_mut("items")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    for item in items {
        if item.get("$type").and_then(serde_json::Value::as_str)
            != Some(CONVERSATION_INVENTORY_STATE)
        {
            continue;
        }
        let Some(id) = item
            .pointer("/state/coordinates/conversationId")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
        else {
            continue;
        };
        if let Some((_, seq, pending)) = rows
            .iter()
            .find(|(row_id, seq, pending)| *row_id == id && *seq >= 0 && *pending >= 0)
        {
            if let Some(object) = item.as_object_mut() {
                // Both or neither: clients skip getEntries only when both are
                // present (lane D contract, t230).
                object.insert("lastSeq".to_owned(), serde_json::Value::from(*seq));
                object.insert(
                    "pendingLeafRecoveryCount".to_owned(),
                    serde_json::Value::from(*pending),
                );
                changed = true;
            }
        }
    }
    changed
}

struct QueryParams {
    supported_protocol_versions: Option<Vec<String>>,
    actor_device_id: String,
    limit: u16,
    page_cursor: Option<String>,
    inventory_session_id: Option<String>,
}

impl QueryParams {
    fn parse(query: Option<&str>, domain: InventoryDomain) -> Result<Self, ChatProtocolErrorCode> {
        let mut supported_protocol_versions = Vec::new();
        let mut actor_device_id = None;
        let mut limit = None;
        let mut page_cursor = None;
        let mut inventory_session_id = None;
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|pair| !pair.is_empty())
        {
            let (raw_key, raw_value) = pair
                .split_once('=')
                .ok_or(ChatProtocolErrorCode::InvalidRequest)?;
            let key = percent_decode(raw_key).ok_or(ChatProtocolErrorCode::InvalidRequest)?;
            let value = percent_decode(raw_value).ok_or(ChatProtocolErrorCode::InvalidRequest)?;
            match key.as_str() {
                "supportedProtocolVersions" => {
                    if !matches!(value.as_str(), "1" | "2")
                        || supported_protocol_versions.contains(&value)
                        || supported_protocol_versions.len() >= 2
                    {
                        return Err(ChatProtocolErrorCode::InvalidRequest);
                    }
                    supported_protocol_versions.push(value);
                }
                "actorDeviceId" if actor_device_id.is_none() => {
                    let canonical = CanonicalUuidV4::parse(&value)
                        .map_err(|_| ChatProtocolErrorCode::InvalidRequest)?;
                    actor_device_id = Some(canonical.as_str().to_string());
                }
                "limit" if limit.is_none() => {
                    let parsed = value
                        .parse::<u16>()
                        .map_err(|_| ChatProtocolErrorCode::InvalidRequest)?;
                    if !(1..=100).contains(&parsed) {
                        return Err(ChatProtocolErrorCode::InvalidRequest);
                    }
                    limit = Some(parsed);
                }
                "pageCursor" if page_cursor.is_none() => {
                    if value.is_empty() || value.len() > 512 {
                        return Err(ChatProtocolErrorCode::InvalidRequest);
                    }
                    page_cursor = Some(value);
                }
                "inventorySessionId" if inventory_session_id.is_none() => {
                    inventory_session_id = Some(parse_canonical_capability(&value)?);
                }
                _ => return Err(ChatProtocolErrorCode::InvalidRequest),
            }
        }
        let actor_device_id = actor_device_id.ok_or(ChatProtocolErrorCode::InvalidRequest)?;
        let limit = limit.unwrap_or(50);
        let inventory_session_id = match domain {
            InventoryDomain::Conversations => {
                if inventory_session_id.is_some() {
                    return Err(ChatProtocolErrorCode::InvalidRequest);
                }
                None
            }
            InventoryDomain::Welcomes | InventoryDomain::Recovery => {
                Some(inventory_session_id.ok_or(ChatProtocolErrorCode::InvalidRequest)?)
            }
        };
        supported_protocol_versions.sort();
        Ok(Self {
            supported_protocol_versions: if supported_protocol_versions.is_empty() {
                None
            } else {
                Some(supported_protocol_versions)
            },
            actor_device_id,
            limit,
            page_cursor,
            inventory_session_id,
        })
    }
}

fn parse_canonical_capability(value: &str) -> Result<String, ChatProtocolErrorCode> {
    if value.len() != 43 {
        return Err(ChatProtocolErrorCode::InvalidRequest);
    }
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ChatProtocolErrorCode::InvalidRequest)?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(ChatProtocolErrorCode::InvalidRequest);
    }
    Ok(value.to_owned())
}

fn percent_decode(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let raw = value.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        match raw[index] {
            b'+' => bytes.push(b' '),
            b'%' if index + 2 < raw.len() => {
                let hi = (raw[index + 1] as char).to_digit(16)?;
                let lo = (raw[index + 2] as char).to_digit(16)?;
                bytes.push((hi * 16 + lo) as u8);
                index += 2;
            }
            byte if byte.is_ascii() => bytes.push(byte),
            _ => return None,
        }
        index += 1;
    }
    String::from_utf8(bytes).ok()
}

fn map_repository_error(endpoint: ChatEndpoint, error: InventoryRepositoryError) -> ChatFailure {
    use InventoryRepositoryError as E;
    match error {
        E::ProtocolUpgradeRequired => ChatFailure::protocol(endpoint, ChatProtocolErrorCode::ProtocolUpgradeRequired),
        E::SessionNotFound | E::SessionPresentationMismatch => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InventorySessionMismatch)
        }
        E::DeviceAuthorityMismatch => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::DeviceRevoked)
        }
        E::ReadAuthority(error) => match error {
            crate::chat_protocol::read_authority::ReadAuthorityError::DeviceRevoked => {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::DeviceRevoked)
            }
            crate::chat_protocol::read_authority::ReadAuthorityError::SerializationConflict => {
                ChatFailure::unavailable(endpoint)
            }
            crate::chat_protocol::read_authority::ReadAuthorityError::Storage => {
                ChatFailure::storage(endpoint)
            }
            crate::chat_protocol::read_authority::ReadAuthorityError::ConversationNotFound
            | crate::chat_protocol::read_authority::ReadAuthorityError::NotEntitled
            | crate::chat_protocol::read_authority::ReadAuthorityError::AccessOutsideMembershipInterval
            | crate::chat_protocol::read_authority::ReadAuthorityError::Invariant => {
                ChatFailure::invariant(endpoint)
            }
        },
        E::ReadAdmission(_) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::DeviceBindingMismatch)
        }
        E::Cursor(crate::chat_protocol::CursorCodecError::Expired)
        | E::Cursor(crate::chat_protocol::CursorCodecError::BelowRetentionFloor) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CursorExpired)
        }
        E::Cursor(_) => ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest),
        E::RateLimited { retry_after_secs } => ChatFailure::rate_limited(
            endpoint,
            std::num::NonZeroU64::new(retry_after_secs.max(1)).unwrap_or(std::num::NonZeroU64::MIN),
        ),
        E::SnapshotConflict | E::RetryCeiling => ChatFailure::unavailable(endpoint),
        E::Database(_) => ChatFailure::storage(endpoint),
        E::SecureRandom(_)
        | E::Sealer(_)
        | E::DurableRowInvalid
        | E::ProtocolFenceMismatch
        | E::DomainAlreadyComplete
        | E::BoundaryItemMismatch
        | E::TransactionMismatch
        | E::RaceOrReuse
        | E::InvalidMaterialization
        | E::InconsistentConversationSelection
        | E::InconsistentWelcomeSelection
        | E::InconsistentRecoverySelection
        | E::RequestTooBroad => ChatFailure::invariant(endpoint),
        #[allow(unreachable_patterns)]
        _ => ChatFailure::invariant(endpoint),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn last_seq_is_attached_only_to_matching_conversation_state_items() {
        let a = uuid::Uuid::new_v4();
        let b = uuid::Uuid::new_v4();
        let mut page = serde_json::json!({
            "items": [
                {"$type": super::CONVERSATION_INVENTORY_STATE,
                 "state": {"coordinates": {"conversationId": a.to_string()}}},
                {"$type": super::CONVERSATION_INVENTORY_STATE,
                 "state": {"coordinates": {"conversationId": b.to_string()}}},
                {"$type": "blue.catbird.chat.defs#conversationRemovalTombstone",
                 "state": {"coordinates": {"conversationId": a.to_string()}}}
            ],
            "hasMore": false
        });
        assert!(super::apply_last_seq(&mut page, &[(a, 41, 2)]));
        assert_eq!(page["items"][0]["lastSeq"], 41);
        assert_eq!(page["items"][0]["pendingLeafRecoveryCount"], 2);
        assert!(
            page["items"][1].get("lastSeq").is_none(),
            "unauthorized/remote: absent"
        );
        assert!(
            page["items"][2].get("lastSeq").is_none(),
            "tombstones never carry it"
        );
        let mut untouched = serde_json::json!({"items": []});
        assert!(!super::apply_last_seq(&mut untouched, &[(a, 1, 0)]));
    }

    use super::*;

    const ACTOR: &str = "018f0c4e-7a2b-4b15-8c21-4e6ad3d6a901";
    const SESSION: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";

    #[test]
    fn defaults_limit_and_rejects_session_for_conversations() {
        let query = format!("actorDeviceId={ACTOR}");
        let parsed = QueryParams::parse(Some(&query), InventoryDomain::Conversations).unwrap();
        assert_eq!(parsed.limit, 50);
        assert_eq!(parsed.actor_device_id, ACTOR);
        assert!(parsed.inventory_session_id.is_none());
        assert!(QueryParams::parse(
            Some(&format!(
                "actorDeviceId={ACTOR}&limit=50&inventorySessionId={SESSION}"
            )),
            InventoryDomain::Conversations
        )
        .is_err());
    }

    #[test]
    fn requires_canonical_session_for_domain_pages() {
        let query = format!("actorDeviceId={ACTOR}&inventorySessionId={SESSION}&limit=1");
        let parsed = QueryParams::parse(Some(&query), InventoryDomain::Welcomes).unwrap();
        assert_eq!(parsed.limit, 1);
        assert_eq!(parsed.inventory_session_id.as_deref(), Some(SESSION));
        assert!(QueryParams::parse(
            Some(&format!(
                "actorDeviceId={ACTOR}&inventorySessionId=not-a-valid-capability&limit=1"
            )),
            InventoryDomain::Recovery,
        )
        .is_err());
    }

    #[test]
    fn rejects_duplicate_unknown_and_oversized_query_values() {
        let oversized = format!(
            "actorDeviceId={ACTOR}&inventorySessionId={SESSION}&limit=1&pageCursor={}",
            "a".repeat(513)
        );
        for query in [
            format!("actorDeviceId={ACTOR}&inventorySessionId={SESSION}&limit=1&limit=2"),
            format!("actorDeviceId={ACTOR}&inventorySessionId={SESSION}&limit=1&unexpected=x"),
            format!("actorDeviceId={ACTOR}&inventorySessionId={SESSION}&limit=1&pageCursor="),
        ] {
            assert!(QueryParams::parse(Some(&query), InventoryDomain::Recovery).is_err());
        }
        assert!(QueryParams::parse(Some(&oversized), InventoryDomain::Recovery).is_err());
    }

    #[test]
    fn session_mismatch_maps_to_inventory_session_mismatch_for_conversations() {
        assert!(ChatEndpoint::GetConversations
            .declares(ChatProtocolErrorCode::InventorySessionMismatch));
        let failure = map_repository_error(
            ChatEndpoint::GetConversations,
            InventoryRepositoryError::SessionPresentationMismatch,
        );
        assert_eq!(
            failure.code(),
            Some(ChatProtocolErrorCode::InventorySessionMismatch)
        );
        assert_eq!(
            failure.into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn retry_ceiling_and_snapshot_conflict_map_to_retryable_unavailable() {
        for endpoint in [
            ChatEndpoint::GetConversations,
            ChatEndpoint::GetPendingWelcomes,
            ChatEndpoint::GetLeafRecoveryInbox,
        ] {
            for error in [
                InventoryRepositoryError::RetryCeiling,
                InventoryRepositoryError::SnapshotConflict,
                InventoryRepositoryError::ReadAuthority(
                    crate::chat_protocol::read_authority::ReadAuthorityError::SerializationConflict,
                ),
            ] {
                let failure = map_repository_error(endpoint, error);
                assert!(
                    failure.is_transient(),
                    "exhausted retry/conflict must be transient for {:?}",
                    endpoint
                );
                let response = failure.into_response();
                assert_eq!(
                    response.status(),
                    axum::http::StatusCode::SERVICE_UNAVAILABLE
                );
                assert!(
                    response
                        .headers()
                        .contains_key(axum::http::header::RETRY_AFTER),
                    "retryable 503 must advertise Retry-After"
                );
            }
        }
    }
}
