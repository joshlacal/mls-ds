//! Per-(device, conversation) channel push subscription level endpoints
//! (`blue.catbird.chat.setConversationPushLevel` and
//! `blue.catbird.chat.getConversationPushLevel`, Spec §6.6 item 6, `7A`).
//!
//! Supported levels: `all | mentions | muted`. Under zero-mention-hint
//! invariant `7A`, the DS never inspects mentions: `all` emits background push
//! wakes while `mentions` and `muted` skip server wakes (clients filter
//! mentions locally). Default level is `mentions` for channels with >50 active
//! members and `all` otherwise.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{context, errors::ChatFailure, runtime::ChatRuntime};
use crate::{
    auth as service_auth,
    chat_protocol::error::{ChatEndpoint, ChatProtocolErrorCode},
    push_gateway::client::{default_channel_push_level, ChannelPushLevel},
    storage::DbPool,
};

pub const SET_CONVERSATION_PUSH_LEVEL_NSID: &str = "blue.catbird.chat.setConversationPushLevel";
pub const GET_CONVERSATION_PUSH_LEVEL_NSID: &str = "blue.catbird.chat.getConversationPushLevel";

const ERROR_ENDPOINT: ChatEndpoint = ChatEndpoint::RegisterPushGateway;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetPushLevelInput {
    conversation_id: String,
    device_id: String,
    level: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GetPushLevelQuery {
    conversation_id: String,
    device_id: String,
}

pub(super) async fn handle_set(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    set_level(&pool, &runtime, &headers, &body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

pub(super) async fn handle_get(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    Query(query): Query<GetPushLevelQuery>,
) -> Response {
    get_level(&pool, &runtime, &headers, &query)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn verify_principal_and_device(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    nsid: &str,
    conversation_id_raw: &str,
    device_id_raw: &str,
) -> Result<(String, Uuid, Uuid, String), ChatFailure> {
    context::require_cutover(runtime, ERROR_ENDPOINT)?;
    let principal = service_auth::verify_mls_service_principal(headers, pool, nsid)
        .await
        .map_err(|err| match err {
            service_auth::AuthError::TokenExpired => {
                ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::AccountSessionExpired)
            }
            service_auth::AuthError::Internal(_) => ChatFailure::storage(ERROR_ENDPOINT),
            _ => ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::NotAuthorized),
        })?;
    let user_did = principal.did().to_string();
    let conversation_id = Uuid::parse_str(conversation_id_raw).map_err(|_| {
        ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
    })?;
    let device_id = Uuid::parse_str(device_id_raw).map_err(|_| {
        ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
    })?;

    let device_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&user_did)
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;
    match device_status.as_deref() {
        None => {
            return Err(ChatFailure::protocol(
                ERROR_ENDPOINT,
                ChatProtocolErrorCode::DeviceNotRegistered,
            ));
        }
        Some("revoked") => {
            return Err(ChatFailure::protocol(
                ERROR_ENDPOINT,
                ChatProtocolErrorCode::DeviceRevoked,
            ));
        }
        Some("active") => {}
        Some(_) => {
            return Err(ChatFailure::protocol(
                ERROR_ENDPOINT,
                ChatProtocolErrorCode::NotAuthorized,
            ));
        }
    }

    let conversation_kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;
    let Some(kind) = conversation_kind else {
        return Err(ChatFailure::protocol(
            ERROR_ENDPOINT,
            ChatProtocolErrorCode::ConversationNotFound,
        ));
    };

    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM chat.participants \
              WHERE conversation_id = $1 AND user_did = $2 AND current_membership \
         ) OR EXISTS ( \
             SELECT 1 FROM chat.remote_group_memberships \
              WHERE conversation_id = $1 AND user_did = $2 AND status = 'active' \
         )",
    )
    .bind(conversation_id)
    .bind(&user_did)
    .fetch_one(pool)
    .await
    .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;
    if !is_member {
        return Err(ChatFailure::protocol(
            ERROR_ENDPOINT,
            ChatProtocolErrorCode::ConversationNotFound,
        ));
    }

    Ok((user_did, conversation_id, device_id, kind))
}

async fn set_level(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    let input: SetPushLevelInput = serde_json::from_slice(body).map_err(|_| {
        ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
    })?;
    let level = ChannelPushLevel::parse(&input.level).ok_or_else(|| {
        ChatFailure::protocol(ERROR_ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
    })?;
    let (user_did, conversation_id, device_id, _kind) = verify_principal_and_device(
        pool,
        runtime,
        headers,
        SET_CONVERSATION_PUSH_LEVEL_NSID,
        &input.conversation_id,
        &input.device_id,
    )
    .await?;

    let now = crate::sim_hooks::current_utc();
    sqlx::query(
        r#"
        INSERT INTO chat.channel_push_subscriptions (
            user_did, device_id, conversation_id, level, updated_at
        )
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (user_did, device_id, conversation_id) DO UPDATE
           SET level = EXCLUDED.level,
               updated_at = EXCLUDED.updated_at
        "#,
    )
    .bind(&user_did)
    .bind(device_id)
    .bind(conversation_id)
    .bind(level.as_str())
    .bind(now)
    .execute(pool)
    .await
    .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;

    let response = json!({
        "conversationId": conversation_id.hyphenated().to_string(),
        "deviceId": device_id.hyphenated().to_string(),
        "level": level.as_str(),
        "updatedAt": now.to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    json_ok(response)
}

async fn get_level(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: &GetPushLevelQuery,
) -> Result<Response, ChatFailure> {
    let (user_did, conversation_id, device_id, kind) = verify_principal_and_device(
        pool,
        runtime,
        headers,
        GET_CONVERSATION_PUSH_LEVEL_NSID,
        &query.conversation_id,
        &query.device_id,
    )
    .await?;

    let existing: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT level, updated_at FROM chat.channel_push_subscriptions \
          WHERE user_did = $1 AND device_id = $2 AND conversation_id = $3",
    )
    .bind(&user_did)
    .bind(device_id)
    .bind(conversation_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;

    let response = if let Some((level, updated_at)) = existing {
        json!({
            "conversationId": conversation_id.hyphenated().to_string(),
            "deviceId": device_id.hyphenated().to_string(),
            "level": level,
            "isExplicit": true,
            "updatedAt": updated_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        })
    } else {
        let default_level = if kind == "channel" {
            let active_members: i64 = sqlx::query_scalar(
                "SELECT count(*)::bigint FROM chat.participants \
                  WHERE conversation_id = $1 AND current_membership AND status = 'active'",
            )
            .bind(conversation_id)
            .fetch_one(pool)
            .await
            .map_err(|_| ChatFailure::storage(ERROR_ENDPOINT))?;
            default_channel_push_level(active_members)
        } else {
            ChannelPushLevel::All
        };
        json!({
            "conversationId": conversation_id.hyphenated().to_string(),
            "deviceId": device_id.hyphenated().to_string(),
            "level": default_level.as_str(),
            "isExplicit": false,
        })
    };
    json_ok(response)
}

fn json_ok(value: serde_json::Value) -> Result<Response, ChatFailure> {
    let bytes = serde_json::to_vec(&value).map_err(|_| ChatFailure::invariant(ERROR_ENDPOINT))?;
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        bytes,
    )
        .into_response())
}
