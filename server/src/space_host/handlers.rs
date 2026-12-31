//! Axum HTTP handlers for Option A Conversation `SpaceHost` (`com.atproto.space.*`, Nov-12).

use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};

use super::tokens::{SpaceTokenClaims, SpaceTokenKind};
use super::wire::{
    self, parse_accept_signature, sign_commit_mac, sign_record_mac, ACCEPT_SIGNATURE_HEADER,
    MAX_RECORD_BYTES,
};
use petrel_core::{Did, Nsid, RecordKey, SpaceRef, Tid};
use petrel_spaces::{decapsulate_p256, decode_p256_did_key, LtHash, MacProfile};
const CREDENTIAL_DEFAULT_LIFETIME_SECS: u64 = 600;
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{
        header::{CONTENT_TYPE, VARY},
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, TimeZone as _, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use sqlx::FromRow;
use uuid::Uuid;

use super::{
    decode_tid_micros, parse_strict_space_ref,
    revocation_fanout::{allow_loopback_space_endpoint, build_space_webhook_client},
    SpaceHostRuntime,
};
use crate::{
    storage::DbPool,
    util::outbound_body::{collect_bounded, ResponseBodyBudget, PROFILE_OR_DEVICE_MAX_BYTES},
};

#[derive(Clone, Copy)]
struct ClockScoped<H>(H);

impl<H, T> axum::handler::Handler<T, Arc<SpaceHostRuntime>> for ClockScoped<H>
where
    H: axum::handler::Handler<T, Arc<SpaceHostRuntime>>,
    T: 'static,
{
    type Future = std::pin::Pin<Box<dyn Future<Output = Response> + Send>>;

    fn call(self, req: axum::extract::Request, state: Arc<SpaceHostRuntime>) -> Self::Future {
        let clock = Arc::clone(state.clock());
        let inner = self.0.call(req, state);
        Box::pin(async move {
            let deterministic = clock.is_deterministic();
            let scoped = crate::sim_hooks::scope_ds_clock(clock, inner);
            if deterministic {
                crate::sim_hooks::drive_sim_io(scoped).await
            } else {
                scoped.await
            }
        })
    }
}

pub fn space_host_router(runtime: Arc<SpaceHostRuntime>) -> Router {
    Router::new()
        .route(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            post(ClockScoped(authorize_space_sync)),
        )
        .route(
            "/xrpc/com.atproto.space.listWriters",
            get(ClockScoped(list_writers)),
        )
        .route(
            "/xrpc/com.atproto.space.getSpace",
            get(ClockScoped(get_space)),
        )
        .route(
            "/xrpc/com.atproto.space.notifyRepoUpdate",
            post(ClockScoped(notify_repo_update)),
        )
        .route(
            "/xrpc/com.atproto.space.removeWriter",
            post(ClockScoped(remove_writer)),
        )
        .route(
            "/xrpc/com.atproto.space.putRecord",
            post(ClockScoped(put_record)),
        )
        .route(
            "/xrpc/com.atproto.space.getRecord",
            get(ClockScoped(get_record)),
        )
        .route(
            "/xrpc/com.atproto.space.getRepo",
            get(ClockScoped(get_repo)),
        )
        .route(
            "/xrpc/com.atproto.memberspace.putMembers",
            post(ClockScoped(put_members)),
        )
        .route(
            "/xrpc/com.atproto.memberspace.removeMembers",
            post(ClockScoped(remove_members)),
        )
        .route(
            "/xrpc/com.atproto.memberspace.listMembers",
            get(ClockScoped(list_members)),
        )
        .route(
            "/xrpc/com.atproto.managedspace.checkAccess",
            get(ClockScoped(check_access)),
        )
        .with_state(runtime)
}

#[derive(Debug, FromRow)]
pub(crate) struct SpaceStatusRow {
    pub conversation_id: Uuid,
    pub generation: i64,
    /// The MLS group of `generation`, bound into a signed membership refusal.
    pub group_id: Vec<u8>,
    pub authority_did: String,
    pub latest_space_rev: Option<String>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub conv_lifecycle: String,
    pub gen_lifecycle: String,
}

fn xrpc_err(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn parse_canonical_space_uri(raw: &str, expected_authority: &str) -> Result<SpaceRef, Response> {
    // Strict, like the reference host's `space-ref` param validation: only
    // `at:space/{did}/{type}/{skey}`; the alpha `at://{did}/space/...` form and handle
    // authorities are 400 InvalidRequest.
    let parsed = parse_strict_space_ref(raw).ok_or_else(|| {
        xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "space must be an at:space/{did}/{spaceType}/{skey} Space ref",
        )
    })?;
    if parsed.space_did().as_str() != expected_authority {
        return Err(xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidSpaceUri",
            "space authority mismatch",
        ));
    }
    Ok(parsed)
}

#[allow(clippy::result_large_err)]
pub(crate) async fn load_active_space_status(
    pool: &DbPool,
    space_uri: &str,
) -> Result<SpaceStatusRow, Response> {
    let row: Option<SpaceStatusRow> = sqlx::query_as(
        "SELECT cs.conversation_id, \
                cs.generation, \
                g.group_id, \
                cs.authority_did, \
                cs.latest_space_rev, \
                cs.deleted_at, \
                c.lifecycle AS conv_lifecycle, \
                g.lifecycle AS gen_lifecycle \
           FROM chat.conversation_spaces cs \
           JOIN chat.conversations c ON c.conversation_id = cs.conversation_id \
           JOIN chat.generations g \
             ON g.conversation_id = cs.conversation_id AND g.generation = cs.generation \
          WHERE cs.space_uri = $1",
    )
    .bind(space_uri)
    .fetch_optional(pool)
    .await
    .map_err(space_storage_error)?;

    let Some(row) = row else {
        return Err(xrpc_err(
            StatusCode::NOT_FOUND,
            "SpaceNotFound",
            format!("space not found: {space_uri}"),
        ));
    };

    if row.deleted_at.is_some() || row.conv_lifecycle != "active" || row.gen_lifecycle != "active" {
        return Err(xrpc_err(
            StatusCode::GONE,
            "SpaceDeleted",
            format!("space has been closed/deleted: {space_uri}"),
        ));
    }

    Ok(row)
}

async fn recompute_space_archived_through_seq(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_uri: &str,
    conversation_id: Uuid,
    generation: i64,
) -> Result<i64, sqlx::Error> {
    let max_archived: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(s), 0) \
           FROM chat.conversation_space_records r, \
                LATERAL unnest(r.archived_seqs) AS s \
          WHERE r.space_uri = $1",
    )
    .bind(space_uri)
    .fetch_one(&mut **tx)
    .await?;

    let watermark = if max_archived <= 0 {
        0_i64
    } else {
        let first_unarchived: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(e.seq) \
               FROM chat.entries e \
              WHERE e.conversation_id = $2 \
                AND e.generation = $3 \
                AND e.entry_kind = 'blue.catbird.chat.defs#applicationEntry' \
                AND NOT EXISTS ( \
                    SELECT 1 \
                      FROM chat.conversation_space_records r \
                     WHERE r.space_uri = $1 \
                       AND e.seq = ANY(r.archived_seqs) \
                )",
        )
        .bind(space_uri)
        .bind(conversation_id)
        .bind(generation)
        .fetch_one(&mut **tx)
        .await?;
        match first_unarchived {
            Some(unarch) => max_archived.min((unarch - 1).max(0)),
            None => max_archived,
        }
    };

    sqlx::query(
        "UPDATE chat.conversation_spaces SET archived_through_seq = $2 WHERE space_uri = $1",
    )
    .bind(space_uri)
    .bind(watermark)
    .execute(&mut **tx)
    .await?;
    Ok(watermark)
}

/// Active member check with ZERO `NOT c.is_remote` local-only guard (`atproto#5187` / Spec §6.2).
#[allow(clippy::result_large_err)]
async fn has_space_read_access(
    pool: &DbPool,
    conversation_id: Uuid,
    space_uri: &str,
    user_did: &str,
) -> Result<bool, Response> {
    sqlx::query_scalar("SELECT chat.space_has_read_grant($1, $2, $3)")
        .bind(conversation_id)
        .bind(space_uri)
        .bind(user_did)
        .fetch_one(pool)
        .await
        .map_err(space_storage_error)
}

fn space_storage_error(error: sqlx::Error) -> Response {
    tracing::error!(error = %error, "space_host storage error");
    xrpc_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalServerError",
        "internal storage error",
    )
}

#[derive(Debug, FromRow)]
struct LockedActiveSpace {
    conversation_id: Uuid,
    generation: i64,
    latest_space_rev: Option<String>,
    deleted_at: Option<DateTime<Utc>>,
    conv_lifecycle: String,
    gen_lifecycle: String,
}

/// Acquires row locks in the canonical SpaceHost lock hierarchy:
/// `chat.conversations` (`FOR SHARE`), `chat.generations` (`FOR SHARE`),
/// and `chat.conversation_spaces` (`FOR UPDATE`), verifying the Space is
/// not deleted and both conversation and generation lifecycles remain active.
#[allow(clippy::result_large_err)]
async fn lock_active_space_for_write(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_uri: &str,
) -> Result<LockedActiveSpace, Response> {
    let row: Option<LockedActiveSpace> = sqlx::query_as(
        "SELECT s.conversation_id, \
                s.generation, \
                s.latest_space_rev, \
                s.deleted_at, \
                c.lifecycle AS conv_lifecycle, \
                g.lifecycle AS gen_lifecycle \
           FROM chat.conversations c \
           JOIN chat.generations g USING (conversation_id) \
           JOIN chat.conversation_spaces s USING (conversation_id, generation) \
          WHERE s.space_uri = $1 \
            FOR SHARE OF c, g \
            FOR UPDATE OF s",
    )
    .bind(space_uri)
    .fetch_optional(&mut **tx)
    .await
    .map_err(space_storage_error)?;

    let Some(row) = row else {
        return Err(xrpc_err(
            StatusCode::NOT_FOUND,
            "SpaceNotFound",
            format!("space not found: {space_uri}"),
        ));
    };

    if row.deleted_at.is_some() || row.conv_lifecycle != "active" || row.gen_lifecycle != "active" {
        return Err(xrpc_err(
            StatusCode::GONE,
            "SpaceDeleted",
            format!("space has been closed/deleted: {space_uri}"),
        ));
    }

    Ok(row)
}

#[allow(clippy::result_large_err)]
async fn has_space_write_access<'e, E>(
    executor: E,
    conversation_id: Uuid,
    space_uri: &str,
    user_did: &str,
) -> Result<bool, Response>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM chat.participants p \
              WHERE p.conversation_id = $1 \
                AND p.user_did = $2 \
                AND p.current_membership = TRUE \
                AND p.status = 'active' \
         ) OR EXISTS( \
             SELECT 1 FROM chat.managed_space_members m \
              WHERE m.space_uri = $3 \
                AND m.member_did = $2 \
                AND m.can_write = TRUE \
         )",
    )
    .bind(conversation_id)
    .bind(user_did)
    .bind(space_uri)
    .fetch_one(executor)
    .await
    .map_err(space_storage_error)?;
    Ok(allowed)
}

/// Acquires the conversation's shared advisory grant lock and re-verifies write
/// access inside the active transaction so concurrent participant or managed-member
/// write revocations serialize cleanly with SpaceHost writes.
#[allow(clippy::result_large_err)]
async fn lock_space_write_grant_and_verify(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    space_uri: &str,
    user_did: &str,
) -> Result<(), Response> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared(chat.space_grant_lock_key($1))")
        .bind(conversation_id)
        .execute(&mut **tx)
        .await
        .map_err(space_storage_error)?;

    if !has_space_write_access(&mut **tx, conversation_id, space_uri, user_did).await? {
        return Err(xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "writer does not have write access to this Space",
        ));
    }

    Ok(())
}

#[allow(clippy::result_large_err)]
async fn authenticate_credential_request(
    runtime: &SpaceHostRuntime,
    headers: &HeaderMap,
    space_uri: &str,
) -> Result<(SpaceStatusRow, SpaceTokenClaims), Response> {
    authenticate_credential_request_allowing_repo_audience(runtime, headers, space_uri, None).await
}

#[allow(clippy::result_large_err)]
async fn verify_credential_header(
    runtime: &SpaceHostRuntime,
    headers: &HeaderMap,
    space_uri: &str,
    now_sec: u64,
) -> Result<SpaceTokenClaims, Response> {
    let auth_hdr = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            xrpc_err(
                StatusCode::UNAUTHORIZED,
                "InvalidSpaceCredential",
                "missing Authorization header",
            )
        })?;
    let prefix = "atproto-space-credential ";
    if auth_hdr.len() <= prefix.len() || !auth_hdr[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSpaceCredential",
            "expected Atproto-Space-Credential scheme",
        ));
    }
    let cred_jwt = auth_hdr[prefix.len()..].trim();

    let parsed_cred =
        super::tokens::ParsedToken::parse(SpaceTokenKind::Credential, cred_jwt, now_sec).map_err(
            |e| {
                xrpc_err(
                    StatusCode::UNAUTHORIZED,
                    "InvalidSpaceCredential",
                    e.to_string(),
                )
            },
        )?;

    // Validate local claims before key lookup so forged credentials for foreign DIDs
    // or other Spaces never touch `did_cache` or trigger outbound DID resolution.
    if parsed_cred.claims.iss != runtime.authority_did() || parsed_cred.claims.sub != space_uri {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSpaceCredential",
            "credential issuer or subject mismatch",
        ));
    }

    runtime
        .verify_parsed_space_token_send(SpaceTokenKind::Credential, parsed_cred)
        .await
        .map_err(|e| {
            xrpc_err(
                StatusCode::UNAUTHORIZED,
                "InvalidSpaceCredential",
                e.to_string(),
            )
        })
}

#[allow(clippy::result_large_err)]
async fn authenticate_credential_request_allowing_repo_audience(
    runtime: &SpaceHostRuntime,
    headers: &HeaderMap,
    space_uri: &str,
    extra_audience_did: Option<&str>,
) -> Result<(SpaceStatusRow, SpaceTokenClaims), Response> {
    let status = load_active_space_status(runtime.pool(), space_uri).await?;
    let now = crate::sim_hooks::current_utc();
    let now_sec = now.timestamp().max(0) as u64;

    let claims = verify_credential_header(runtime, headers, space_uri, now_sec).await?;

    let cnf_kid = claims.cnf_kid().ok_or_else(|| {
        xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSpaceCredential",
            "credential missing cnf.kid",
        )
    })?;

    let verified_audience =
        wire::presentation_audience(headers, cnf_kid, now_sec).map_err(|e| {
            xrpc_err(
                StatusCode::UNAUTHORIZED,
                "InvalidSpaceSignature",
                e.to_string(),
            )
        })?;

    let aud_canon = crate::identity::canonical_did(&verified_audience);
    let matches_authority = aud_canon == runtime.authority_did();
    let matches_repo =
        extra_audience_did.is_some_and(|repo| aud_canon == crate::identity::canonical_did(repo));
    if !matches_authority && !matches_repo {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSpaceSignature",
            "Atproto-Space-Audience mismatch",
        ));
    }

    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat.space_credential_jtis
            WHERE jti = $1 AND space_uri = $2 AND revoked_at IS NULL AND NOT grant_withdrawn
              AND expires_at > $3 AND chat.space_has_read_grant($4, space_uri, writer_did))",
    )
    .bind(&claims.jti)
    .bind(space_uri)
    .bind(now)
    .bind(status.conversation_id)
    .fetch_one(runtime.pool())
    .await
    .map_err(space_storage_error)?;
    if !live {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "CredentialRevoked",
            "space credential has been revoked or expired",
        ));
    }

    Ok((status, claims))
}

fn map_service_auth_error(err: crate::auth::AuthError) -> Response {
    use crate::auth::AuthError;
    match err {
        AuthError::MissingAuthHeader => xrpc_err(
            StatusCode::UNAUTHORIZED,
            "AuthMissing",
            "missing Bearer Authorization header",
        ),
        AuthError::InvalidAuthFormat => xrpc_err(
            StatusCode::UNAUTHORIZED,
            "AuthMissing",
            "expected Bearer token",
        ),
        AuthError::TokenExpired => xrpc_err(
            StatusCode::UNAUTHORIZED,
            "TokenExpired",
            "service JWT expired",
        ),
        AuthError::ReplayDetected => {
            xrpc_err(StatusCode::UNAUTHORIZED, "ReplayDetected", err.to_string())
        }
        AuthError::AccountTakendown => {
            xrpc_err(StatusCode::FORBIDDEN, "AccountTakedown", err.to_string())
        }
        AuthError::RateLimitExceeded { retry_after_secs } => {
            let mut resp = xrpc_err(
                StatusCode::TOO_MANY_REQUESTS,
                "RateLimitExceeded",
                err.to_string(),
            );
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                HeaderValue::from(retry_after_secs),
            );
            resp
        }
        AuthError::DidResolutionUnavailable(_) => {
            let mut resp = xrpc_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "DidResolutionUnavailable",
                err.to_string(),
            );
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, HeaderValue::from(5_u64));
            resp
        }
        AuthError::Internal(_) => xrpc_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            err.to_string(),
        ),
        AuthError::InvalidToken(_)
        | AuthError::InvalidSignature
        | AuthError::InvalidDid(_)
        | AuthError::DidResolutionFailed(_)
        | AuthError::MissingVerificationMethod
        | AuthError::UnsupportedKeyType(_)
        | AuthError::MissingJti
        | AuthError::MissingLxm
        | AuthError::LxmMismatch
        | AuthError::DeviceAuthorizationDenied => {
            xrpc_err(StatusCode::UNAUTHORIZED, "InvalidToken", err.to_string())
        }
    }
}

/// Accepted service-auth JWT `aud` values for SpaceHost XRPC endpoints.
///
/// `mls-ds` advertises both `#atproto_pds` (Option A SpaceHost per ATProto Spaces /
/// Swan) and `#atproto_mls` in its DID document (`identity::did_doc`), while open-interop
/// Space clients may address `#atproto_space_host` or legacy `#atproto_space`. Bare
/// `<authority_did>` is also accepted because every entry contains a `#fragment`;
/// foreign authorities and unrelated service fragments are rejected.
fn space_host_expected_audiences(authority_did: &str) -> [String; 4] {
    let authority = crate::identity::canonical_did(authority_did);
    [
        format!("{authority}#atproto_pds"),
        format!("{authority}#atproto_mls"),
        format!("{authority}#atproto_space_host"),
        format!("{authority}#atproto_space"),
    ]
}

#[allow(clippy::result_large_err)]
async fn authenticate_service_jwt(
    runtime: &SpaceHostRuntime,
    headers: &HeaderMap,
    expected_lxm: &str,
) -> Result<String, Response> {
    let expected_owned = space_host_expected_audiences(runtime.authority_did());
    let expected_refs: Vec<&str> = expected_owned.iter().map(String::as_str).collect();
    let key_resolver = |did: &str| runtime.local_service_auth_did_document(did);
    let principal = crate::auth::verify_service_principal_with_audiences(
        headers,
        runtime.pool(),
        expected_lxm,
        &expected_refs,
        Some(&key_resolver),
    )
    .await
    .map_err(map_service_auth_error)?;
    Ok(principal.did().to_owned())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NotifyRegistrationInput {
    endpoint: String,
    token: String,
}

fn deserialize_non_null_notify<'de, D>(
    deserializer: D,
) -> Result<Option<NotifyRegistrationInput>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    NotifyRegistrationInput::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
struct ConfirmRegistrationOutput {
    challenge: String,
}

/// Lexicon procedure input for `com.atproto.space.authorizeSpaceSync`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthorizeSpaceSyncInput {
    space: String,
    credential_key: String,
    delegation_token: Option<String>,
    client_attestation: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_notify")]
    notify: Option<NotifyRegistrationInput>,
}

#[allow(clippy::result_large_err)]
async fn confirm_subscriber(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    notify: &NotifyRegistrationInput,
    grantee: &str,
) -> Result<String, Response> {
    let endpoint_base = notify.endpoint.trim().trim_end_matches('/').to_string();
    let token = notify.token.as_str();
    if endpoint_base.is_empty()
        || endpoint_base.len() > 512
        || !(16..=512).contains(&token.len())
        || token.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid notify endpoint or token",
        ));
    }

    let already_confirmed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat.authorized_space_subscribers
            WHERE space_uri = $1 AND endpoint_url = $2 AND token = $3 AND grantee_did = $4
              AND expires_at > $5)",
    )
    .bind(space_uri)
    .bind(&endpoint_base)
    .bind(token)
    .bind(grantee)
    .bind(crate::sim_hooks::current_utc())
    .fetch_one(runtime.pool())
    .await
    .map_err(space_storage_error)?;

    if !already_confirmed {
        let confirm_url = format!("{endpoint_base}/xrpc/com.atproto.space.confirmRegistration");
        let is_override = allow_loopback_space_endpoint(&confirm_url);
        let (effective_url, client) = build_space_webhook_client(&confirm_url, is_override)
            .await
            .map_err(|e| xrpc_err(StatusCode::BAD_REQUEST, "RegistrationNotConfirmed", e))?;
        let challenge = runtime.mint_credential_jti(space_uri, &format!("confirm:{endpoint_base}"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let resp = crate::sim_hooks::send_reqwest(
            client
                .post(&effective_url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .json(&json!({
                    "space": space_uri,
                    "token": token,
                    "challenge": &challenge,
                })),
        )
        .await
        .map_err(|e| xrpc_err(StatusCode::BAD_REQUEST, "RegistrationNotConfirmed", e))?;

        if !resp.status().is_success() {
            return Err(xrpc_err(
                StatusCode::BAD_REQUEST,
                "RegistrationNotConfirmed",
                format!(
                    "confirmRegistration returned HTTP {}",
                    resp.status().as_u16()
                ),
            ));
        }
        let body = collect_bounded(
            resp,
            ResponseBodyBudget::new(PROFILE_OR_DEVICE_MAX_BYTES, deadline),
        )
        .await
        .map_err(|e| {
            xrpc_err(
                StatusCode::BAD_REQUEST,
                "RegistrationNotConfirmed",
                e.to_string(),
            )
        })?;
        let echoed: ConfirmRegistrationOutput = serde_json::from_slice(&body).map_err(|e| {
            xrpc_err(
                StatusCode::BAD_REQUEST,
                "RegistrationNotConfirmed",
                e.to_string(),
            )
        })?;
        if echoed.challenge != challenge {
            return Err(xrpc_err(
                StatusCode::BAD_REQUEST,
                "RegistrationNotConfirmed",
                "confirmRegistration challenge mismatch",
            ));
        }
    }

    Ok(endpoint_base)
}

#[allow(clippy::result_large_err)]
async fn verify_authorize_client_attestation(
    runtime: &SpaceHostRuntime,
    att_jwt: &str,
    credential_key: &str,
    now_sec: u64,
) -> Result<(), Response> {
    let att_token =
        super::tokens::ParsedToken::parse(SpaceTokenKind::ClientAttestation, att_jwt, now_sec)
            .map_err(|e| {
                xrpc_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidClientAttestation",
                    e.to_string(),
                )
            })?;
    let expected_aud = format!("{}#atproto_pds", runtime.authority_did());
    if att_token.claims.aud.as_deref() != Some(expected_aud.as_str()) {
        return Err(xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidClientAttestation",
            "client attestation aud mismatch",
        ));
    }
    if att_token
        .claims
        .cnf_kid()
        .is_some_and(|kid| kid != credential_key)
    {
        return Err(xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidClientAttestation",
            "client attestation cnf.kid mismatch",
        ));
    }
    runtime
        .verify_parsed_space_token_send(SpaceTokenKind::ClientAttestation, att_token)
        .await
        .map_err(|e| {
            xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidClientAttestation",
                e.to_string(),
            )
        })?;
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn verify_authorize_delegation(
    runtime: &SpaceHostRuntime,
    delegation_jwt: &str,
    space_uri: &str,
    credential_key: &str,
    now_sec: u64,
) -> Result<SpaceTokenClaims, Response> {
    let del_token =
        super::tokens::ParsedToken::parse(SpaceTokenKind::Delegation, delegation_jwt, now_sec)
            .map_err(|e| {
                xrpc_err(
                    StatusCode::UNAUTHORIZED,
                    "InvalidDelegationToken",
                    e.to_string(),
                )
            })?;

    if del_token.claims.sub != space_uri
        || del_token
            .claims
            .cnf_kid()
            .is_some_and(|kid| kid != credential_key)
    {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidDelegationToken",
            "delegation sub or cnf.kid mismatch",
        ));
    }
    let Some(ref del_aud) = del_token.claims.aud else {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidDelegationToken",
            "delegation missing aud",
        ));
    };
    if crate::identity::canonical_did(del_aud) != runtime.authority_did() {
        return Err(xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidDelegationToken",
            "delegation aud mismatch",
        ));
    }

    runtime
        .verify_parsed_space_token_send(SpaceTokenKind::Delegation, del_token)
        .await
        .map_err(|e| {
            xrpc_err(
                StatusCode::UNAUTHORIZED,
                "InvalidDelegationToken",
                e.to_string(),
            )
        })
}

async fn authorize_space_sync(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    body: Bytes,
) -> Response {
    let input: AuthorizeSpaceSyncInput = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let credential_key = input.credential_key.as_str();
    if let Err(e) = decode_p256_did_key(credential_key) {
        return xrpc_err(StatusCode::BAD_REQUEST, "InvalidDidKey", e.to_string());
    }

    // Check Space existence/deletion BEFORE delegationToken so unauthenticated syncers
    // probing `{ space, credentialKey }` receive authoritative 404/410 status!
    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let Some(delegation_jwt) = input.delegation_token.as_deref() else {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "AccountNotAuthorized",
            "delegationToken required for member-restricted Space",
        );
    };

    let now = crate::sim_hooks::current_utc();
    let now_sec = now.timestamp().max(0) as u64;
    if let Some(att_jwt) = input.client_attestation.as_deref() {
        if let Err(resp) =
            verify_authorize_client_attestation(&runtime, att_jwt, credential_key, now_sec).await
        {
            return resp;
        }
    }

    let del_claims = match verify_authorize_delegation(
        &runtime,
        delegation_jwt,
        space_uri,
        credential_key,
        now_sec,
    )
    .await
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let denied = || {
        let coordinates = (
            status.conversation_id,
            status.generation,
            status.group_id.as_slice(),
        );
        match runtime.mint_space_denial(
            space_uri,
            &del_claims.iss,
            credential_key,
            coordinates,
            now_sec,
        ) {
            Ok(denial) => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "NotAuthorized",
                    "message": "requester is not an active member of this conversation Space",
                    "denial": denial,
                })),
            )
                .into_response(),
            Err(e) => xrpc_err(StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError", e),
        }
    };
    match has_space_read_access(
        runtime.pool(),
        status.conversation_id,
        space_uri,
        &del_claims.iss,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return denied(),
        Err(resp) => return resp,
    }

    // Single-use 60s delegation jti replay cache
    let _ = sqlx::query("DELETE FROM chat.space_delegation_jtis WHERE expires_at <= $1")
        .bind(now)
        .execute(runtime.pool())
        .await;
    let del_exp = Utc
        .timestamp_opt(del_claims.exp as i64, 0)
        .single()
        .unwrap_or_else(|| now + chrono::Duration::seconds(60));
    let inserted = match sqlx::query(
        "INSERT INTO chat.space_delegation_jtis (authority_did, jti, expires_at, created_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (authority_did, jti) DO NOTHING",
    )
    .bind(runtime.authority_did())
    .bind(&del_claims.jti)
    .bind(del_exp)
    .bind(now)
    .execute(runtime.pool())
    .await
    {
        Ok(res) => res.rows_affected(),
        Err(e) => return space_storage_error(e),
    };
    if inserted == 0 {
        return xrpc_err(
            StatusCode::UNAUTHORIZED,
            "InvalidDelegationToken",
            "replayed delegation jti",
        );
    }

    let exp_sec = now_sec + CREDENTIAL_DEFAULT_LIFETIME_SECS;
    let exp_dt = Utc
        .timestamp_opt(exp_sec as i64, 0)
        .single()
        .unwrap_or_else(|| now + chrono::Duration::seconds(600));

    let subscription = if let Some(notify) = &input.notify {
        match confirm_subscriber(&runtime, space_uri, notify, &del_claims.iss).await {
            Ok(endpoint) => Some((endpoint, &notify.token)),
            Err(resp) => return resp,
        }
    } else {
        None
    };

    let cred_jti = runtime.mint_credential_jti(space_uri, &del_claims.iss);
    let cred_claims = SpaceTokenClaims {
        iss: runtime.authority_did().to_string(),
        sub: space_uri.to_string(),
        aud: None,
        iat: now_sec,
        exp: exp_sec,
        jti: cred_jti.clone(),
        cnf: Some(petrel_spaces::CnfClaim {
            kid: credential_key.to_string(),
        }),
    };
    let cred_jwt = match runtime.mint_credential(&cred_claims) {
        Ok(jwt) => jwt,
        Err(e) => {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            );
        }
    };

    let issued = async {
        let mut tx = runtime.pool().begin().await?;
        // No network calls while holding these locks. Close, grant withdrawal,
        // credential insertion and callback registration have one commit order.
        let open: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM chat.conversations c
             JOIN chat.generations g USING (conversation_id)
             JOIN chat.conversation_spaces s USING (conversation_id, generation)
             WHERE s.space_uri = $1 AND s.deleted_at IS NULL
               AND c.lifecycle = 'active' AND g.lifecycle = 'active'
             FOR SHARE OF c, g, s",
        )
        .bind(space_uri)
        .fetch_optional(&mut *tx)
        .await?;
        if open.is_none() {
            return Ok::<_, sqlx::Error>(false);
        }
        sqlx::query("SELECT pg_advisory_xact_lock_shared(chat.space_grant_lock_key($1))")
            .bind(status.conversation_id)
            .execute(&mut *tx)
            .await?;
        let allowed: bool = sqlx::query_scalar("SELECT chat.space_has_read_grant($1, $2, $3)")
            .bind(status.conversation_id)
            .bind(space_uri)
            .bind(&del_claims.iss)
            .fetch_one(&mut *tx)
            .await?;
        if !allowed {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO chat.space_credential_jtis (jti, space_uri, writer_did, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&cred_jti)
        .bind(space_uri)
        .bind(&del_claims.iss)
        .bind(exp_dt)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if let Some((endpoint, token)) = subscription {
            sqlx::query(
                "INSERT INTO chat.conversation_space_subscribers
                     (space_uri, endpoint_url, token, grantee_did, credential_jti, expires_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (space_uri, endpoint_url, token, grantee_did) DO UPDATE SET
                     credential_jti = EXCLUDED.credential_jti, expires_at = EXCLUDED.expires_at,
                     confirmed = TRUE, notified_expired = FALSE, updated_at = EXCLUDED.updated_at",
            )
            .bind(space_uri)
            .bind(endpoint)
            .bind(token)
            .bind(&del_claims.iss)
            .bind(&cred_jti)
            .bind(exp_dt)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }.await;
    match issued {
        Ok(true) => {}
        Ok(false) => {
            // Preserve the terminal Space status if a close won the race.
            if let Err(resp) = load_active_space_status(runtime.pool(), space_uri).await {
                return resp;
            }
            return denied();
        }
        Err(e) => return space_storage_error(e),
    }

    let mut out = json!({
        "credential": cred_jwt,
    });
    if let Some(space_rev) = status.latest_space_rev {
        out["spaceRev"] = json!(space_rev);
    }

    (StatusCode::OK, Json(out)).into_response()
}

#[derive(Debug, FromRow)]
struct WriterRow {
    writer_did: String,
    repo_rev: Option<String>,
    space_rev: String,
    data_cid: Option<Vec<u8>>,
    removed_at: Option<DateTime<Utc>>,
}

const EMPTY_SPACE_SNAPSHOT_REV: &str = "2222222222222";
const MAX_SNAPSHOT_WRITERS: i64 = 16_384;
const REMOVED_WRITER_RETENTION_HOURS: i64 = 72;
const INVENTORY_CURSOR_DOMAIN: &[u8] = b"catbird-space-inventory-cursor-v1";
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
struct InventoryCursor {
    snapshot_rev: String,
    commitment: [u8; 32],
    offset: usize,
}

#[derive(Debug)]
struct InventoryFailure {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl IntoResponse for InventoryFailure {
    fn into_response(self) -> Response {
        xrpc_err(self.status, self.code, self.message)
    }
}

fn inventory_failure(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
) -> InventoryFailure {
    InventoryFailure {
        status,
        code,
        message,
    }
}

fn inventory_commitment(rows: &[WriterRow]) -> Result<[u8; 32], InventoryFailure> {
    let mut hash = [0u8; 2048];
    let mut previous_did: Option<&str> = None;
    for row in rows {
        let Some(repo_rev) = row.repo_rev.as_deref() else {
            return Err(inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "active writer inventory row missing repo_rev",
            ));
        };
        let Some(raw_cid) = row.data_cid.as_deref() else {
            return Err(inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "active writer inventory row missing data_cid",
            ));
        };
        if row.removed_at.is_some()
            || Did::parse(&row.writer_did).is_err()
            || repo_rev.len() != 13
            || decode_tid_micros(repo_rev).is_none()
            || row.space_rev.len() != 13
            || decode_tid_micros(&row.space_rev).is_none()
            || previous_did.is_some_and(|did| did >= row.writer_did.as_str())
        {
            return Err(inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invalid or duplicate writer inventory row",
            ));
        }
        let data: &[u8; 32] = raw_cid.try_into().map_err(|_| {
            inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "writer inventory commitment is not 32 bytes",
            )
        })?;
        wire::add_inventory_entry(&mut hash, &row.writer_did, repo_rev, &row.space_rev, data)
            .map_err(|_| {
                inventory_failure(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "writer inventory commitment could not be computed",
                )
            })?;
        previous_did = Some(&row.writer_did);
    }
    Ok(Sha256::digest(hash).into())
}

fn cursor_mac(key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    mac.update(INVENTORY_CURSOR_DOMAIN);
    mac.update(payload);
    mac.finalize().into_bytes().into()
}

fn encode_inventory_cursor(
    key: &[u8; 32],
    space_uri: &str,
    snapshot_rev: &str,
    commitment: &[u8; 32],
    offset: usize,
) -> Result<String, InventoryFailure> {
    let rev_len = u16::try_from(snapshot_rev.len()).map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "snapshot revision is too long",
        )
    })?;
    let offset = u32::try_from(offset).map_err(|_| {
        inventory_failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "InventoryTooLarge",
            "writer inventory exceeds the cursor range",
        )
    })?;
    let mut payload = Vec::with_capacity(1 + 32 + 2 + snapshot_rev.len() + 32 + 4);
    payload.push(1);
    payload.extend_from_slice(&Sha256::digest(space_uri.as_bytes()));
    payload.extend_from_slice(&rev_len.to_be_bytes());
    payload.extend_from_slice(snapshot_rev.as_bytes());
    payload.extend_from_slice(commitment);
    payload.extend_from_slice(&offset.to_be_bytes());
    let tag = cursor_mac(key, &payload);
    payload.extend_from_slice(&tag);
    Ok(URL_SAFE_NO_PAD.encode(payload))
}

fn decode_inventory_cursor(
    key: &[u8; 32],
    space_uri: &str,
    cursor: &str,
) -> Result<InventoryCursor, InventoryFailure> {
    if cursor.is_empty() || cursor.len() > 512 {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor is not valid",
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| {
        inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor is not base64url",
        )
    })?;
    if bytes.len() < 1 + 32 + 2 + 1 + 32 + 4 + 32 {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor is truncated",
        ));
    }
    let (payload, tag) = bytes.split_at(bytes.len() - 32);
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    mac.update(INVENTORY_CURSOR_DOMAIN);
    mac.update(payload);
    if mac.verify_slice(tag).is_err() || payload[0] != 1 {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor authentication failed",
        ));
    }
    let expected_space = Sha256::digest(space_uri.as_bytes());
    if payload[1..33] != expected_space[..] {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor belongs to another Space",
        ));
    }
    let rev_len = u16::from_be_bytes([payload[33], payload[34]]) as usize;
    let rev_start = 35usize;
    let Some(rev_end) = rev_start.checked_add(rev_len) else {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor has an invalid shape",
        ));
    };
    let Some(expected_len) = rev_end.checked_add(32 + 4) else {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor has an invalid shape",
        ));
    };
    if rev_len == 0 || payload.len() != expected_len {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor has an invalid shape",
        ));
    }
    let snapshot_rev = std::str::from_utf8(&payload[rev_start..rev_end])
        .map_err(|_| {
            inventory_failure(
                StatusCode::BAD_REQUEST,
                "InvalidCursor",
                "inventory cursor revision is not UTF-8",
            )
        })?
        .to_owned();
    let commitment: [u8; 32] = payload[rev_end..rev_end + 32]
        .try_into()
        .expect("cursor commitment bounds checked");
    let offset = u32::from_be_bytes(
        payload[rev_end + 32..expected_len]
            .try_into()
            .expect("cursor offset bounds checked"),
    ) as usize;
    Ok(InventoryCursor {
        snapshot_rev,
        commitment,
        offset,
    })
}

async fn load_complete_writer_inventory(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    space_uri: &str,
) -> Result<(String, Vec<WriterRow>, [u8; 32]), InventoryFailure> {
    let mut tx = runtime.pool().begin().await.map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not begin inventory snapshot",
        )
    })?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| {
            inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "could not establish inventory snapshot",
            )
        })?;
    let status: Option<(Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT latest_space_rev, deleted_at FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(space_uri)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not read inventory snapshot revision",
        )
    })?;
    let Some((latest_space_rev, deleted_at)) = status else {
        return Err(inventory_failure(
            StatusCode::NOT_FOUND,
            "SpaceNotFound",
            "Space is not hosted here",
        ));
    };
    if deleted_at.is_some() {
        return Err(inventory_failure(
            StatusCode::GONE,
            "SpaceDeleted",
            "Space generation is closed",
        ));
    }
    let rows: Vec<WriterRow> = sqlx::query_as(
        "SELECT w.writer_did, w.repo_rev, w.space_rev, w.data_cid, w.removed_at \
           FROM chat.conversation_space_writers w \
          WHERE w.space_uri = $2 \
            AND w.removed_at IS NULL \
            AND ( \
                EXISTS ( \
                    SELECT 1 \
                      FROM chat.participants p \
                     WHERE p.conversation_id = $1 \
                       AND p.user_did = w.writer_did \
                       AND p.status IN ('active', 'left', 'removed') \
                ) \
                OR EXISTS ( \
                    SELECT 1 \
                      FROM chat.managed_space_members m \
                     WHERE m.space_uri = w.space_uri \
                       AND m.member_did = w.writer_did \
                       AND m.can_write = TRUE \
                ) \
            ) \
          ORDER BY w.writer_did ASC \
          LIMIT $3",
    )
    .bind(conversation_id)
    .bind(space_uri)
    .bind(MAX_SNAPSHOT_WRITERS + 1)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not read writer inventory",
        )
    })?;
    tx.commit().await.map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not finish inventory snapshot",
        )
    })?;
    if rows.len() as i64 > MAX_SNAPSHOT_WRITERS {
        return Err(inventory_failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "InventoryTooLarge",
            "writer inventory exceeds the supported snapshot size",
        ));
    }
    let snapshot_rev = latest_space_rev
        .or_else(|| rows.iter().map(|row| row.space_rev.clone()).max())
        .unwrap_or_else(|| EMPTY_SPACE_SNAPSHOT_REV.to_owned());
    if snapshot_rev.len() != 13 || decode_tid_micros(&snapshot_rev).is_none() {
        return Err(inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "Space snapshot revision is invalid",
        ));
    }
    if rows
        .iter()
        .any(|row| row.space_rev.as_str() > snapshot_rev.as_str())
    {
        return Err(inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "Space revision precedes a writer revision",
        ));
    }
    let commitment = inventory_commitment(&rows)?;
    Ok((snapshot_rev, rows, commitment))
}

fn writer_row_to_json(row: &WriterRow) -> Result<Value, StatusCode> {
    if row.removed_at.is_some() {
        Ok(json!({
            "$type": "com.atproto.space.defs#repoRemoved",
            "repo": &row.writer_did,
            "spaceRev": &row.space_rev,
        }))
    } else {
        let (Some(repo_rev), Some(data_cid)) = (row.repo_rev.as_deref(), row.data_cid.as_deref())
        else {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        };
        Ok(json!({
            "$type": "com.atproto.space.defs#repoWrite",
            "repo": &row.writer_did,
            "repoRev": repo_rev,
            "spaceRev": &row.space_rev,
            "data": { "$bytes": STANDARD.encode(data_cid) },
        }))
    }
}

async fn list_writers_snapshot(
    runtime: &SpaceHostRuntime,
    status: &SpaceStatusRow,
    headers: &HeaderMap,
    params: &BTreeMap<String, String>,
    space_uri: &str,
) -> Result<Response, InventoryFailure> {
    if params
        .keys()
        .any(|key| !matches!(key.as_str(), "space" | "cursor" | "limit"))
    {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unknown inventory parameter",
        ));
    }
    let accept_sig = headers
        .get(ACCEPT_SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            inventory_failure(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "inventory snapshot requires Accept-Signature",
            )
        })?;
    let (label, key_share) =
        parse_accept_signature(accept_sig, MacProfile::Commit).map_err(|_| {
            inventory_failure(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature commit MAC request",
            )
        })?;
    let shared_secret = decapsulate_p256(&runtime.kem_key().to_bytes().into(), &key_share)
        .map_err(|_| {
            inventory_failure(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature KEM key share",
            )
        })?;
    let limit = match params.get("limit") {
        None => 100,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=1000).contains(limit))
            .ok_or_else(|| {
                inventory_failure(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "limit must be 1..=1000",
                )
            })?,
    };
    let cursor = params
        .get("cursor")
        .map(|cursor| decode_inventory_cursor(runtime.inventory_cursor_key(), space_uri, cursor))
        .transpose()?;
    let (snapshot_rev, rows, commitment) =
        load_complete_writer_inventory(runtime, status.conversation_id, space_uri).await?;
    let offset = cursor.as_ref().map_or(0, |cursor| cursor.offset);
    if let Some(cursor) = cursor {
        if cursor.snapshot_rev != snapshot_rev || cursor.commitment != commitment {
            return Err(inventory_failure(
                StatusCode::CONFLICT,
                "SnapshotChanged",
                "writer inventory changed during pagination",
            ));
        }
    }
    if offset >= rows.len() && !(offset == 0 && rows.is_empty()) {
        return Err(inventory_failure(
            StatusCode::BAD_REQUEST,
            "InvalidCursor",
            "inventory cursor is past the terminal page",
        ));
    }
    let end = offset.saturating_add(limit).min(rows.len());
    let complete = end == rows.len();
    let mut repos = Vec::with_capacity(end.saturating_sub(offset));
    for row in &rows[offset..end] {
        repos.push(writer_row_to_json(row).map_err(|_| {
            inventory_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "malformed writer inventory row",
            )
        })?);
    }
    let mut output = json!({
        "repos": repos,
        "complete": complete,
        "commit": {
            "space": space_uri,
            "repo": &status.authority_did,
            "rev": &snapshot_rev,
            "ver": 1,
            "data": { "$bytes": STANDARD.encode(commitment) },
        },
    });
    if !complete {
        output["cursor"] = json!(encode_inventory_cursor(
            runtime.inventory_cursor_key(),
            space_uri,
            &snapshot_rev,
            &commitment,
            end,
        )?);
    }
    let mac_headers = sign_commit_mac(
        &shared_secret,
        &key_share,
        &label,
        space_uri,
        &status.authority_did,
        &snapshot_rev,
        &commitment,
    )
    .map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not authenticate inventory commitment",
        )
    })?;
    let mut response = (StatusCode::OK, Json(output)).into_response();
    mac_headers.apply_to(response.headers_mut()).map_err(|_| {
        inventory_failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "could not format inventory MAC headers",
        )
    })?;
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    Ok(response)
}

async fn list_writers(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    let Some(raw_space) = params.get("space").map(String::as_str) else {
        return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing space");
    };
    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();
    let (status, _claims) =
        match authenticate_credential_request(&runtime, &headers, space_uri).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    // An Accept-Signature commit-MAC request opts into the archive snapshot contract.
    if headers.contains_key(ACCEPT_SIGNATURE_HEADER) {
        return match list_writers_snapshot(&runtime, &status, &headers, &params, space_uri).await {
            Ok(response) => response,
            Err(error) => error.into_response(),
        };
    }

    let cursor = params.get("cursor").cloned();
    let limit = match params.get("limit") {
        None => 100_i64,
        Some(s) => match s.parse::<i64>().ok().filter(|n| (1..=1000).contains(n)) {
            Some(n) => n,
            None => {
                return xrpc_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "limit must be 1..=1000",
                )
            }
        },
    };
    let removed_cutoff =
        crate::sim_hooks::current_utc() - chrono::Duration::hours(REMOVED_WRITER_RETENTION_HOURS);

    // Historical writer inclusion: ('active', 'left', 'removed') in ascending spaceRev order,
    // plus explicitly removed writers (#repoRemoved) within 72h, strictly excluding 'pending' C33 targets!
    let rows: Vec<WriterRow> = match sqlx::query_as(
        "SELECT w.writer_did, w.repo_rev, w.space_rev, w.data_cid, w.removed_at \
           FROM chat.conversation_space_writers w \
          WHERE w.space_uri = $2 \
            AND ( \
                (w.removed_at IS NULL AND ( \
                    EXISTS ( \
                        SELECT 1 \
                          FROM chat.participants p \
                         WHERE p.conversation_id = $1 \
                           AND p.user_did = w.writer_did \
                           AND p.status IN ('active', 'left', 'removed') \
                    ) \
                    OR EXISTS ( \
                        SELECT 1 \
                          FROM chat.managed_space_members m \
                         WHERE m.space_uri = w.space_uri \
                           AND m.member_did = w.writer_did \
                           AND m.can_write = TRUE \
                    ) \
                )) \
                OR (w.removed_at IS NOT NULL AND w.removed_at > $5) \
            ) \
            AND ($3::TEXT IS NULL OR w.space_rev > $3) \
          ORDER BY w.space_rev ASC \
          LIMIT $4",
    )
    .bind(status.conversation_id)
    .bind(space_uri)
    .bind(cursor.as_deref())
    .bind(limit + 1)
    .bind(removed_cutoff)
    .fetch_all(runtime.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };

    let has_more = rows.len() as i64 > limit;
    let take_len = (limit as usize).min(rows.len());
    let next_cursor = if has_more {
        rows.get(take_len.saturating_sub(1))
            .map(|r| r.space_rev.clone())
    } else {
        None
    };

    let mut repos = Vec::with_capacity(take_len);
    for row in rows.iter().take(take_len) {
        match writer_row_to_json(row) {
            Ok(item) => repos.push(item),
            Err(status_code) => {
                return xrpc_err(
                    status_code,
                    "InternalServerError",
                    "malformed writer inventory row",
                )
            }
        }
    }

    let mut out = json!({ "repos": repos });
    if let Some(c) = next_cursor {
        out["cursor"] = json!(c);
    }
    let mut resp = (StatusCode::OK, Json(out)).into_response();
    resp.headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    resp
}

async fn get_space(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    let Some(raw_space) = params.get("space").map(String::as_str) else {
        return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing space");
    };
    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();
    let (status, _claims) =
        match authenticate_credential_request(&runtime, &headers, space_uri).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let members: Vec<String> = match sqlx::query_scalar(
        "SELECT did FROM ( \
             SELECT user_did AS did FROM chat.participants \
              WHERE conversation_id = $1 AND current_membership = TRUE AND status = 'active' \
             UNION \
             SELECT member_did AS did FROM chat.managed_space_members \
              WHERE space_uri = $2 AND can_read = TRUE \
         ) combined \
         ORDER BY did ASC",
    )
    .bind(status.conversation_id)
    .bind(space_uri)
    .fetch_all(runtime.pool())
    .await
    {
        Ok(m) => m,
        Err(e) => return space_storage_error(e),
    };

    let mut out = json!({
        "space": space_uri,
        "policy": {
            "$type": "blue.catbird.partridge.conversationPolicy",
            "authority": status.authority_did,
            "members": members,
        }
    });
    if let Some(rev) = status.latest_space_rev {
        out["latestSpaceRev"] = json!(rev);
    }
    (StatusCode::OK, Json(out)).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotifyRepoUpdateInput {
    space: String,
    repo: String,
    repo_rev: String,
    data: Value,
}

fn decode_32_byte_data(val: &Value) -> Option<[u8; 32]> {
    let b64 = val
        .get("$bytes")
        .and_then(Value::as_str)
        .or_else(|| val.as_str())?;
    // The reference PDS sends `$bytes` unpadded; see `atproto_bytes::decode_base64`.
    let bytes = crate::atproto_bytes::decode_base64(b64).ok()?;
    bytes.try_into().ok()
}

async fn notify_repo_update(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_did =
        match authenticate_service_jwt(&runtime, &headers, "com.atproto.space.notifyRepoUpdate")
            .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };

    let input: NotifyRepoUpdateInput = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    if caller_did != crate::identity::canonical_did(&input.repo) {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "notifyRepoUpdate issuer must match repo DID",
        );
    }

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    match has_space_write_access(
        runtime.pool(),
        status.conversation_id,
        space_uri,
        &caller_did,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            return xrpc_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "writer does not have write access to this Space",
            );
        }
        Err(resp) => return resp,
    }

    let now = crate::sim_hooks::current_utc();
    let now_sec = now.timestamp().max(0) as u64;
    let Some(repo_micros) = decode_tid_micros(&input.repo_rev) else {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid repoRev TID",
        );
    };
    if repo_micros > now_sec.saturating_add(300).saturating_mul(1_000_000) {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "FutureRev",
            "repoRev is too far in the future",
        );
    }

    let Some(data_cid) = decode_32_byte_data(&input.data) else {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "data must decode to 32 bytes",
        );
    };

    let mut tx = match runtime.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => return space_storage_error(e),
    };

    // Acquire parent conversation/generation/Space locks and shared grant lock
    // in canonical order before locking writer rows or mutating state.
    let locked = match lock_active_space_for_write(&mut tx, space_uri).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        lock_space_write_grant_and_verify(&mut tx, locked.conversation_id, space_uri, &caller_did)
            .await
    {
        return resp;
    }
    let prev_space_rev = locked.latest_space_rev;

    let existing_repo_rev: Option<String> = match sqlx::query_scalar(
        "SELECT repo_rev FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2 AND removed_at IS NULL \
          FOR UPDATE",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(v) => v.flatten(),
        Err(e) => return space_storage_error(e),
    };
    if let Some(prev_repo_rev) = existing_repo_rev {
        if input.repo_rev <= prev_repo_rev {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "FutureRev",
                "repoRev must be strictly monotonic",
            );
        }
    }

    let space_rev = runtime.next_monotonic_tid(now_sec, prev_space_rev.as_deref());

    if let Err(e) = sqlx::query(
        "INSERT INTO chat.conversation_space_writers ( \
             space_uri, writer_did, repo_rev, space_rev, prev_space_rev, data_cid, removed_at, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7) \
         ON CONFLICT (space_uri, writer_did) DO UPDATE SET \
             repo_rev = EXCLUDED.repo_rev, \
             space_rev = EXCLUDED.space_rev, \
             prev_space_rev = EXCLUDED.prev_space_rev, \
             data_cid = EXCLUDED.data_cid, \
             removed_at = NULL, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .bind(&input.repo_rev)
    .bind(&space_rev)
    .bind(prev_space_rev.as_deref())
    .bind(data_cid.as_slice())
    .bind(now)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = sqlx::query(
        "UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1",
    )
    .bind(space_uri)
    .bind(&space_rev)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = tx.commit().await {
        return space_storage_error(e);
    }

    // Post-commit best-effort fan-out to confirmed subscribers off the HTTP path (never inside open SQL tx, M-F04)
    runtime.enqueue_webhook_job(super::dispatcher::SpaceWebhookJob::RepoWrite {
        space_uri: space_uri.to_string(),
        writer_did: caller_did,
        repo_rev: input.repo_rev,
        space_rev: space_rev.clone(),
        prev_space_rev,
        data_cid,
    });

    (
        StatusCode::OK,
        Json(json!({
            "spaceRev": space_rev,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveWriterInput {
    space: String,
    repo: String,
}

async fn remove_writer(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_did = match authenticate_service_jwt(
        &runtime,
        &headers,
        "com.atproto.space.removeWriter",
    )
    .await
    {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    let input: RemoveWriterInput = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let writer_did = crate::identity::canonical_did(&input.repo).to_string();
    if caller_did != status.authority_did && caller_did != writer_did {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "only Space authority or self-removing account may remove writer",
        );
    }

    let mut tx = match runtime.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => return space_storage_error(e),
    };

    // Acquire parent conversation/generation/Space locks in canonical order before
    // computing `new_space_rev` or locking writer/record rows.
    let locked = match lock_active_space_for_write(&mut tx, space_uri).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let now = crate::sim_hooks::current_utc();
    let now_sec = now.timestamp().max(0) as u64;
    let prev_space_rev = locked.latest_space_rev;
    let new_space_rev = runtime.next_monotonic_tid(now_sec, prev_space_rev.as_deref());

    let updated = match sqlx::query(
        "UPDATE chat.conversation_space_writers \
            SET repo_rev = NULL, \
                data_cid = NULL, \
                prev_space_rev = $3, \
                space_rev = $4, \
                removed_at = $5, \
                updated_at = $5 \
          WHERE space_uri = $1 AND writer_did = $2 AND removed_at IS NULL",
    )
    .bind(space_uri)
    .bind(&writer_did)
    .bind(prev_space_rev.as_deref())
    .bind(&new_space_rev)
    .bind(now)
    .execute(&mut *tx)
    .await
    {
        Ok(res) => res.rows_affected(),
        Err(e) => return space_storage_error(e),
    };

    if let Err(e) = sqlx::query(
        "DELETE FROM chat.conversation_space_records WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(space_uri)
    .bind(&writer_did)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = recompute_space_archived_through_seq(
        &mut tx,
        space_uri,
        locked.conversation_id,
        locked.generation,
    )
    .await
    {
        return space_storage_error(e);
    }

    if updated > 0 {
        if let Err(e) = sqlx::query(
            "UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1",
        )
        .bind(space_uri)
        .bind(&new_space_rev)
        .execute(&mut *tx)
        .await
        {
            return space_storage_error(e);
        }
    }

    let mut revoked_jtis: Vec<String> = match sqlx::query_scalar(
        "UPDATE chat.space_credential_jtis \
            SET revoked_at = $3 \
          WHERE space_uri = $1 \
            AND writer_did = $2 \
            AND revoked_at IS NULL \
            AND expires_at > $3 \
      RETURNING jti",
    )
    .bind(space_uri)
    .bind(&writer_did)
    .bind(now)
    .fetch_all(&mut *tx)
    .await
    {
        Ok(jtis) => jtis,
        Err(e) => return space_storage_error(e),
    };
    revoked_jtis.sort_unstable();

    if let Err(e) = tx.commit().await {
        return space_storage_error(e);
    }

    if !revoked_jtis.is_empty() {
        runtime.enqueue_webhook_job(super::dispatcher::SpaceWebhookJob::RevokedJtis {
            space_uri: space_uri.to_string(),
            revoked_jtis,
        });
    }

    if updated > 0 {
        runtime.enqueue_webhook_job(super::dispatcher::SpaceWebhookJob::RepoRemoved {
            space_uri: space_uri.to_string(),
            writer_did,
            space_rev: new_space_rev,
            prev_space_rev,
        });
    }

    StatusCode::OK.into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManagedMemberInput {
    did: String,
    read: bool,
    write: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutMembersInput {
    space: String,
    members: Vec<ManagedMemberInput>,
}

async fn put_members(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_did =
        match authenticate_service_jwt(&runtime, &headers, "com.atproto.memberspace.putMembers")
            .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };

    let input: PutMembersInput = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    if input.members.len() > 1_000 {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "members batch exceeds 1000",
        );
    }

    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if caller_did != status.authority_did {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "only Space authority may mutate memberspace ACL",
        );
    }

    let mut normalized = Vec::with_capacity(input.members.len());
    for member in &input.members {
        let bare = crate::identity::canonical_did(&member.did).to_string();
        if bare != member.did || !wire::is_atproto_did(&bare) {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "member DID must be a canonical bare ATProto DID",
            );
        }
        normalized.push((bare, member.read, member.write));
    }

    let now = crate::sim_hooks::current_utc();
    let mut tx = match runtime.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => return space_storage_error(e),
    };
    for (did, can_read, can_write) in &normalized {
        if let Err(e) = sqlx::query(
            "INSERT INTO chat.managed_space_members (space_uri, member_did, can_read, can_write, updated_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (space_uri, member_did) DO UPDATE SET \
                 can_read = EXCLUDED.can_read, \
                 can_write = EXCLUDED.can_write, \
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(space_uri)
        .bind(did)
        .bind(*can_read)
        .bind(*can_write)
        .bind(now)
        .execute(&mut *tx)
        .await
        {
            return space_storage_error(e);
        }
    }
    if let Err(e) = tx.commit().await {
        return space_storage_error(e);
    }

    let revoked_dids: Vec<String> = normalized
        .into_iter()
        .filter_map(|(did, can_read, _)| (!can_read).then_some(did))
        .collect();
    if !revoked_dids.is_empty() {
        runtime.enqueue_webhook_job(
            super::dispatcher::SpaceWebhookJob::NotifyWithdrawnCredentials {
                conversation_id: status.conversation_id,
                generation: status.generation,
                target_dids: revoked_dids,
            },
        );
    }

    StatusCode::OK.into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RemoveMembersInput {
    space: String,
    dids: Vec<String>,
}

async fn remove_members(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_did =
        match authenticate_service_jwt(&runtime, &headers, "com.atproto.memberspace.removeMembers")
            .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };

    let input: RemoveMembersInput = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    if input.dids.len() > 1_000 {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "dids batch exceeds 1000",
        );
    }

    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if caller_did != status.authority_did {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "only Space authority may mutate memberspace ACL",
        );
    }

    let mut bare_dids = Vec::with_capacity(input.dids.len());
    for did in &input.dids {
        let bare = crate::identity::canonical_did(did).to_string();
        if bare != *did || !wire::is_atproto_did(&bare) {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "member DID must be a canonical bare ATProto DID",
            );
        }
        bare_dids.push(bare);
    }

    if !bare_dids.is_empty() {
        if let Err(e) = sqlx::query(
            "DELETE FROM chat.managed_space_members WHERE space_uri = $1 AND member_did = ANY($2)",
        )
        .bind(space_uri)
        .bind(&bare_dids)
        .execute(runtime.pool())
        .await
        {
            return space_storage_error(e);
        }
    }

    if !bare_dids.is_empty() {
        runtime.enqueue_webhook_job(
            super::dispatcher::SpaceWebhookJob::NotifyWithdrawnCredentials {
                conversation_id: status.conversation_id,
                generation: status.generation,
                target_dids: bare_dids,
            },
        );
    }

    StatusCode::OK.into_response()
}

#[derive(Debug, FromRow)]
struct ManagedMemberRow {
    did: String,
    can_read: bool,
    can_write: bool,
}

async fn list_members(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    if params
        .keys()
        .any(|k| !matches!(k.as_str(), "space" | "cursor" | "limit"))
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unknown listMembers query parameter",
        );
    }
    let Some(raw_space) = params.get("space").map(String::as_str) else {
        return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing space");
    };
    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let auth_is_bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim_start().starts_with("Bearer "));

    let status = if auth_is_bearer {
        let caller_did = match authenticate_service_jwt(
            &runtime,
            &headers,
            "com.atproto.memberspace.listMembers",
        )
        .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };
        let s = match load_active_space_status(runtime.pool(), space_uri).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if caller_did != s.authority_did {
            match has_space_read_access(runtime.pool(), s.conversation_id, space_uri, &caller_did)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    return xrpc_err(
                        StatusCode::FORBIDDEN,
                        "NotAuthorized",
                        "caller is not authorized to list members of this Space",
                    );
                }
                Err(resp) => return resp,
            }
        }
        s
    } else {
        match authenticate_credential_request(&runtime, &headers, space_uri).await {
            Ok((s, _)) => s,
            Err(resp) => return resp,
        }
    };

    let limit = match params.get("limit") {
        None => 100_i64,
        Some(s) => match s.parse::<i64>().ok().filter(|n| (1..=1000).contains(n)) {
            Some(n) => n,
            None => {
                return xrpc_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "limit must be 1..=1000",
                );
            }
        },
    };
    let cursor = params.get("cursor").cloned();

    let rows: Vec<ManagedMemberRow> = match sqlx::query_as(
        "SELECT combined.did, \
                BOOL_OR(combined.can_read) AS can_read, \
                BOOL_OR(combined.can_write) AS can_write \
           FROM ( \
               SELECT p.user_did AS did, TRUE AS can_read, TRUE AS can_write \
                 FROM chat.participants p \
                WHERE p.conversation_id = $1 \
                  AND p.current_membership = TRUE \
                  AND p.status = 'active' \
               UNION ALL \
               SELECT m.member_did AS did, m.can_read, m.can_write \
                 FROM chat.managed_space_members m \
                WHERE m.space_uri = $2 \
           ) combined \
          WHERE ($3::TEXT IS NULL OR combined.did > $3) \
          GROUP BY combined.did \
          ORDER BY combined.did ASC \
          LIMIT $4",
    )
    .bind(status.conversation_id)
    .bind(space_uri)
    .bind(cursor.as_deref())
    .bind(limit + 1)
    .fetch_all(runtime.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };

    let has_more = rows.len() as i64 > limit;
    let take_len = (limit as usize).min(rows.len());
    let next_cursor = if has_more {
        rows.get(take_len.saturating_sub(1)).map(|r| r.did.clone())
    } else {
        None
    };

    let members: Vec<Value> = rows
        .into_iter()
        .take(take_len)
        .map(|r| {
            json!({
                "did": r.did,
                "read": r.can_read,
                "write": r.can_write,
            })
        })
        .collect();

    let mut out = json!({ "members": members });
    if let Some(c) = next_cursor {
        out["cursor"] = json!(c);
    }
    (StatusCode::OK, Json(out)).into_response()
}

async fn check_access(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    if params
        .keys()
        .any(|k| !matches!(k.as_str(), "space" | "repo" | "clientId"))
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unknown checkAccess query parameter",
        );
    }
    let Some(raw_space) = params.get("space").map(String::as_str) else {
        return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing space");
    };

    let caller_did =
        match authenticate_service_jwt(&runtime, &headers, "com.atproto.managedspace.checkAccess")
            .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };

    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let not_authorized = || {
        xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not authorized to check access for this Space",
        )
    };

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => {
            if resp.status() == StatusCode::INTERNAL_SERVER_ERROR
                || caller_did == runtime.authority_did()
            {
                return resp;
            }
            return not_authorized();
        }
    };

    if caller_did != status.authority_did {
        match has_space_read_access(
            runtime.pool(),
            status.conversation_id,
            space_uri,
            &caller_did,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return not_authorized(),
            Err(resp) => return resp,
        }
    }

    if let Some(client_id) = params.get("clientId") {
        let valid_client = url::Url::parse(client_id)
            .ok()
            .is_some_and(|u| u.scheme() == "https" && u.as_str() == client_id);
        if !valid_client {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "clientId must be a canonical https URL",
            );
        }
    }

    let (can_read, can_write) = if let Some(raw_repo) = params.get("repo") {
        let bare = crate::identity::canonical_did(raw_repo);
        if bare != raw_repo || !wire::is_atproto_did(bare) {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "repo must be a canonical bare ATProto DID",
            );
        }
        let r = match has_space_read_access(runtime.pool(), status.conversation_id, space_uri, bare)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let w =
            match has_space_write_access(runtime.pool(), status.conversation_id, space_uri, bare)
                .await
            {
                Ok(v) => v,
                Err(resp) => return resp,
            };
        (r, w)
    } else {
        (false, false)
    };

    (
        StatusCode::OK,
        Json(json!({
            "read": can_read,
            "write": can_write,
        })),
    )
        .into_response()
}

fn write_dagcbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let tag = major << 5;
    if val < 24 {
        out.push(tag | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(tag | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(tag | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(tag | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(tag | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_atproto_json_item(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err("record nesting depth exceeds 64".into());
    }
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_dagcbor_head(out, 0, u);
            } else if let Some(i) = n.as_i64() {
                let mag = (-1i128 - (i as i128)) as u64;
                write_dagcbor_head(out, 1, mag);
            } else {
                return Err("floating-point values are forbidden in ATProto DAG-CBOR".into());
            }
        }
        Value::String(s) => {
            write_dagcbor_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(arr) => {
            write_dagcbor_head(out, 4, arr.len() as u64);
            for item in arr {
                encode_atproto_json_item(item, out, depth + 1)?;
            }
        }
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(b64_val) = map.get("$bytes") {
                    let Some(b64) = b64_val.as_str() else {
                        return Err("$bytes value must be a base64 string".into());
                    };
                    let raw = crate::atproto_bytes::decode_base64(b64)
                        .map_err(|e| format!("invalid $bytes base64: {e}"))?;
                    write_dagcbor_head(out, 2, raw.len() as u64);
                    out.extend_from_slice(&raw);
                    return Ok(());
                }
                if let Some(link_val) = map.get("$link") {
                    let Some(cid_str) = link_val.as_str() else {
                        return Err("$link value must be a CID string".into());
                    };
                    let parsed: cid::Cid = cid_str
                        .parse()
                        .map_err(|e| format!("invalid $link CID: {e}"))?;
                    write_dagcbor_head(out, 6, 42);
                    let raw = parsed.to_bytes();
                    write_dagcbor_head(out, 2, (raw.len() + 1) as u64);
                    out.push(0x00);
                    out.extend_from_slice(&raw);
                    return Ok(());
                }
            }
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes())));
            write_dagcbor_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                write_dagcbor_head(out, 3, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                encode_atproto_json_item(v, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn atproto_json_to_canonical_dagcbor(record: &Value) -> Result<Vec<u8>, String> {
    if !record.is_object() {
        return Err("record must be a JSON object".into());
    }
    let mut out = Vec::new();
    encode_atproto_json_item(record, &mut out, 0)?;
    if out.is_empty() || out.len() > MAX_RECORD_BYTES {
        return Err(format!("encoded record exceeds {MAX_RECORD_BYTES} bytes"));
    }
    decode_record(&out)?;
    Ok(out)
}

fn decode_record(bytes: &[u8]) -> Result<petrel_core::Value, String> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err("record exceeds 1 MiB".into());
    }
    let value =
        petrel_core::dagcbor::decode_with(bytes, petrel_core::dagcbor::Limits::REPOSITORY_BLOCK)
            .map_err(|e| e.to_string())?;
    if !matches!(value, petrel_core::Value::Object(_)) {
        return Err("record must be a map".into());
    }
    Ok(value)
}

fn encode_repo_archive(
    space: &SpaceRef,
    repo: &str,
    rev: &str,
    expected: &[u8; 32],
    rows: Vec<(String, String, Vec<u8>)>,
) -> Result<Vec<u8>, String> {
    let mut records = Vec::with_capacity(rows.len());
    for (collection, key, bytes) in rows {
        records.push((format!("{collection}/{key}"), decode_record(&bytes)?));
    }
    let borrowed: Vec<_> = records
        .iter()
        .map(|(path, value)| (path.as_str(), value))
        .collect();
    let archive = petrel_spaces::write_star_repo(
        space,
        &Did::parse(repo).map_err(|e| e.to_string())?,
        &Tid::parse(rev).map_err(|e| e.to_string())?,
        &borrowed,
    )
    .map_err(|e| e.to_string())?;
    let metadata = petrel_spaces::read_star_metadata(&archive).map_err(|e| e.to_string())?;
    if &metadata.data != expected {
        return Err("stored repository commitment does not match records".into());
    }
    Ok(archive)
}

fn canonical_dagcbor_to_atproto_json(bytes: &[u8]) -> Result<Value, String> {
    let data = decode_record(bytes)?;
    serde_json::to_value(data).map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutSpaceRecordInput {
    repo: String,
    space: String,
    collection: String,
    rkey: String,
    record: Value,
    // Accepted by deny_unknown_fields for ATProto putRecord wire compatibility.
    #[allow(dead_code)]
    validate: Option<bool>,
}

async fn put_record(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_did =
        match authenticate_service_jwt(&runtime, &headers, "com.atproto.space.putRecord").await {
            Ok(d) => d,
            Err(resp) => return resp,
        };

    let input: PutSpaceRecordInput = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    let parsed_space = match parse_canonical_space_uri(&input.space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let repo_did = crate::identity::canonical_did(&input.repo).to_string();
    if repo_did != input.repo || !wire::is_atproto_did(&repo_did) {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "repo must be a canonical bare ATProto DID",
        );
    }
    if caller_did != repo_did {
        return xrpc_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "putRecord issuer must match repo DID",
        );
    }
    if Nsid::parse(&input.collection).is_err()
        || input.collection.starts_with("com.atproto.space.")
        || RecordKey::parse(&input.rkey).is_err()
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid collection NSID or record key",
        );
    }

    let record_uri =
        match wire::record_uri(&parsed_space, &repo_did, &input.collection, &input.rkey) {
            Ok(u) => u,
            Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
        };

    let status = match load_active_space_status(runtime.pool(), space_uri).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match has_space_write_access(
        runtime.pool(),
        status.conversation_id,
        space_uri,
        &caller_did,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            return xrpc_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "writer does not have write access to this Space",
            );
        }
        Err(resp) => return resp,
    }

    let record_cbor = match atproto_json_to_canonical_dagcbor(&input.record) {
        Ok(b) => b,
        Err(msg) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", msg),
    };
    let record_cid = petrel_core::Cid::for_dag_cbor(&record_cbor);
    let record_cid_str = record_cid.to_string();

    let now = crate::sim_hooks::current_utc();
    let now_sec = now.timestamp().max(0) as u64;

    let mut tx = match runtime.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => return space_storage_error(e),
    };

    // Acquire parent conversation/generation/Space locks and shared grant lock
    // in canonical order before locking writer/record rows or mutating state.
    let locked = match lock_active_space_for_write(&mut tx, space_uri).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) =
        lock_space_write_grant_and_verify(&mut tx, locked.conversation_id, space_uri, &caller_did)
            .await
    {
        return resp;
    }
    let prev_space_rev = locked.latest_space_rev;

    let prev_repo_rev: Option<String> = match sqlx::query_scalar(
        "SELECT repo_rev FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2 AND removed_at IS NULL \
          FOR UPDATE",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(v) => v.flatten(),
        Err(e) => return space_storage_error(e),
    };

    let repo_rev = runtime.next_monotonic_tid(now_sec, prev_repo_rev.as_deref());
    let space_rev = runtime.next_monotonic_tid(now_sec, prev_space_rev.as_deref());

    let limits = runtime.limits();
    let existing_record_bytes: Option<i64> = match sqlx::query_scalar(
        "SELECT octet_length(record_cbor)::BIGINT \
           FROM chat.conversation_space_records \
          WHERE space_uri = $1 AND writer_did = $2 AND collection = $3 AND rkey = $4",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .bind(&input.collection)
    .bind(&input.rkey)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(v) => v,
        Err(e) => return space_storage_error(e),
    };

    let (writer_records, writer_bytes, space_records, space_bytes): (i64, i64, i64, i64) =
        match sqlx::query_as(
            "SELECT \
                 COUNT(*) FILTER (WHERE writer_did = $2)::BIGINT, \
                 COALESCE(SUM(octet_length(record_cbor)) FILTER (WHERE writer_did = $2), 0)::BIGINT, \
                 COUNT(*)::BIGINT, \
                 COALESCE(SUM(octet_length(record_cbor)), 0)::BIGINT \
               FROM chat.conversation_space_records \
              WHERE space_uri = $1",
        )
        .bind(space_uri)
        .bind(&caller_did)
        .fetch_one(&mut *tx)
        .await
        {
            Ok(v) => v,
            Err(e) => return space_storage_error(e),
        };

    let added_records: u64 = if existing_record_bytes.is_some() {
        0
    } else {
        1
    };
    let existing_bytes: u64 = existing_record_bytes.unwrap_or(0).max(0) as u64;
    let new_bytes: u64 = record_cbor.len() as u64;

    let next_writer_records = (writer_records.max(0) as u64).saturating_add(added_records);
    let next_writer_bytes = (writer_bytes.max(0) as u64)
        .saturating_sub(existing_bytes)
        .saturating_add(new_bytes);
    let next_space_records = (space_records.max(0) as u64).saturating_add(added_records);
    let next_space_bytes = (space_bytes.max(0) as u64)
        .saturating_sub(existing_bytes)
        .saturating_add(new_bytes);

    if next_writer_records > limits.max_writer_records {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "QuotaExceeded",
            format!(
                "writer record quota exceeded ({next_writer_records} > {})",
                limits.max_writer_records
            ),
        );
    }
    if next_writer_bytes > limits.max_writer_bytes {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "QuotaExceeded",
            format!(
                "writer byte quota exceeded ({next_writer_bytes} > {} bytes)",
                limits.max_writer_bytes
            ),
        );
    }
    if next_space_records > limits.max_space_records {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "QuotaExceeded",
            format!(
                "Space record quota exceeded ({next_space_records} > {})",
                limits.max_space_records
            ),
        );
    }
    if next_space_bytes > limits.max_space_bytes {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "QuotaExceeded",
            format!(
                "Space byte quota exceeded ({next_space_bytes} > {} bytes)",
                limits.max_space_bytes
            ),
        );
    }

    // Hosted putRecord proves only that an authenticated writer supplied these
    // bytes. The payload and commitment witness are hidden inside MEK ciphertext,
    // so neither a receipt, envelope signature, nor redaction proves that a stored
    // item contains the accepted application payload. A reviewed evidence path
    // must populate coverage after verifying that relation; direct writes remain
    // deliberately fail-closed.
    let verified_archived_seqs: Vec<i64> = Vec::new();

    if let Err(e) = sqlx::query(
        "INSERT INTO chat.conversation_space_records ( \
             space_uri, writer_did, collection, rkey, cid, record_cbor, repo_rev, archived_seqs, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (space_uri, writer_did, collection, rkey) DO UPDATE SET \
             cid = EXCLUDED.cid, \
             record_cbor = EXCLUDED.record_cbor, \
             repo_rev = EXCLUDED.repo_rev, \
             archived_seqs = EXCLUDED.archived_seqs, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .bind(&input.collection)
    .bind(&input.rkey)
    .bind(&record_cid_str)
    .bind(&record_cbor)
    .bind(&repo_rev)
    .bind(&verified_archived_seqs)
    .bind(now)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = recompute_space_archived_through_seq(
        &mut tx,
        space_uri,
        locked.conversation_id,
        locked.generation,
    )
    .await
    {
        return space_storage_error(e);
    }

    let all_records: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT collection, rkey, cid \
           FROM chat.conversation_space_records \
          WHERE space_uri = $1 AND writer_did = $2 \
          ORDER BY collection ASC, rkey ASC",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .fetch_all(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };

    let mut lt = LtHash::new();
    for (col, rk, cid_s) in &all_records {
        let Ok(parsed_cid) = cid_s.parse::<cid::Cid>() else {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "stored record CID is malformed",
            );
        };
        lt.add_entry(&format!("{col}/{rk}"), &parsed_cid.to_string());
    }
    let data_cid = lt.digest();

    if let Err(e) = sqlx::query(
        "INSERT INTO chat.conversation_space_writers ( \
             space_uri, writer_did, repo_rev, space_rev, prev_space_rev, data_cid, removed_at, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7) \
         ON CONFLICT (space_uri, writer_did) DO UPDATE SET \
             repo_rev = EXCLUDED.repo_rev, \
             space_rev = EXCLUDED.space_rev, \
             prev_space_rev = EXCLUDED.prev_space_rev, \
             data_cid = EXCLUDED.data_cid, \
             removed_at = NULL, \
             updated_at = EXCLUDED.updated_at",
    )
    .bind(space_uri)
    .bind(&caller_did)
    .bind(&repo_rev)
    .bind(&space_rev)
    .bind(prev_space_rev.as_deref())
    .bind(data_cid.as_slice())
    .bind(now)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = sqlx::query(
        "UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1",
    )
    .bind(space_uri)
    .bind(&space_rev)
    .execute(&mut *tx)
    .await
    {
        return space_storage_error(e);
    }

    if let Err(e) = tx.commit().await {
        return space_storage_error(e);
    }

    runtime.enqueue_webhook_job(super::dispatcher::SpaceWebhookJob::RepoWrite {
        space_uri: space_uri.to_string(),
        writer_did: caller_did,
        repo_rev,
        space_rev,
        prev_space_rev,
        data_cid,
    });

    (
        StatusCode::OK,
        Json(json!({
            "uri": record_uri,
            "cid": record_cid_str,
            "validationStatus": "unknown",
        })),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
async fn authenticate_space_repo_read(
    runtime: &SpaceHostRuntime,
    headers: &HeaderMap,
    space_uri: &str,
    repo_did: &str,
    expected_lxm: &str,
) -> Result<SpaceStatusRow, Response> {
    let auth_is_bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim_start().starts_with("Bearer "));

    if auth_is_bearer {
        let caller_did = authenticate_service_jwt(runtime, headers, expected_lxm).await?;
        let status = load_active_space_status(runtime.pool(), space_uri).await?;
        if caller_did != status.authority_did
            && !has_space_read_access(
                runtime.pool(),
                status.conversation_id,
                space_uri,
                &caller_did,
            )
            .await?
        {
            return Err(xrpc_err(
                StatusCode::FORBIDDEN,
                "AccountNotAuthorized",
                "caller does not have read access to this Space",
            ));
        }
        Ok(status)
    } else {
        let (status, _) = authenticate_credential_request_allowing_repo_audience(
            runtime,
            headers,
            space_uri,
            Some(repo_did),
        )
        .await?;
        Ok(status)
    }
}

async fn get_record(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    if params
        .keys()
        .any(|k| !matches!(k.as_str(), "space" | "repo" | "collection" | "rkey"))
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unknown getRecord query parameter",
        );
    }
    let (Some(raw_space), Some(raw_repo), Some(collection), Some(rkey)) = (
        params.get("space").map(String::as_str),
        params.get("repo").map(String::as_str),
        params.get("collection").map(String::as_str),
        params.get("rkey").map(String::as_str),
    ) else {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing required getRecord query parameter",
        );
    };

    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let repo_did = crate::identity::canonical_did(raw_repo);
    if repo_did != raw_repo
        || !wire::is_atproto_did(repo_did)
        || Nsid::parse(collection).is_err()
        || RecordKey::parse(rkey).is_err()
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid repo, collection, or rkey",
        );
    }
    let record_uri = match wire::record_uri(&parsed_space, repo_did, collection, rkey) {
        Ok(u) => u,
        Err(e) => return xrpc_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    if let Err(resp) = authenticate_space_repo_read(
        &runtime,
        &headers,
        space_uri,
        repo_did,
        "com.atproto.space.getRecord",
    )
    .await
    {
        return resp;
    }

    let requested_mac = if let Some(raw_sig) = headers.get(ACCEPT_SIGNATURE_HEADER) {
        let Ok(sig_str) = raw_sig.to_str() else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "non-ASCII Accept-Signature header",
            );
        };
        let Ok((label, key_share)) = parse_accept_signature(sig_str, MacProfile::Record) else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature record MAC request",
            );
        };
        let Ok(shared_secret) = decapsulate_p256(&runtime.kem_key().to_bytes().into(), &key_share)
        else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature KEM key share",
            );
        };
        Some((label, key_share, shared_secret))
    } else {
        None
    };

    let row: Option<(String, Vec<u8>)> = match sqlx::query_as(
        "SELECT cid, record_cbor FROM chat.conversation_space_records \
          WHERE space_uri = $1 AND writer_did = $2 AND collection = $3 AND rkey = $4",
    )
    .bind(space_uri)
    .bind(repo_did)
    .bind(collection)
    .bind(rkey)
    .fetch_optional(runtime.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };
    let Some((cid, record_cbor)) = row else {
        return xrpc_err(
            StatusCode::NOT_FOUND,
            "RecordNotFound",
            format!("record not found: {record_uri}"),
        );
    };

    let value = match canonical_dagcbor_to_atproto_json(&record_cbor) {
        Ok(v) => v,
        Err(e) => {
            return xrpc_err(StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError", e);
        }
    };

    let mut response = (
        StatusCode::OK,
        Json(json!({
            "uri": record_uri,
            "cid": cid,
            "value": value,
        })),
    )
        .into_response();

    if let Some((label, key_share, shared_secret)) = requested_mac {
        let Ok(mac_headers) =
            sign_record_mac(&shared_secret, &key_share, &label, &record_uri, &cid)
        else {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "failed to sign record MAC",
            );
        };
        if mac_headers.apply_to(response.headers_mut()).is_err() {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "failed to apply record MAC headers",
            );
        }
    }
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    response
}

async fn get_repo(
    State(runtime): State<Arc<SpaceHostRuntime>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    if params
        .keys()
        .any(|k| !matches!(k.as_str(), "space" | "repo"))
    {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unknown getRepo query parameter",
        );
    }
    let (Some(raw_space), Some(raw_repo)) = (
        params.get("space").map(String::as_str),
        params.get("repo").map(String::as_str),
    ) else {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing space or repo parameter",
        );
    };

    let parsed_space = match parse_canonical_space_uri(raw_space, runtime.authority_did()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let space_uri = parsed_space.as_str();

    let repo_did = crate::identity::canonical_did(raw_repo);
    if repo_did != raw_repo || !wire::is_atproto_did(repo_did) {
        return xrpc_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "repo must be a canonical bare ATProto DID",
        );
    }

    if let Err(resp) = authenticate_space_repo_read(
        &runtime,
        &headers,
        space_uri,
        repo_did,
        "com.atproto.space.getRepo",
    )
    .await
    {
        return resp;
    }

    let requested_mac = if let Some(raw_sig) = headers.get(ACCEPT_SIGNATURE_HEADER) {
        let Ok(sig_str) = raw_sig.to_str() else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "non-ASCII Accept-Signature header",
            );
        };
        let Ok((label, key_share)) = parse_accept_signature(sig_str, MacProfile::Commit) else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature commit MAC request",
            );
        };
        let Ok(shared_secret) = decapsulate_p256(&runtime.kem_key().to_bytes().into(), &key_share)
        else {
            return xrpc_err(
                StatusCode::BAD_REQUEST,
                "InvalidSpaceMac",
                "invalid Accept-Signature KEM key share",
            );
        };
        Some((label, key_share, shared_secret))
    } else {
        None
    };

    let writer_row: Option<(Option<String>, Option<Vec<u8>>)> = match sqlx::query_as(
        "SELECT repo_rev, data_cid FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2 AND removed_at IS NULL",
    )
    .bind(space_uri)
    .bind(repo_did)
    .fetch_optional(runtime.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };
    let Some((Some(repo_rev), Some(raw_data_cid))) = writer_row else {
        return xrpc_err(
            StatusCode::NOT_FOUND,
            "RepoNotFound",
            format!("no active hosted Space repository for {repo_did}"),
        );
    };
    let Ok(data_32): Result<[u8; 32], _> = raw_data_cid.as_slice().try_into() else {
        return xrpc_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "writer data_cid is not 32 bytes",
        );
    };

    let Some(_export_permit) = runtime.try_acquire_export_permit() else {
        let mut resp = xrpc_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ExportOverloaded",
            "too many concurrent Space repository exports in flight; retry shortly",
        );
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        );
        return resp;
    };

    let limits = runtime.limits();
    let (repo_record_count, repo_total_bytes): (i64, i64) = match sqlx::query_as(
        "SELECT COUNT(*)::BIGINT, COALESCE(SUM(octet_length(record_cbor)), 0)::BIGINT \
           FROM chat.conversation_space_records \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(space_uri)
    .bind(repo_did)
    .fetch_one(runtime.pool())
    .await
    {
        Ok(v) => v,
        Err(e) => return space_storage_error(e),
    };
    let repo_record_count = repo_record_count.max(0) as u64;
    let repo_total_bytes = repo_total_bytes.max(0) as u64;
    if repo_record_count > limits.max_export_records {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "RepoTooLarge",
            format!(
                "repository record count exceeds export cap ({repo_record_count} > {})",
                limits.max_export_records
            ),
        );
    }
    if repo_total_bytes > limits.max_export_bytes {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "RepoTooLarge",
            format!(
                "repository size exceeds export cap ({repo_total_bytes} > {} bytes)",
                limits.max_export_bytes
            ),
        );
    }

    let fetch_limit =
        i64::try_from(limits.max_export_records.saturating_add(1)).unwrap_or(i64::MAX);
    let record_rows: Vec<(String, String, Vec<u8>)> = match sqlx::query_as(
        "SELECT collection, rkey, record_cbor \
           FROM chat.conversation_space_records \
          WHERE space_uri = $1 AND writer_did = $2 \
          ORDER BY collection ASC, rkey ASC \
          LIMIT $3",
    )
    .bind(space_uri)
    .bind(repo_did)
    .bind(fetch_limit)
    .fetch_all(runtime.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => return space_storage_error(e),
    };
    let fetched_bytes: u64 = record_rows.iter().fold(0u64, |acc, (_, _, cbor)| {
        acc.saturating_add(cbor.len() as u64)
    });
    if (record_rows.len() as u64) > limits.max_export_records
        || fetched_bytes > limits.max_export_bytes
    {
        return xrpc_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "RepoTooLarge",
            "repository exceeds export cap",
        );
    }

    let star_bytes =
        match encode_repo_archive(&parsed_space, repo_did, &repo_rev, &data_32, record_rows) {
            Ok(b) => b,
            Err(e) => {
                return xrpc_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                );
            }
        };

    let mut response = (StatusCode::OK, star_bytes).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.dasl.star"),
    );

    if let Some((label, key_share, shared_secret)) = requested_mac {
        let Ok(mac_headers) = sign_commit_mac(
            &shared_secret,
            &key_share,
            &label,
            space_uri,
            repo_did,
            &repo_rev,
            &data_32,
        ) else {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "failed to sign commit MAC",
            );
        };
        if mac_headers.apply_to(response.headers_mut()).is_err() {
            return xrpc_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "failed to apply commit MAC headers",
            );
        }
    }
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sim_hooks::{scope_ds_clock, with_ds_clock, ManualDsClock},
        space_host::SpaceHostConfig,
    };
    use axum::{body::Body, http::Request};
    use p256::ecdsa::SigningKey;
    use tower::ServiceExt;

    /// `notifyRepoUpdate.data` is a 32-byte commitment. The reference PDS sends it as
    /// unpadded base64 (43 characters); production refused it with
    /// "data must decode to 32 bytes" on 2026-11-20.
    #[test]
    fn notify_data_decodes_as_the_reference_pds_sends_it() {
        let commitment = [0x5Au8; 32];
        let unpadded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(commitment);
        let padded = STANDARD.encode(commitment);
        assert_eq!(unpadded.len(), 43);

        assert_eq!(
            decode_32_byte_data(&json!({ "$bytes": unpadded })),
            Some(commitment)
        );
        assert_eq!(
            decode_32_byte_data(&json!({ "$bytes": padded })),
            Some(commitment)
        );
        assert_eq!(decode_32_byte_data(&json!(unpadded)), Some(commitment));
        // Still 32 bytes exactly, and still base64.
        assert_eq!(
            decode_32_byte_data(&json!({ "$bytes": STANDARD.encode([0u8; 31]) })),
            None
        );
        assert_eq!(
            decode_32_byte_data(&json!({ "$bytes": "not base64!" })),
            None
        );
    }

    /// A record value read back from a writer's PDS is re-encoded to DAG-CBOR to check its
    /// CID. The bytes are the same whichever way the PDS spelled them.
    #[test]
    fn record_bytes_encode_the_same_with_or_without_padding() {
        let raw = b"sealed batch bytes!!";
        let unpadded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw);
        let padded = STANDARD.encode(raw);
        assert_ne!(unpadded, padded, "the fixture must exercise padding");

        let mut from_unpadded = Vec::new();
        encode_atproto_json_item(
            &json!({ "ct": { "$bytes": unpadded } }),
            &mut from_unpadded,
            0,
        )
        .expect("unpadded $bytes is valid");
        let mut from_padded = Vec::new();
        encode_atproto_json_item(&json!({ "ct": { "$bytes": padded } }), &mut from_padded, 0)
            .expect("padded $bytes is valid");

        assert_eq!(from_unpadded, from_padded);
    }

    #[tokio::test]
    async fn space_host_router_uses_runtime_clock_for_service_auth() {
        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/space_clock_test")
            .unwrap();
        let authority = "did:web:space-clock.test";
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::for_test(
                    authority.to_string(),
                    SigningKey::from_slice(&[1; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );
        let jwt = with_ds_clock(clock, || {
            runtime
                .mint_service_jwt(authority, "com.atproto.space.notifyRepoUpdate")
                .unwrap()
        });
        let request = Request::builder()
            .method("POST")
            .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
            .header("authorization", format!("Bearer {jwt}"))
            .body(Body::from("{"))
            .unwrap();
        let ambient = Arc::new(ManualDsClock::new(now + chrono::Duration::days(1)));
        let response = scope_ds_clock(
            ambient.clone(),
            space_host_router(runtime.clone()).oneshot(request),
        )
        .await
        .unwrap();

        // With `runtime.clock()` scoped by `ClockScoped`, the JWT passes time,
        // audience, and signature verification and proceeds to the `auth_jti_nonce`
        // replay store (which fails to connect on the lazy test pool, rather than
        // returning `401 TokenExpired` under the ambient +1 day clock).
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let error: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error["error"], "InternalServerError");
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|m| m.contains("shared jti store failed")),
            "expected replay-store failure after passing clock check, got: {error}"
        );

        // Conversely, a JWT expired under `runtime.clock()` is rejected before touching the DB.
        let expired_jwt = with_ds_clock(
            Arc::new(ManualDsClock::new(now - chrono::Duration::seconds(120))),
            || {
                runtime
                    .mint_service_jwt(authority, "com.atproto.space.notifyRepoUpdate")
                    .unwrap()
            },
        );
        let expired_request = Request::builder()
            .method("POST")
            .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
            .header("authorization", format!("Bearer {expired_jwt}"))
            .body(Body::from("{"))
            .unwrap();
        let expired_response =
            scope_ds_clock(ambient, space_host_router(runtime).oneshot(expired_request))
                .await
                .unwrap();
        assert_eq!(expired_response.status(), StatusCode::UNAUTHORIZED);
        let expired_bytes = axum::body::to_bytes(expired_response.into_body(), 1024)
            .await
            .unwrap();
        let expired_error: Value = serde_json::from_slice(&expired_bytes).unwrap();
        assert_eq!(expired_error["error"], "TokenExpired");
    }

    #[tokio::test]
    async fn space_host_service_auth_accepts_atproto_pds_and_rejects_wrong_audiences() {
        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/space_aud_test")
            .unwrap();
        let authority = "did:web:space-aud.test";
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::for_test(
                    authority.to_string(),
                    SigningKey::from_slice(&[7; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );
        let app = space_host_router(runtime.clone());

        for accepted_aud in [
            format!("{authority}#atproto_pds"),
            format!("{authority}#atproto_mls"),
            format!("{authority}#atproto_space_host"),
            format!("{authority}#atproto_space"),
            authority.to_string(),
        ] {
            let jwt = with_ds_clock(clock.clone(), || {
                runtime
                    .mint_service_jwt(&accepted_aud, "com.atproto.space.notifyRepoUpdate")
                    .unwrap()
            });
            let req = Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from("{}"))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "expected aud={accepted_aud} to pass JWT verification and reach replay store"
            );
            let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            let error: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(error["error"], "InternalServerError");
            assert!(
                error["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("shared jti store failed")),
                "expected replay-store failure for aud={accepted_aud}, got: {error}"
            );
        }

        for rejected_aud in [
            "did:web:foreign-authority.test#atproto_pds",
            "did:web:foreign-authority.test#atproto_mls",
            "did:web:foreign-authority.test",
            &format!("{authority}#bsky_appview"),
            &format!("{authority}#atproto"),
            &format!("{authority}#"),
        ] {
            let jwt = with_ds_clock(clock.clone(), || {
                runtime
                    .mint_service_jwt(rejected_aud, "com.atproto.space.notifyRepoUpdate")
                    .unwrap()
            });
            let req = Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from("{}"))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "expected aud={rejected_aud} to be rejected with 401"
            );
            let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            let error: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                error["error"], "InvalidToken",
                "expected InvalidToken for aud={rejected_aud}, got: {error}"
            );
        }
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn service_auth_forged_signatures_do_not_trigger_unthrottled_did_refreshes() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, DsClock as _, SimDsHooks};
        use p256::ecdsa::signature::Signer as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        const ISSUER: &str = "did:web:forged-caller.example";
        const AUTHORITY: &str = "did:web:space-throttle.example";

        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/space_throttle_test")
            .unwrap();
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::for_test(
                    AUTHORITY.to_string(),
                    SigningKey::from_slice(&[11; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );
        let published_key = SigningKey::from_slice(&[22; 32]).unwrap();
        let forged_key = SigningKey::from_slice(&[33; 32]).unwrap();
        let document = serde_json::to_vec(&json!({
            "id": ISSUER,
            "verificationMethod": [{
                "id": "#atproto",
                "type": "Multikey",
                "controller": ISSUER,
                "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(published_key.verifying_key()),
            }],
        }))
        .unwrap();

        let calls = Arc::new(AtomicU64::new(0));
        let transport_calls = Arc::clone(&calls);
        let hooks = Arc::new(SimDsHooks {
            service_did: AUTHORITY.to_string(),
            self_endpoint: "https://space-throttle.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |_| {
                transport_calls.fetch_add(1, Ordering::SeqCst);
                let body = document.clone();
                Box::pin(async move {
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let mint_forged = |ts: i64, idx: usize| {
            let header =
                URL_SAFE_NO_PAD.encode(br##"{"alg":"ES256","typ":"JWT","kid":"#atproto"}"##);
            let claims = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": ISSUER,
                    "aud": format!("{AUTHORITY}#atproto_mls"),
                    "lxm": "com.atproto.managedspace.checkAccess",
                    "iat": ts,
                    "exp": ts + 60,
                    "jti": format!("forged-jti-{idx}"),
                }))
                .unwrap(),
            );
            let signing_input = format!("{header}.{claims}");
            let sig: p256::ecdsa::Signature = forged_key.sign(signing_input.as_bytes());
            let norm = sig.normalize_s().unwrap_or(sig);
            format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(norm.to_bytes())
            )
        };

        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                let app = space_host_router(runtime);
                let space_uri = format!(
                    "at:space/{AUTHORITY}/blue.catbird.partridge.conversation/test-0"
                );
                let encoded_space = urlencoding::encode(&space_uri);
                for idx in 0..5 {
                    let jwt = mint_forged(clock.now_utc().timestamp(), idx);
                    let req = Request::builder()
                        .method("GET")
                        .uri(format!(
                            "/xrpc/com.atproto.managedspace.checkAccess?space={encoded_space}"
                        ))
                        .header("authorization", format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .unwrap();
                    let resp = app.clone().oneshot(req).await.unwrap();
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
                    let err: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(err["error"], "InvalidToken");
                }
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    1,
                    "repeated forged signatures must reuse cached DID document without unthrottled refreshes"
                );

                // After cache TTL (300s) expires, one bounded refresh occurs.
                clock.advance(chrono::TimeDelta::seconds(301));
                for idx in 5..8 {
                    let jwt = mint_forged(clock.now_utc().timestamp(), idx);
                    let req = Request::builder()
                        .method("GET")
                        .uri(format!(
                            "/xrpc/com.atproto.managedspace.checkAccess?space={encoded_space}"
                        ))
                        .header("authorization", format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .unwrap();
                    let resp = app.clone().oneshot(req).await.unwrap();
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                }
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    2,
                    "cache expiry allows one bounded refresh, then caches again"
                );
            }),
        )
        .await;
    }

    #[test]
    fn inventory_commitment_and_cursor_reject_reorder_duplicate_and_tamper() {
        let row = |did: &str, rev: &str, byte: u8| WriterRow {
            writer_did: did.to_owned(),
            repo_rev: Some(rev.to_owned()),
            space_rev: rev.to_owned(),
            data_cid: Some(vec![byte; 32]),
            removed_at: None,
        };
        let rows = vec![
            row("did:web:a.example", "3l2aaaaaaaaaa", 1),
            row("did:web:b.example", "3l2aaaaaaaaab", 2),
        ];
        let commitment = inventory_commitment(&rows).unwrap();
        // Published v1 framing: length-prefixed DID and both revisions, then 32 raw bytes.
        assert_eq!(
            hex::encode(commitment),
            "e3763de1cbe33648c5bd074304affa7d430238e8ac6ddfa08ee5c2d223dbbee3"
        );
        let changed = vec![
            row("did:web:a.example", "3l2aaaaaaaaaa", 1),
            row("did:web:b.example", "3l2aaaaaaaaab", 3),
        ];
        assert_ne!(inventory_commitment(&changed).unwrap(), commitment);
        let reordered = vec![
            row("did:web:b.example", "3l2aaaaaaaaab", 2),
            row("did:web:a.example", "3l2aaaaaaaaaa", 1),
        ];
        assert!(inventory_commitment(&reordered).is_err());
        let duplicate = vec![
            row("did:web:a.example", "3l2aaaaaaaaaa", 1),
            row("did:web:a.example", "3l2aaaaaaaaab", 2),
        ];
        assert!(inventory_commitment(&duplicate).is_err());

        let key = [9u8; 32];
        let space = "at:space/did:web:authority.example/blue.catbird.partridge.conversation/test";
        let cursor =
            encode_inventory_cursor(&key, space, "3l2aaaaaaaaab", &commitment, 100).unwrap();
        let decoded = decode_inventory_cursor(&key, space, &cursor).unwrap();
        assert_eq!(decoded.snapshot_rev, "3l2aaaaaaaaab");
        assert_eq!(decoded.commitment, commitment);
        assert_eq!(decoded.offset, 100);
        assert!(
            decode_inventory_cursor(&key, "at:space/did:web:other.example/x/y", &cursor).is_err()
        );
        let mut tampered = cursor.into_bytes();
        let midpoint = tampered.len() / 2;
        tampered[midpoint] = if tampered[midpoint] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(
            decode_inventory_cursor(&key, space, std::str::from_utf8(&tampered).unwrap()).is_err()
        );
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn forged_space_credentials_with_external_iss_trigger_zero_did_fetches() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, DsClock as _, SimDsHooks};
        use p256::ecdsa::signature::Signer as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        const AUTHORITY: &str = "did:web:space-cred-guard.example";
        const EXTERNAL_DID: &str = "did:web:victim-external.example";

        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/space_cred_guard_test")
            .unwrap();
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::for_test(
                    AUTHORITY.to_string(),
                    SigningKey::from_slice(&[15; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );
        let forged_key = SigningKey::from_slice(&[16; 32]).unwrap();
        let cred_kid = petrel_spaces::encode_p256_did_key(
            forged_key.verifying_key().to_encoded_point(true).as_bytes(),
        )
        .unwrap();

        let calls = Arc::new(AtomicU64::new(0));
        let transport_calls = Arc::clone(&calls);
        let hooks = Arc::new(SimDsHooks {
            service_did: AUTHORITY.to_string(),
            self_endpoint: "https://space-cred-guard.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |_| {
                transport_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move { Err("outbound fetch must never happen".to_string()) })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let space_uri = format!("at:space/{AUTHORITY}/blue.catbird.partridge.conversation/test-0");
        let foreign_space_uri =
            format!("at:space/{EXTERNAL_DID}/blue.catbird.partridge.conversation/test-0");

        let mint_forged_cred = |iss: &str, sub: &str| {
            let ts = clock.now_utc().timestamp() as u64;
            let header = URL_SAFE_NO_PAD.encode(format!(
                r##"{{"alg":"ES256","typ":"{}","kid":"#atproto"}}"##,
                petrel_spaces::CREDENTIAL_JWT_TYP
            ));
            let claims = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": iss,
                    "sub": sub,
                    "iat": ts,
                    "exp": ts + 600,
                    "jti": "forged-cred-jti",
                    "cnf": { "kid": cred_kid },
                }))
                .unwrap(),
            );
            let signing_input = format!("{header}.{claims}");
            let sig: p256::ecdsa::Signature = forged_key.sign(signing_input.as_bytes());
            let norm = sig.normalize_s().unwrap_or(sig);
            format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(norm.to_bytes())
            )
        };

        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                // Foreign iss + matching foreign sub (passes ParsedToken::parse, must fail before DID fetch).
                let foreign_jwt = mint_forged_cred(EXTERNAL_DID, &foreign_space_uri);
                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Atproto-Space-Credential {foreign_jwt}"))
                        .unwrap(),
                );
                let resp = verify_credential_header(
                    &runtime,
                    &headers,
                    &space_uri,
                    clock.now_utc().timestamp() as u64,
                )
                .await
                .unwrap_err();
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
                let err: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(err["error"], "InvalidSpaceCredential");

                // Wrong space_uri with matching authority iss must also fail before key verification.
                let other_space =
                    format!("at:space/{AUTHORITY}/blue.catbird.partridge.conversation/other-0");
                let wrong_sub_jwt = mint_forged_cred(AUTHORITY, &other_space);
                let mut headers2 = HeaderMap::new();
                headers2.insert(
                    axum::http::header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Atproto-Space-Credential {wrong_sub_jwt}"))
                        .unwrap(),
                );
                let resp2 = verify_credential_header(
                    &runtime,
                    &headers2,
                    &space_uri,
                    clock.now_utc().timestamp() as u64,
                )
                .await
                .unwrap_err();
                assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);

                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    0,
                    "forged credentials with external iss or mismatched sub must trigger zero outbound fetches"
                );
                assert!(
                    clock
                        .simulation_counters()
                        .unwrap()
                        .space_did_cache
                        .read()
                        .unwrap()
                        .is_empty(),
                    "did_cache must remain untouched"
                );
            }),
        )
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn authorize_space_sync_forged_tokens_respect_cooldown_and_allow_key_rotation() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, DsClock as _, SimDsHooks};
        use p256::ecdsa::signature::Signer as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::RwLock as StdRwLock;

        const AUTHORITY: &str = "did:web:space-authz-throttle.example";
        const MEMBER_DID: &str = "did:web:member-throttle.example";
        const CLIENT_ID: &str = "https://oauth-client.example/client-metadata.json";
        const CLIENT_JWKS: &str = "https://oauth-client.example/jwks.json";
        const CLIENT_KID: &str = "att-key-1";

        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/space_authz_throttle_test")
            .unwrap();
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::for_test(
                    AUTHORITY.to_string(),
                    SigningKey::from_slice(&[19; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );

        let member_key_v1 = SigningKey::from_slice(&[21; 32]).unwrap();
        let member_key_v2 = SigningKey::from_slice(&[22; 32]).unwrap();
        let client_key_v1 = SigningKey::from_slice(&[23; 32]).unwrap();
        let client_key_v2 = SigningKey::from_slice(&[24; 32]).unwrap();
        let forged_key = SigningKey::from_slice(&[25; 32]).unwrap();
        let cred_kid = petrel_spaces::encode_p256_did_key(
            member_key_v1
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        )
        .unwrap();

        let p256_jwk = |sk: &SigningKey, kid: &str| {
            let point = sk.verifying_key().to_encoded_point(false);
            json!({
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap().as_slice()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap().as_slice()),
            })
        };

        let make_did_doc = |sk: &SigningKey| {
            serde_json::to_vec(&json!({
                "id": MEMBER_DID,
                "verificationMethod": [{
                    "id": "#atproto",
                    "type": "Multikey",
                    "controller": MEMBER_DID,
                    "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(sk.verifying_key()),
                }],
            }))
            .unwrap()
        };

        let active_did_doc = Arc::new(StdRwLock::new(make_did_doc(&member_key_v1)));
        let active_jwks_doc = Arc::new(StdRwLock::new(
            serde_json::to_vec(&json!({ "keys": [p256_jwk(&client_key_v1, CLIENT_KID)] })).unwrap(),
        ));
        let client_meta_doc = serde_json::to_vec(&json!({
            "client_id": CLIENT_ID,
            "jwks_uri": CLIENT_JWKS,
        }))
        .unwrap();

        let did_calls = Arc::new(AtomicU64::new(0));
        let client_calls = Arc::new(AtomicU64::new(0));
        let did_calls_t = Arc::clone(&did_calls);
        let client_calls_t = Arc::clone(&client_calls);
        let active_did_doc_t = Arc::clone(&active_did_doc);
        let active_jwks_doc_t = Arc::clone(&active_jwks_doc);

        let hooks = Arc::new(SimDsHooks {
            service_did: AUTHORITY.to_string(),
            self_endpoint: "https://space-authz-throttle.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                let url = req.url.as_str().to_string();
                let body = if url.contains("member-throttle.example") {
                    did_calls_t.fetch_add(1, Ordering::SeqCst);
                    active_did_doc_t.read().unwrap().clone()
                } else if url == CLIENT_ID {
                    client_calls_t.fetch_add(1, Ordering::SeqCst);
                    client_meta_doc.clone()
                } else if url == CLIENT_JWKS {
                    client_calls_t.fetch_add(1, Ordering::SeqCst);
                    active_jwks_doc_t.read().unwrap().clone()
                } else {
                    return Box::pin(async move { Err(format!("unexpected URL: {url}")) });
                };
                Box::pin(async move {
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let space_uri = format!("at:space/{AUTHORITY}/blue.catbird.partridge.conversation/test-0");

        let sign_jwt = |sk: &SigningKey, header: Value, claims: Value| {
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let signing_input = format!("{h}.{c}");
            let sig: p256::ecdsa::Signature = sk.sign(signing_input.as_bytes());
            let norm = sig.normalize_s().unwrap_or(sig);
            format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(norm.to_bytes())
            )
        };

        let mint_delegation = |sk: &SigningKey, sub: &str, aud: &str, idx: usize| {
            let ts = clock.now_utc().timestamp() as u64;
            sign_jwt(
                sk,
                json!({
                    "alg": "ES256",
                    "typ": petrel_spaces::DELEGATION_JWT_TYP,
                    "kid": "#atproto",
                }),
                json!({
                    "iss": MEMBER_DID,
                    "sub": sub,
                    "aud": aud,
                    "iat": ts,
                    "exp": ts + 30,
                    "jti": format!("del-{idx}"),
                }),
            )
        };

        let mint_attestation = |sk: &SigningKey, aud: &str, cnf: Option<&str>, idx: usize| {
            let ts = clock.now_utc().timestamp() as u64;
            let mut claims = json!({
                "iss": CLIENT_ID,
                "sub": CLIENT_ID,
                "aud": aud,
                "iat": ts,
                "exp": ts + 300,
                "jti": format!("att-{idx}"),
            });
            if let Some(kid) = cnf {
                claims["cnf"] = json!({ "kid": kid });
            }
            sign_jwt(
                sk,
                json!({
                    "alg": "ES256",
                    "typ": petrel_spaces::CLIENT_ATTESTATION_JWT_TYP,
                    "kid": CLIENT_KID,
                }),
                claims,
            )
        };

        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                let ts = || clock.now_utc().timestamp() as u64;

                // 1. Pre-fetch claim mismatches trigger ZERO outbound fetches.
                let bad_att_aud = mint_attestation(
                    &forged_key,
                    "did:web:other.example#atproto_pds",
                    Some(&cred_kid),
                    0,
                );
                let resp = verify_authorize_client_attestation(&runtime, &bad_att_aud, &cred_kid, ts())
                    .await
                    .unwrap_err();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

                let bad_att_cnf = mint_attestation(
                    &forged_key,
                    &format!("{AUTHORITY}#atproto_pds"),
                    Some("did:key:zWrongKey"),
                    1,
                );
                let resp = verify_authorize_client_attestation(&runtime, &bad_att_cnf, &cred_kid, ts())
                    .await
                    .unwrap_err();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

                let bad_del_sub = mint_delegation(
                    &forged_key,
                    &format!("at:space/{AUTHORITY}/blue.catbird.partridge.conversation/other-0"),
                    &format!("{AUTHORITY}#atproto_pds"),
                    0,
                );
                let resp =
                    verify_authorize_delegation(&runtime, &bad_del_sub, &space_uri, &cred_kid, ts())
                        .await
                        .unwrap_err();
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(did_calls.load(Ordering::SeqCst), 0);
                assert_eq!(client_calls.load(Ordering::SeqCst), 0);

                // 2. Five consecutive forged delegation tokens trigger at most 1 outbound fetch.
                for idx in 1..=5 {
                    let forged_del = mint_delegation(
                        &forged_key,
                        &space_uri,
                        &format!("{AUTHORITY}#atproto_pds"),
                        idx,
                    );
                    let resp = verify_authorize_delegation(
                        &runtime,
                        &forged_del,
                        &space_uri,
                        &cred_kid,
                        ts(),
                    )
                    .await
                    .unwrap_err();
                    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                }
                assert_eq!(
                    did_calls.load(Ordering::SeqCst),
                    1,
                    "five forged delegations within cooldown must trigger at most one DID fetch"
                );
                // Valid cached key is intact and verifies without another fetch.
                let valid_del_v1 = mint_delegation(
                    &member_key_v1,
                    &space_uri,
                    &format!("{AUTHORITY}#atproto_pds"),
                    10,
                );
                verify_authorize_delegation(&runtime, &valid_del_v1, &space_uri, &cred_kid, ts())
                    .await
                    .unwrap();
                assert_eq!(did_calls.load(Ordering::SeqCst), 1);

                // 3. Five consecutive forged client attestations trigger at most 1 fetch sequence
                //    (metadata + jwks_uri = 2 HTTP calls total).
                for idx in 1..=5 {
                    let forged_att = mint_attestation(
                        &forged_key,
                        &format!("{AUTHORITY}#atproto_pds"),
                        Some(&cred_kid),
                        idx,
                    );
                    let resp = verify_authorize_client_attestation(
                        &runtime,
                        &forged_att,
                        &cred_kid,
                        ts(),
                    )
                    .await
                    .unwrap_err();
                    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
                }
                assert_eq!(
                    client_calls.load(Ordering::SeqCst),
                    2,
                    "five forged client attestations within cooldown must trigger at most one metadata+jwks sequence"
                );
                // Valid cached client key is intact.
                let valid_att_v1 = mint_attestation(
                    &client_key_v1,
                    &format!("{AUTHORITY}#atproto_pds"),
                    Some(&cred_kid),
                    10,
                );
                verify_authorize_client_attestation(&runtime, &valid_att_v1, &cred_kid, ts())
                    .await
                    .unwrap();
                assert_eq!(client_calls.load(Ordering::SeqCst), 2);

                // 4. Rotate both keys remotely; advancing past 30s cooldown allows one bounded
                //    refresh and accepts tokens signed by the new keys.
                *active_did_doc.write().unwrap() = make_did_doc(&member_key_v2);
                *active_jwks_doc.write().unwrap() =
                    serde_json::to_vec(&json!({ "keys": [p256_jwk(&client_key_v2, CLIENT_KID)] }))
                        .unwrap();

                clock.advance(chrono::TimeDelta::seconds(
                    crate::space_host::DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS as i64,
                ));

                let valid_del_v2 = mint_delegation(
                    &member_key_v2,
                    &space_uri,
                    &format!("{AUTHORITY}#atproto_pds"),
                    20,
                );
                verify_authorize_delegation(&runtime, &valid_del_v2, &space_uri, &cred_kid, ts())
                    .await
                    .unwrap();
                assert_eq!(did_calls.load(Ordering::SeqCst), 2);

                let valid_att_v2 = mint_attestation(
                    &client_key_v2,
                    &format!("{AUTHORITY}#atproto_pds"),
                    Some(&cred_kid),
                    20,
                );
                verify_authorize_client_attestation(&runtime, &valid_att_v2, &cred_kid, ts())
                    .await
                    .unwrap();
                assert_eq!(client_calls.load(Ordering::SeqCst), 4);
            }),
        )
        .await;
    }
}
