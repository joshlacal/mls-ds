//! Core account-erasure and signed-write primitives shared by `blue.catbird.chat.deleteAccountData`
//! and core federation relays (`federation/receipt.rs`, `federation/account_deletion_relay.rs`,
//! `federation/transport_control_entry.rs`, `federation/space_read_relay.rs`).
//!
//! These primitives remain unconditionally compiled when the opt-in `compat-servers` feature
//! (Partridge HTTP server, directory store, and `gc_worker`) is disabled.

use std::sync::Arc;

use axum::{
    body::Bytes,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, SubsecRound as _, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use sqlx::{Connection as _, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::chat_protocol::repository::{delivery, entry_read::AccountDeletedServerFields};
use crate::federation::group_relay::{
    enqueue_entries_pruned_notices, enqueue_transport_control_entry, C33PeerHomes, SignedRelayError,
};
use crate::federation::receipt::{
    AccountDeletion, AccountDeletionActorWrite, AccountDeletionEvidence, I13ReceiptSigner,
    CHAT_DELETE_ACCOUNT_DATA_NSID,
};
use crate::federation::space_read_relay::{
    fetch_chat_device_key_proof, fetch_chat_device_revocation_proof,
    verify_supplied_chat_device_key_proof, verify_supplied_chat_device_revocation_proof,
    SpaceRelayError,
};
use crate::federation::FederationError;
use crate::handlers::chat::ChatRuntime;
use crate::storage::DbPool;

/// Header carrying `base64url(partridgeWriteBody JSON)`.
pub const WRITE_BODY_HEADER: &str = "catbird-partridge-write";
/// Header carrying `base64url(Ed25519 sig over WRITE_DOMAIN || body bytes)`.
pub const WRITE_SIGNATURE_HEADER: &str = "catbird-partridge-write-signature";
/// Optional `deleteAccountData` header carrying `base64url(keyProof)`.
pub const KEY_PROOF_HEADER: &str = "catbird-partridge-key-proof";
/// Optional `deleteAccountData` header carrying `base64url(revocationProof)`.
pub const REVOCATION_PROOF_HEADER: &str = "catbird-partridge-revocation-proof";
/// Signature domain of `partridgeWriteBody`.
pub const WRITE_DOMAIN: &[u8] = b"CATBIRD-PARTRIDGE-WRITE\0";
/// Accepted skew between `signedAt` and the server instant.
pub const WRITE_SKEW_SECONDS: i64 = 300;

const ACCOUNT_DELETED_ENTRY_KIND: &str = "blue.catbird.chat.defs#accountDeletedEntry";

/// `labyrinthWriteBody` wire payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WriteBodyWire {
    pub operation_id: String,
    pub actor_device_id: String,
    pub endpoint_nsid: String,
    pub payload_sha256: String,
    pub signed_at: String,
}

/// Wire error type shared between core account-erasure routes and compat-server Partridge routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureError {
    status: StatusCode,
    name: &'static str,
    message: String,
    retry_after_secs: Option<u64>,
}

pub type ErasureResult<T> = Result<T, ErasureError>;

impl ErasureError {
    pub fn new(status: StatusCode, name: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            name,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidRequest", message)
    }

    #[cfg(feature = "compat-servers")]
    pub fn invalid_named(name: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, name, message)
    }

    pub fn not_authorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "NotAuthorized", message)
    }

    pub fn device_revoked() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "DeviceRevoked",
            "the calling chat device is not current",
        )
    }

    #[cfg(feature = "compat-servers")]
    pub fn already_exists() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "RecordAlreadyExists",
            "a record with this key already exists",
        )
    }

    #[cfg(feature = "compat-servers")]
    pub fn not_found(name: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, name, "not found")
    }

    #[cfg(feature = "compat-servers")]
    pub fn forbidden(name: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, name, message)
    }

    pub fn quota(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "QuotaExceeded", message)
    }

    #[cfg(feature = "compat-servers")]
    pub fn conversation_moved() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "ConversationMoved",
            "this conversation is now sequenced by another DS; retry",
        )
    }

    #[cfg(feature = "compat-servers")]
    pub fn relay_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "RelayUnavailable",
            "the authoritative DS could not be reached",
        )
        .with_retry_after(5)
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "internal error",
        )
    }
}

impl std::fmt::Display for ErasureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.name, self.status, self.message)
    }
}

impl std::error::Error for ErasureError {}

impl IntoResponse for ErasureError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({ "error": self.name, "message": self.message })),
        )
            .into_response();
        if let Some(secs) = self.retry_after_secs {
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl From<sqlx::Error> for ErasureError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(constraint) = violated_constraint(&error, "23514") {
            if constraint.ends_with("_quota") {
                return Self::quota(format!("quota exceeded ({constraint})"));
            }
        }
        tracing::error!(?error, "account erasure storage failure");
        Self::internal()
    }
}

pub(crate) fn violated_constraint<'a>(error: &'a sqlx::Error, code: &str) -> Option<&'a str> {
    match error {
        sqlx::Error::Database(db) if db.code().as_deref() == Some(code) => db.constraint(),
        _ => None,
    }
}

pub(crate) fn parse_device_id(value: &str) -> ErasureResult<Uuid> {
    let id =
        Uuid::parse_str(value).map_err(|_| ErasureError::invalid("actorDeviceId is not a UUID"))?;
    if id.hyphenated().to_string() != value
        || id.get_version_num() != 4
        || id.get_variant() != uuid::Variant::RFC4122
    {
        return Err(ErasureError::invalid(
            "actorDeviceId must be a canonical lowercase UUIDv4",
        ));
    }
    Ok(id)
}

pub(crate) fn decode_b64(what: &str, value: &str) -> ErasureResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ErasureError::invalid(format!("{what} is not base64url")))
}

pub(crate) fn write_headers(headers: &HeaderMap) -> ErasureResult<(String, String)> {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| ErasureError::invalid(format!("missing {name} header")))
    };
    Ok((get(WRITE_BODY_HEADER)?, get(WRITE_SIGNATURE_HEADER)?))
}

fn hex_array<const N: usize>(field: &str, value: &str) -> ErasureResult<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ErasureError::invalid(format!(
            "{field} must be {} lowercase hex characters",
            N * 2
        )));
    }
    let bytes = hex::decode(value).map_err(|_| ErasureError::invalid(format!("bad {field}")))?;
    bytes
        .try_into()
        .map_err(|_| ErasureError::invalid(format!("bad {field}")))
}

fn now_ms() -> DateTime<Utc> {
    let now = crate::sim_hooks::current_utc();
    DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

fn service_auth_failure(nsid: &str, error: AuthError) -> ErasureError {
    tracing::warn!(
        endpoint = nsid,
        ?error,
        "account deletion service auth failed"
    );
    match error {
        AuthError::TokenExpired => ErasureError::new(
            StatusCode::UNAUTHORIZED,
            "AccountSessionExpired",
            "service-auth token expired",
        ),
        AuthError::RateLimitExceeded { retry_after_secs } => {
            ErasureError::new(StatusCode::TOO_MANY_REQUESTS, "RateLimited", "rate limited")
                .with_retry_after(retry_after_secs)
        }
        AuthError::Internal(_) => ErasureError::internal(),
        AuthError::AccountTakendown => ErasureError::new(
            StatusCode::FORBIDDEN,
            "AccountTakedown",
            "the operator has taken this account down",
        ),
        AuthError::DidResolutionUnavailable(_) => ErasureError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "the caller's DID document could not be fetched now",
        )
        .with_retry_after(5),
        _ => ErasureError::not_authorized("service auth failed"),
    }
}

fn require_cutover(cutover_enabled: bool) -> ErasureResult<()> {
    if cutover_enabled {
        Ok(())
    } else {
        Err(ErasureError::new(
            StatusCode::BAD_REQUEST,
            "CutoverRequired",
            "the clean-chat protocol is not active on this service",
        ))
    }
}

fn header_b64(headers: &HeaderMap, name: &str) -> ErasureResult<Vec<u8>> {
    let value = headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ErasureError::invalid(format!("missing {name} header")))?;
    decode_b64(name, value)
}

#[derive(Clone, Debug)]
struct DeletionWriteBody {
    operation_id: [u8; 16],
    payload_sha256: [u8; 32],
    endpoint_nsid: String,
}

#[derive(Clone, Debug)]
struct DeletionAdmission {
    did: String,
    device_id: Uuid,
    instant: DateTime<Utc>,
    write: DeletionWriteBody,
}

#[derive(Clone, Debug)]
struct DeletionCaller {
    did: String,
    device_id: Uuid,
    signing_key: [u8; 32],
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    status: String,
    signing_public_key: Vec<u8>,
    device_revoked: bool,
    key_revoked: bool,
}

async fn load_active_device(
    conn: &mut PgConnection,
    did: &str,
    device_id: Uuid,
    lock_share: bool,
) -> ErasureResult<DeletionCaller> {
    let lock_clause = if lock_share { "FOR SHARE OF d, k" } else { "" };
    let sql = format!(
        "SELECT d.status, k.signing_public_key, \
                (d.revoked_at IS NOT NULL) AS device_revoked, \
                (k.revoked_at IS NOT NULL) AS key_revoked \
           FROM chat.devices d \
           JOIN chat.device_keys k \
             ON k.user_did = d.user_did AND k.device_id = d.device_id \
            AND k.enrollment_auth_generation<=d.auth_generation \
            AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                  AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                  AND newer.enrollment_auth_generation<=d.auth_generation) \
          WHERE d.user_did = $1 AND d.device_id = $2 {lock_clause}"
    );
    let row: Option<DeviceRow> = sqlx::query_as(&sql)
        .bind(did)
        .bind(device_id)
        .fetch_optional(&mut *conn)
        .await?;
    let row = row.ok_or_else(|| ErasureError::not_authorized("device is not registered"))?;
    if row.status == "revoked" || row.device_revoked || row.key_revoked {
        return Err(ErasureError::device_revoked());
    }
    if row.status != "active" {
        return Err(ErasureError::not_authorized("device is pending approval"));
    }
    Ok(DeletionCaller {
        did: did.to_owned(),
        device_id,
        signing_key: row
            .signing_public_key
            .as_slice()
            .try_into()
            .map_err(|_| ErasureError::internal())?,
    })
}

fn check_write_body(
    wire: &WriteBodyWire,
    nsid: &str,
    body: &[u8],
    instant: DateTime<Utc>,
) -> ErasureResult<DeletionWriteBody> {
    if wire.endpoint_nsid != nsid {
        return Err(ErasureError::invalid(
            "labyrinthWriteBody.endpointNsid does not name this endpoint",
        ));
    }
    let payload_sha256: [u8; 32] = Sha256::digest(body).into();
    if hex_array::<32>("payloadSha256", &wire.payload_sha256)? != payload_sha256 {
        return Err(ErasureError::invalid(
            "labyrinthWriteBody.payloadSha256 does not match the request body",
        ));
    }
    let operation_id = hex_array::<16>("operationId", &wire.operation_id)?;
    let signed_at = DateTime::parse_from_rfc3339(&wire.signed_at)
        .map_err(|_| ErasureError::invalid("signedAt is not an RFC 3339 datetime"))?;
    if (signed_at.with_timezone(&Utc) - instant)
        .num_seconds()
        .abs()
        > WRITE_SKEW_SECONDS
    {
        return Err(ErasureError::invalid(
            "signedAt is outside the accepted window",
        ));
    }
    Ok(DeletionWriteBody {
        operation_id,
        payload_sha256,
        endpoint_nsid: nsid.to_owned(),
    })
}

fn account_deletion_intent_digest(headers: &HeaderMap, body: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"CATBIRD-DELETE-ACCOUNT-RETRY\0");
    for name in [WRITE_BODY_HEADER, WRITE_SIGNATURE_HEADER] {
        if let Some(value) = headers.get(name) {
            digest.update([1]);
            digest.update((value.as_bytes().len() as u64).to_be_bytes());
            digest.update(value.as_bytes());
        } else {
            digest.update([0]);
        }
    }
    digest.update((body.len() as u64).to_be_bytes());
    digest.update(body);
    digest.finalize().into()
}

async fn admit_account_deletion(
    pool: &DbPool,
    cutover_enabled: bool,
    nsid: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> ErasureResult<DeletionAdmission> {
    require_cutover(cutover_enabled)?;
    let principal = crate::auth::verify_account_deletion_service_principal(headers, pool, nsid)
        .await
        .map_err(|e| service_auth_failure(nsid, e))?;
    let intent = account_deletion_intent_digest(headers, body);
    let enrolled: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did = $1)")
            .bind(principal.did())
            .fetch_one(pool)
            .await?;
    if !enrolled {
        return Err(ErasureError::not_authorized(
            "account deletion requires an enrolled chat device to prove its server-side history",
        ));
    }
    let signed = header_b64(headers, WRITE_BODY_HEADER)?;
    let sig = header_b64(headers, WRITE_SIGNATURE_HEADER)?;
    let instant = now_ms();
    let wire: WriteBodyWire = serde_json::from_slice(&signed)
        .map_err(|e| ErasureError::invalid(format!("labyrinthWriteBody: {e}")))?;
    let device_id = parse_device_id(&wire.actor_device_id)?;
    let write = check_write_body(&wire, nsid, body, instant)?;

    let mut conn = pool.acquire().await?;
    let caller = load_active_device(&mut conn, principal.did(), device_id, false).await?;
    let sig: [u8; 64] = sig
        .as_slice()
        .try_into()
        .map_err(|_| ErasureError::invalid("write signature must be 64 bytes"))?;
    let key =
        VerifyingKey::from_bytes(&caller.signing_key).map_err(|_| ErasureError::internal())?;
    key.verify_strict(
        &[WRITE_DOMAIN, signed.as_slice()].concat(),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| {
        ErasureError::new(
            StatusCode::UNAUTHORIZED,
            "InvalidSignature",
            "labyrinthWriteBody signature does not verify under the device key",
        )
    })?;
    crate::chat_protocol::device_activity::mark_authenticated_labyrinth_activity(
        &mut conn,
        principal.did(),
        device_id,
        instant,
    )
    .await?;
    crate::auth::bind_account_deletion_service_nonce(&principal, pool, intent)
        .await
        .map_err(|error| service_auth_failure(principal.endpoint_nsid(), error))?;
    Ok(DeletionAdmission {
        did: principal.did().to_owned(),
        device_id,
        instant,
        write,
    })
}

struct DeletionTx {
    tx: Transaction<'static, Postgres>,
    caller: DeletionCaller,
    instant: DateTime<Utc>,
    write: Option<DeletionWriteBody>,
}

enum DeletionBegun {
    Replay(Vec<u8>),
    Fresh(Box<DeletionTx>),
}

async fn completed_operation(
    conn: &mut PgConnection,
    did: &str,
    device_id: Uuid,
    write: &DeletionWriteBody,
) -> ErasureResult<Option<Vec<u8>>> {
    let row: Option<(String, Vec<u8>, Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT endpoint_nsid, payload_sha256, actor_device_id, response \
           FROM partridge.operations \
          WHERE owner_did = $1 AND operation_id = $2 \
         UNION ALL \
         SELECT endpoint_nsid, payload_sha256, actor_device_id, response \
           FROM chat.account_deletion_receipts \
          WHERE owner_did = $1 AND operation_id = $2 \
          LIMIT 1",
    )
    .bind(did)
    .bind(write.operation_id.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        None => Ok(None),
        Some((nsid, digest, actor_device_id, response))
            if nsid == write.endpoint_nsid
                && digest == write.payload_sha256
                && actor_device_id == device_id =>
        {
            Ok(Some(response))
        }
        Some(_) => Err(ErasureError::new(
            StatusCode::CONFLICT,
            "IdempotencyConflict",
            "operationId was already used for a different request",
        )),
    }
}

async fn begin_deletion_write(
    pool: &DbPool,
    admission: DeletionAdmission,
) -> ErasureResult<DeletionBegun> {
    let mut tx = pool.begin().await?;
    let caller = load_active_device(&mut tx, &admission.did, admission.device_id, true).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "partridge.operations:{}:{}",
            caller.did,
            hex::encode(admission.write.operation_id)
        ))
        .execute(&mut *tx)
        .await?;
    if let Some(response) =
        completed_operation(&mut tx, &caller.did, caller.device_id, &admission.write).await?
    {
        return Ok(DeletionBegun::Replay(response));
    }
    Ok(DeletionBegun::Fresh(Box::new(DeletionTx {
        tx,
        caller,
        instant: admission.instant,
        write: Some(admission.write),
    })))
}

async fn completed_write_for_admission(
    pool: &DbPool,
    admission: &DeletionAdmission,
) -> ErasureResult<Option<Vec<u8>>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "partridge.operations:{}:{}",
            admission.did,
            hex::encode(admission.write.operation_id)
        ))
        .execute(&mut *tx)
        .await?;
    let response = completed_operation(
        &mut tx,
        &admission.did,
        admission.device_id,
        &admission.write,
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

impl DeletionTx {
    async fn abort(self) -> ErasureResult<()> {
        self.tx.rollback().await?;
        Ok(())
    }

    async fn finish_write(mut self, response: Vec<u8>) -> ErasureResult<Vec<u8>> {
        let write = self.write.take().ok_or_else(ErasureError::internal)?;
        let insert = if write.endpoint_nsid == CHAT_DELETE_ACCOUNT_DATA_NSID {
            "INSERT INTO chat.account_deletion_receipts \
               (owner_did, operation_id, endpoint_nsid, payload_sha256, actor_device_id, \
                response, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"
        } else {
            "INSERT INTO partridge.operations \
               (owner_did, operation_id, endpoint_nsid, payload_sha256, actor_device_id, \
                response, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"
        };
        let inserted = sqlx::query(insert)
            .bind(&self.caller.did)
            .bind(write.operation_id.as_slice())
            .bind(&write.endpoint_nsid)
            .bind(write.payload_sha256.as_slice())
            .bind(self.caller.device_id)
            .bind(&response)
            .bind(self.instant)
            .execute(&mut *self.tx)
            .await?;
        if inserted.rows_affected() == 1 {
            self.tx.commit().await?;
            return Ok(response);
        }
        let did = self.caller.did.clone();
        self.tx.rollback().await?;
        Err(ErasureError::new(
            StatusCode::CONFLICT,
            "IdempotencyConflict",
            format!("operation for {did} completed concurrently; retry to replay it"),
        ))
    }
}

/// The home records no bare account identifier in either the erasure ledger or the queue tag.
fn account_erasure_digest(did: &str, operation: &[u8; 16]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"CATBIRD-LABYRINTH-ACCOUNT-ERASURE-V1\0")
        .chain_update(operation)
        .chain_update(did.as_bytes())
        .finalize()
        .into()
}

/// A positive match is evidence of pending work.
pub(crate) async fn has_pending_peer_erasure(
    pool: &DbPool,
    did: &str,
    operation: &[u8; 16],
) -> ErasureResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.outbound_queue
          WHERE erasure_operation_digest=$1 AND status IN ('pending', 'in_flight'))",
    )
    .bind(account_erasure_digest(did, operation).as_slice())
    .fetch_one(pool)
    .await?)
}

async fn purge_mailbox_tables(conn: &mut PgConnection, did: &str) -> ErasureResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("partridge.epoch_heads:{did}"))
        .execute(&mut *conn)
        .await?;
    sqlx::query("SELECT partridge.purge_mailbox($1)")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Core account deletion without recovery-share tombstone journal.
pub async fn purge_account(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    #[cfg(feature = "compat-servers")]
    {
        purge_account_with_recovery(conn, did, at, receipt_signer, c33_peers, evidence, None).await
    }
    #[cfg(not(feature = "compat-servers"))]
    {
        purge_account_inner(conn, did, at, receipt_signer, c33_peers, evidence).await
    }
}

#[cfg(feature = "compat-servers")]
pub async fn purge_account_with_recovery(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
    recovery_journal: Option<&crate::labyrinth::recovery_tombstones::RecoveryTombstones>,
) -> ErasureResult<usize> {
    let mut tx = conn.begin().await?;
    if !claim_erasure_operation(&mut tx, did, at, evidence).await? {
        return Ok(0);
    }
    let sequenced = purge_new_account_operation(
        &mut tx,
        did,
        at,
        receipt_signer,
        c33_peers,
        evidence,
        recovery_journal,
    )
    .await?;
    tx.commit().await?;
    Ok(sequenced)
}

#[cfg(not(feature = "compat-servers"))]
async fn purge_account_inner(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    let mut tx = conn.begin().await?;
    if !claim_erasure_operation(&mut tx, did, at, evidence).await? {
        return Ok(0);
    }
    let sequenced =
        purge_new_account_operation_core(&mut tx, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    tx.commit().await?;
    Ok(sequenced)
}

async fn claim_erasure_operation(
    tx: &mut Transaction<'_, Postgres>,
    did: &str,
    at: DateTime<Utc>,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<bool> {
    if let Some(evidence) = evidence {
        let operation = evidence.operation_id().map_err(ErasureError::invalid)?;
        let operation_digest = account_erasure_digest(did, &operation);
        for claim in [
            "INSERT INTO partridge.account_erasure_operations(operation_digest, cutoff)
             VALUES ($1,$2) ON CONFLICT DO NOTHING",
            "INSERT INTO chat.account_erasure_claims(operation_digest, cutoff)
             VALUES ($1,$2) ON CONFLICT DO NOTHING",
        ] {
            let claimed = sqlx::query(claim)
                .bind(operation_digest.as_slice())
                .bind(at)
                .execute(&mut **tx)
                .await?;
            if claimed.rows_affected() == 0 {
                return Ok(false);
            }
        }
        sqlx::query("SELECT set_config('catbird.erasure_operation', $1, true)")
            .bind(hex::encode(operation_digest))
            .execute(&mut **tx)
            .await?;
    }
    Ok(true)
}

#[cfg(feature = "compat-servers")]
async fn purge_new_account_operation(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
    recovery_journal: Option<&crate::labyrinth::recovery_tombstones::RecoveryTombstones>,
) -> ErasureResult<usize> {
    if recovery_journal.is_none() {
        ensure_no_live_recovery_shares(conn, did).await?;
    }
    let sequenced =
        purge_account_chat_and_space_state(conn, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    if let Some(journal) = recovery_journal {
        crate::labyrinth::repo::recovery_shares::purge(conn, did, at, journal).await?;
    }
    purge_mailbox_tables(conn, did).await?;
    let channels =
        sequence_channel_account_deletions(conn, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    Ok(sequenced + channels)
}

#[cfg(not(feature = "compat-servers"))]
async fn purge_new_account_operation_core(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    ensure_no_live_recovery_shares(conn, did).await?;
    let sequenced =
        purge_account_chat_and_space_state(conn, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    purge_mailbox_tables(conn, did).await?;
    let channels =
        sequence_channel_account_deletions(conn, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    Ok(sequenced + channels)
}

async fn ensure_no_live_recovery_shares(conn: &mut PgConnection, did: &str) -> ErasureResult<()> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM partridge.recovery_shares \
         WHERE owner_did=$1 AND deleted_at IS NULL)",
    )
    .bind(did)
    .fetch_one(&mut *conn)
    .await?;
    if live {
        return Err(ErasureError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "recovery-share tombstone journal is required for account deletion",
        ));
    }
    Ok(())
}

async fn purge_account_chat_and_space_state(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    let mut tx = conn.begin().await?;
    lock_account_conversations(&mut tx, did).await?;
    let sequenced = sequence_account_deleted_entries(
        &mut tx,
        did,
        at,
        receipt_signer,
        c33_peers,
        evidence,
        DeletionPhase::DirectAndGroups,
    )
    .await?;
    crate::federation::group_relay::enqueue_account_deletion_relays(&mut tx, did, at, evidence)
        .await
        .map_err(relay_failure)?;
    tx.commit().await?;
    prune_application_ciphertext(conn, did, at).await?;
    let mut tx = conn.begin().await?;
    crate::chat_protocol::repository::direct_request_opening::prune_held_transport_openings_sent_by(
        &mut tx, did, at,
    )
    .await?;
    delivery::prune_held_transport_applications_sent_by(&mut tx, did, at)
        .await
        .map_err(|error| {
            tracing::error!(?error, "prune held transport application payloads");
            ErasureError::internal()
        })?;
    delivery::erase_idempotency_payloads(&mut tx, delivery::ReceiptErasure::Principal(did), at)
        .await?;
    tx.commit().await?;
    sqlx::query("DELETE FROM chat.push_gateway_bindings WHERE user_did = $1")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    // `chat.channel_workspace_bindings` keeps who bound a channel: that repeats the signed control
    // entry every member already holds, like the actor on any other transition.
    for statement in [
        "DELETE FROM chat.channel_push_subscriptions WHERE user_did = $1",
        "DELETE FROM chat.channel_device_cursors WHERE user_did = $1",
        "DELETE FROM chat.channel_close_memberships WHERE user_did = $1",
    ] {
        sqlx::query(statement).bind(did).execute(&mut *conn).await?;
    }
    sqlx::query("DELETE FROM chat.conversation_space_records WHERE writer_did = $1")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM chat.managed_space_members WHERE member_did = $1")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM chat.conversation_space_writers WHERE writer_did = $1")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE chat.space_credential_jtis \
            SET revoked_at = COALESCE(revoked_at, $2) \
          WHERE writer_did = $1",
    )
    .bind(did)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    Ok(sequenced)
}

pub async fn delete_account_data_with_conversations(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
) -> ErasureResult<usize> {
    delete_account_data_with_evidence(pool, did, at, receipt_signer, None).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn delete_account_data_with_fixture_authority(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
) -> ErasureResult<usize> {
    use crate::federation::space_read_relay::test_car_builder::{
        cache_deletion_repository, local_deletion_evidence,
    };
    cache_deletion_repository(did).await;
    let evidence = local_deletion_evidence(did, at);
    delete_account_data_with_evidence(pool, did, at, receipt_signer, Some(&evidence)).await
}

pub async fn delete_account_data_with_evidence(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    let c33_peers = resolve_c33_peer_homes(pool, did).await?;
    let mut tx = pool.begin().await?;
    let sequenced = purge_account(&mut tx, did, at, receipt_signer, &c33_peers, evidence).await?;
    tx.commit().await?;
    Ok(sequenced)
}

pub async fn resolve_c33_peer_homes(pool: &DbPool, did: &str) -> ErasureResult<C33PeerHomes> {
    C33PeerHomes::resolve(pool, did)
        .await
        .map_err(|error| match error {
            FederationError::Database(error) => ErasureError::from(error),
            FederationError::Storage(error) => {
                tracing::error!(%error, "deleteAccountData: C33 peer home lookup failed in storage");
                ErasureError::internal()
            }
            error if error.is_retryable() => {
                tracing::warn!(%error, "deleteAccountData refused: a C33 peer's home cannot answer now");
                peer_home_unavailable().with_retry_after(5)
            }
            error => {
                tracing::warn!(%error, "deleteAccountData refused: a C33 peer's home did not resolve");
                peer_home_unavailable()
            }
        })
}

fn peer_home_unavailable() -> ErasureError {
    ErasureError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "PeerHomeUnavailable",
        "the home of a direct conversation's peer could not be resolved; retry the deletion",
    )
}

fn receipt_signer_unavailable() -> ErasureError {
    tracing::error!("accountDeletedEntry refused: no #mls-receipt-1 signer");
    ErasureError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "SignerUnavailable",
        "this DS cannot sign the accountDeletedEntry a conversation it sequences requires",
    )
}

fn relay_failure(error: SignedRelayError) -> ErasureError {
    match error {
        SignedRelayError::SignerUnavailable => {
            tracing::error!(
                "deleteAccountData refused: no S2S signing key for its account-deletion relay"
            );
            ErasureError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "SignerUnavailable",
                "this DS cannot sign the account-deletion relay a remote conversation requires",
            )
        }
        SignedRelayError::Storage(error) => {
            tracing::error!(%error, "queue account-deletion relays");
            ErasureError::internal()
        }
    }
}

async fn prune_application_ciphertext(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
) -> ErasureResult<()> {
    let held: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT e.conversation_id \
           FROM chat.entries e \
           JOIN chat.conversations c ON c.conversation_id = e.conversation_id \
          WHERE e.conversation_id IN \
                (SELECT conversation_id FROM chat.participants WHERE user_did = $1) \
            AND NOT c.is_remote \
            AND e.actor_did = $1 \
            AND e.entry_kind IN ($2, 'blue.catbird.chat.defs#directRequestEntry') \
            AND e.payload_pruned_at IS NULL \
          ORDER BY e.conversation_id",
    )
    .bind(did)
    .bind(delivery::APPLICATION_ENTRY_KIND)
    .fetch_all(&mut *conn)
    .await?;
    for conversation_id in held {
        let mut savepoint = conn.begin().await?;
        match prune_account_ciphertext(&mut savepoint, conversation_id, did, at).await {
            Ok(_) => savepoint.commit().await?,
            Err(SignedRelayError::SignerUnavailable) => {
                tracing::error!(
                    conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()),
                    "deleted account prune refused: no S2S signing key for its entries-pruned notice"
                );
                savepoint.rollback().await?;
            }
            Err(SignedRelayError::Storage(error)) => {
                tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "deleted account prune failed");
                return Err(ErasureError::internal());
            }
        }
    }
    Ok(())
}

pub(crate) async fn prune_account_ciphertext(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    at: DateTime<Utc>,
) -> Result<usize, SignedRelayError> {
    prune_account_ciphertext_before(tx, conversation_id, did, i64::MAX, at, at).await
}

pub(crate) async fn prune_account_ciphertext_before(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    before_seq: i64,
    cutoff: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<usize, SignedRelayError> {
    let held: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT e.generation, e.seq \
           FROM chat.entries e \
           JOIN chat.conversations c ON c.conversation_id = e.conversation_id \
          WHERE e.conversation_id = $1 \
            AND NOT c.is_remote \
            AND e.actor_did = $2 \
            AND e.entry_kind = $3 AND e.seq < $4 AND e.received_at <= $5 \
            AND e.payload_pruned_at IS NULL \
          ORDER BY e.generation, e.seq",
    )
    .bind(conversation_id)
    .bind(did)
    .bind(delivery::APPLICATION_ENTRY_KIND)
    .bind(before_seq)
    .bind(cutoff)
    .fetch_all(&mut **tx)
    .await?;
    let mut pruned_count = 0;
    for generation_held in held.chunk_by(|a, b| a.0 == b.0) {
        let generation = generation_held[0].0;
        let mut pruned = Vec::with_capacity(generation_held.len());
        for &(_, seq) in generation_held {
            if delivery::prune_application_entry_payload(tx, conversation_id, seq, at)
                .await
                .map_err(|error| SignedRelayError::Storage(format!("{error:?}")))?
            {
                pruned.push(seq);
            }
        }
        enqueue_entries_pruned_notices(tx, conversation_id, generation, &pruned, at).await?;
        pruned_count += pruned.len();
    }
    crate::chat_protocol::repository::direct_request_opening::prune_coordinator_openings_sent_by(
        tx,
        conversation_id,
        did,
        before_seq,
        cutoff,
        at,
    )
    .await?;
    Ok(pruned_count)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DeletionPhase {
    DirectAndGroups,
    Channels,
}

/// Sequence the deletion in the account's channels, as the last step of the erasure.
///
/// The first channel entry takes the server-wide channel event order lock, and PostgreSQL holds it
/// until the whole erasure commits. Every message in every channel waits for that lock, so nothing
/// slow may run after this.
async fn sequence_channel_account_deletions(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<usize> {
    let mut tx = conn.begin().await?;
    let sequenced = sequence_account_deleted_entries(
        &mut tx,
        did,
        at,
        receipt_signer,
        c33_peers,
        evidence,
        DeletionPhase::Channels,
    )
    .await?;
    tx.commit().await?;
    Ok(sequenced)
}

/// Lock every conversation row the erasure needs, channels included, in one order.
///
/// A sender locks its conversation row before the channel event order lock, so the erasure must
/// hold these rows before it takes that lock.
async fn lock_account_conversations(
    tx: &mut Transaction<'_, Postgres>,
    did: &str,
) -> ErasureResult<()> {
    sqlx::query(
        "SELECT 1 FROM chat.conversations \
          WHERE conversation_id IN \
                (SELECT conversation_id FROM chat.participants WHERE user_did = $1) \
          ORDER BY conversation_id \
          FOR UPDATE",
    )
    .bind(did)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Direct and group entries lock audience devices, which must not happen while the channel event
/// order lock is held, so channels are a phase of their own and come last.
async fn sequence_account_deleted_entries(
    tx: &mut Transaction<'_, Postgres>,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
    phase: DeletionPhase,
) -> ErasureResult<usize> {
    let active_convos: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT c.conversation_id, c.kind = 'direct' AND NOT c.is_remote \
           FROM chat.conversations c \
          WHERE c.lifecycle = 'active' \
            AND (c.kind = 'channel') = $2 \
            AND EXISTS (SELECT 1 FROM chat.participants p \
                         WHERE p.conversation_id = c.conversation_id \
                           AND p.user_did = $1 \
                           AND p.current_membership \
                           AND p.status = 'active') \
          ORDER BY c.conversation_id",
    )
    .bind(did)
    .bind(phase == DeletionPhase::Channels)
    .fetch_all(&mut **tx)
    .await?;

    let mut sequenced = 0_usize;
    for (conversation_id, coordinated) in active_convos {
        let entry = sequence_account_deleted_entry(
            tx,
            conversation_id,
            did,
            at,
            at,
            receipt_signer,
            evidence,
        )
        .await?;
        let home = if coordinated {
            c33_peers
                .home(conversation_id)
                .ok_or_else(|| peer_home_unavailable().with_retry_after(5))?
        } else {
            None
        };
        if let (Some(entry), Some(home)) = (&entry, home) {
            enqueue_transport_control_entry(tx, home, entry, at)
                .await
                .map_err(relay_failure)?;
        }
        sequenced += usize::from(entry.is_some());
    }
    Ok(sequenced)
}

pub async fn sequence_account_deleted_entry(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    deleted_at: DateTime<Utc>,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    evidence: Option<&AccountDeletionEvidence>,
) -> ErasureResult<Option<Value>> {
    let head: Option<(i64, i64, i64, String)> = sqlx::query_as(
        "SELECT current_generation, current_state_version, next_entry_seq, kind \
           FROM chat.conversations \
          WHERE conversation_id = $1 AND lifecycle = 'active' AND NOT is_remote \
          FOR UPDATE",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((generation, state_version, seq, conversation_kind)) = head else {
        return Ok(None);
    };
    let legacy_id = account_deleted_entry_id(conversation_id, did, deleted_at);
    let entry_id = match evidence {
        Some(evidence) => {
            let operation = evidence.operation_id().map_err(ErasureError::invalid)?;
            let mut hash = Sha256::new();
            hash.update(b"CATBIRD-CHAT-ACCOUNT-DELETION-OPERATION-ID-V1\0");
            hash.update(conversation_id.as_bytes());
            hash.update(operation);
            hash.update(did.as_bytes());
            let mut id = [0; 16];
            id.copy_from_slice(&hash.finalize()[..16]);
            uuid::Builder::from_random_bytes(id).into_uuid()
        }
        None => legacy_id,
    };
    let (member, already_sequenced, legacy_fields): (bool, bool, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM chat.participants \
                        WHERE conversation_id = $1 AND user_did = $2 \
                          AND current_membership AND status = 'active'), \
                EXISTS(SELECT 1 FROM chat.entries \
                        WHERE entry_id = $3), \
                (SELECT server_fields_bytes FROM chat.entries WHERE entry_id = $4 AND entry_id <> $3)",
    )
    .bind(conversation_id)
    .bind(did)
    .bind(entry_id)
    .bind(legacy_id)
    .fetch_one(&mut **tx)
    .await?;
    if !member || already_sequenced {
        return Ok(None);
    }
    if let (Some(bytes), Some(evidence)) = (legacy_fields, evidence) {
        let fields: AccountDeletedServerFields =
            serde_ipld_dagcbor::from_slice(&bytes).map_err(|_| ErasureError::internal())?;
        if fields.actor_write.as_ref() == Some(&evidence.actor_write)
            && fields.key_proof == evidence.key_proof
            && fields.revocation_proof == evidence.revocation_proof
        {
            return Ok(None);
        }
    }
    let actor_leaf: Option<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT md.device_id, md.leaf_key_id, md.leaf_auth_generation \
           FROM chat.member_devices md \
          WHERE md.conversation_id = $1 AND md.generation = $2 AND md.user_did = $3 \
          ORDER BY md.active DESC, md.joined_seq DESC \
          LIMIT 1",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(did)
    .fetch_optional(&mut **tx)
    .await?;
    let actor_info: Option<(Uuid, String, i64)> = match actor_leaf {
        Some(v) => Some(v),
        None => {
            sqlx::query_as(
                "SELECT k.device_id,k.key_id,d.auth_generation \
                   FROM chat.device_keys k JOIN chat.devices d USING(user_did,device_id) \
                  WHERE k.user_did=$1 AND k.enrollment_auth_generation<=d.auth_generation \
                    AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                        WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                          AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                          AND newer.enrollment_auth_generation<=d.auth_generation) \
                  ORDER BY k.revoked_at IS NULL DESC,k.created_at DESC LIMIT 1",
            )
            .bind(did)
            .fetch_optional(&mut **tx)
            .await?
        }
    };
    let Some((actor_device_id, actor_key_id, actor_auth_generation)) = actor_info else {
        return Ok(None);
    };

    let signer = receipt_signer.ok_or_else(receipt_signer_unavailable)?;
    let at = at.trunc_subsecs(3);
    let received_at = at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let deletion = AccountDeletion {
        sequencer_did: signer.sequencer_did().to_owned(),
        conversation_id,
        deleted_did: did.to_owned(),
        seq,
        entry_id,
        deleted_at: at,
        evidence: evidence.cloned(),
    };
    let sequencer_authority = signer.sign_account_deletion(&deletion).map_err(|error| {
        tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "sign accountDeletedEntry");
        ErasureError::internal()
    })?;
    let entry = deletion.entry(&sequencer_authority);
    let (actor_write, key_proof, revocation_proof) =
        deletion.evidence.map_or((None, None, None), |evidence| {
            (
                Some(evidence.actor_write),
                evidence.key_proof,
                evidence.revocation_proof,
            )
        });
    let server_fields_bytes = serde_ipld_dagcbor::to_vec(&AccountDeletedServerFields {
        deleted_did: deletion.deleted_did,
        sequencer_did: deletion.sequencer_did,
        sequencer_authority,
        actor_write,
        key_proof,
        revocation_proof,
    })
    .map_err(|_| ErasureError::internal())?;

    let accepted_payload_bytes = serde_json::to_vec(&serde_json::json!({
        "$type": ACCOUNT_DELETED_ENTRY_KIND,
        "entryId": entry_id,
        "conversationId": conversation_id,
        "seq": seq,
        "generation": generation,
        "stateVersion": state_version,
        "deletedDid": did,
        "sequencerDid": signer.sequencer_did(),
        "receivedAt": received_at,
    }))
    .map_err(|_| ErasureError::internal())?;
    let accepted_payload_sha256 = Sha256::digest(&accepted_payload_bytes).to_vec();
    let request_digest = accepted_payload_sha256.clone();
    let zero_signature = vec![0_u8; 64];
    let outer_entry_fingerprint = Sha256::digest(
        [
            b"CATBIRD-CHAT-ACCOUNT-DELETED-ENTRY\0".as_slice(),
            conversation_id.as_bytes().as_slice(),
            &seq.to_be_bytes(),
            &server_fields_bytes,
        ]
        .concat(),
    )
    .to_vec();

    sqlx::query(
        "UPDATE chat.conversations \
            SET next_entry_seq = $2 \
          WHERE conversation_id = $1 AND next_entry_seq = $3",
    )
    .bind(conversation_id)
    .bind(seq + 1)
    .bind(seq)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO chat.entries ( \
             conversation_id, seq, entry_id, entry_kind, \
             accepted_payload_bytes, accepted_payload_sha256, \
             signed_request_bytes, request_digest, signature, \
             server_fields_bytes, outer_entry_fingerprint, \
             actor_did, actor_device_id, actor_key_id, actor_auth_generation, \
             generation, state_version, received_at \
         ) VALUES ( \
             $1, $2, $3, 'blue.catbird.chat.defs#accountDeletedEntry', \
             $4, $5, $4, $6, $7, $8, $9, \
             $10, $11, $12, $13, \
             $14, $15, $16 \
         )",
    )
    .bind(conversation_id)
    .bind(seq)
    .bind(entry_id)
    .bind(&accepted_payload_bytes)
    .bind(&accepted_payload_sha256)
    .bind(&request_digest)
    .bind(&zero_signature)
    .bind(&server_fields_bytes)
    .bind(&outer_entry_fingerprint)
    .bind(did)
    .bind(actor_device_id)
    .bind(&actor_key_id)
    .bind(actor_auth_generation)
    .bind(generation)
    .bind(state_version)
    .bind(at)
    .execute(&mut **tx)
    .await?;

    if conversation_kind == "channel" {
        // Channel retention/account-deletion control events write zero per-recipient
        // `chat.entry_recipients` / `chat.event_recipients` rows and append one
        // `chat.channel_events` row instead (Spec §6.6 item 3).
        let protocol_instance_id: Uuid = sqlx::query_scalar(
            "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
        )
        .fetch_one(&mut **tx)
        .await?;
        let payload_bytes = format!(
            r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
            conversation_id.hyphenated()
        )
        .into_bytes();
        crate::chat_protocol::repository::delivery::acquire_channel_event_order_lock(tx).await?;
        let event_position = crate::chat_protocol::repository::delivery::append_event(
            tx,
            &crate::chat_protocol::repository::delivery::NewEvent {
                event_id: Uuid::new_v4(),
                event_kind:
                    crate::chat_protocol::repository::delivery::EventKind::ConversationChanged,
                payload_bytes,
                created_at: at,
                protocol_instance_id,
            },
        )
        .await
        .map_err(|_| ErasureError::internal())?;
        crate::chat_protocol::repository::delivery::insert_channel_event(
            tx,
            conversation_id,
            event_position,
            generation,
            Some(seq),
            at,
        )
        .await
        .map_err(|_| ErasureError::internal())?;
        crate::chat_protocol::repository::delivery::enqueue_outbox(
            tx,
            Uuid::new_v4(),
            event_position,
            crate::chat_protocol::repository::delivery::OutboxWorkKind::Stream,
            at,
        )
        .await
        .map_err(|_| ErasureError::internal())?;
    } else {
        sqlx::query(
            "INSERT INTO chat.entry_recipients (conversation_id, seq, user_did, device_id, entitlement_kind) \
             SELECT DISTINCT m.conversation_id, $2, m.user_did, m.device_id, 'control' \
               FROM chat.member_devices m \
              WHERE m.conversation_id = $1 AND m.generation = $3 AND m.active \
             ON CONFLICT DO NOTHING",
        )
        .bind(conversation_id)
        .bind(seq)
        .bind(generation)
        .execute(&mut **tx)
        .await?;
    }

    crate::federation::group_fanout::prepare_group_entry_fanout(tx, &entry)
        .await
        .map_err(|error| {
            tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "queue accountDeletedEntry fan-out");
            ErasureError::internal()
        })?;
    Ok(Some(entry))
}

fn account_deleted_entry_id(conversation_id: Uuid, did: &str, deleted_at: DateTime<Utc>) -> Uuid {
    let digest = Sha256::digest(
        [
            b"CATBIRD-CHAT-ACCOUNT-DELETED-ENTRY-ID\0".as_slice(),
            conversation_id.as_bytes().as_slice(),
            &deleted_at.timestamp_millis().to_be_bytes(),
            did.as_bytes(),
        ]
        .concat(),
    );
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyIn {}

fn respond(result: ErasureResult<Vec<u8>>) -> Response {
    match result {
        Ok(bytes) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            bytes,
        )
            .into_response(),
        Err(error) => error.into_response(),
    }
}

fn decode_optional_proof_header(
    headers: &HeaderMap,
    header_name: &str,
    label: &str,
) -> ErasureResult<Option<Vec<u8>>> {
    headers
        .get(header_name)
        .map(|value| {
            let value = value
                .to_str()
                .map_err(|_| ErasureError::invalid(format!("{label} is not base64url")))?;
            decode_b64(label, value)
        })
        .transpose()
}

fn deletion_evidence(headers: &HeaderMap, bytes: &Bytes) -> ErasureResult<AccountDeletionEvidence> {
    let (write_body, signature) = write_headers(headers)?;
    let key_proof = decode_optional_proof_header(headers, KEY_PROOF_HEADER, "keyProof")?;
    let revocation_proof =
        decode_optional_proof_header(headers, REVOCATION_PROOF_HEADER, "revocationProof")?;
    let evidence = AccountDeletionEvidence {
        actor_write: AccountDeletionActorWrite {
            write_body: decode_b64(WRITE_BODY_HEADER, &write_body)?,
            signature: decode_b64(WRITE_SIGNATURE_HEADER, &signature)?,
            payload_bytes: Some(bytes.to_vec()),
        },
        key_proof,
        revocation_proof,
    };
    evidence.check_shape().map_err(ErasureError::invalid)?;
    Ok(evidence)
}

fn key_proof_unavailable(error: SpaceRelayError) -> ErasureError {
    tracing::warn!(%error, "deleteAccountData refused: device repository proof unavailable");
    ErasureError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        "the deleting device's signed repository proof could not be verified; retry before removing the PDS repository",
    )
    .with_retry_after(5)
}

fn verify_admitted_key(
    evidence: &AccountDeletionEvidence,
    signing_key: &[u8; 32],
) -> ErasureResult<()> {
    let key = VerifyingKey::from_bytes(signing_key).map_err(|_| ErasureError::internal())?;
    let signature: [u8; 64] = evidence
        .actor_write
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ErasureError::invalid("write signature must be 64 bytes"))?;
    let mut message =
        Vec::with_capacity(WRITE_DOMAIN.len() + evidence.actor_write.write_body.len());
    message.extend_from_slice(WRITE_DOMAIN);
    message.extend_from_slice(&evidence.actor_write.write_body);
    key.verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| {
            ErasureError::new(
                StatusCode::UNAUTHORIZED,
                "InvalidSignature",
                "deletion write no longer verifies under the current device key",
            )
        })
}

/// Delete the account's data for a request to `nsid` (`blue.catbird.chat.deleteAccountData`
/// or, when `compat-servers` is enabled, `blue.catbird.partridge.deleteAccountData`).
pub(crate) async fn delete_account_data_as(
    nsid: &'static str,
    pool: DbPool,
    rt: Arc<ChatRuntime>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let adm =
                admit_account_deletion(&pool, rt.cutover_enabled(), nsid, &headers, &bytes).await?;
            let EmptyIn {} = serde_json::from_slice(&bytes)
                .map_err(|error| ErasureError::invalid(format!("invalid JSON body: {error}")))?;
            let require_completion = match headers.get("catbird-require-erasure-completion") {
                None => false,
                Some(value) if value == "1" => true,
                Some(_) => {
                    return Err(ErasureError::invalid(
                        "invalid hosted erasure completion preference",
                    ))
                }
            };
            let completed = delete_admitted(&pool, &rt, &headers, &bytes, adm.clone()).await?;
            if !require_completion {
                return Ok(completed);
            }
            if has_pending_peer_erasure(&pool, &adm.did, &adm.write.operation_id).await? {
                return Err(ErasureError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "PeerErasurePending",
                    "Remote erasure deliveries are pending. Keep the account and retry this operation.",
                )
                .with_retry_after(5));
            }
            Err(ErasureError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "PeerErasureUnverified",
                "Complete peer erasure cannot be verified. Keep the account available for recovery.",
            ))
        }
        .await,
    )
}

async fn delete_admitted(
    pool: &DbPool,
    rt: &ChatRuntime,
    headers: &HeaderMap,
    bytes: &Bytes,
    adm: DeletionAdmission,
) -> ErasureResult<Vec<u8>> {
    let probe = match begin_deletion_write(pool, adm.clone()).await? {
        DeletionBegun::Replay(response) => return Ok(response),
        DeletionBegun::Fresh(w) => w,
    };
    let admitted_key = probe.caller.signing_key;
    (*probe).abort().await?;
    let mut evidence = deletion_evidence(headers, bytes)?;
    verify_admitted_key(&evidence, &admitted_key)?;
    let resolver = match rt.resolver() {
        Some(resolver) => resolver,
        None => {
            if let Some(response) = completed_write_for_admission(pool, &adm).await? {
                return Ok(response);
            }
            return Err(ErasureError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "device repository proof resolver is unavailable",
            ));
        }
    };
    let device_id = adm.device_id.to_string();
    let has_supplied_key_proof = evidence.key_proof.is_some();
    let proof_result = match evidence.key_proof.take() {
        Some(proof) => verify_supplied_chat_device_key_proof(
            resolver,
            &adm.did,
            &device_id,
            &admitted_key,
            &proof,
        )
        .await
        .map(|()| proof),
        None => fetch_chat_device_key_proof(resolver, &adm.did, &device_id, &admitted_key).await,
    };
    let proof = match proof_result {
        Ok(proof) => proof,
        Err(error) => {
            if let Some(response) = completed_write_for_admission(pool, &adm).await? {
                return Ok(response);
            }
            if has_supplied_key_proof {
                if let SpaceRelayError::InvalidRequest(msg) | SpaceRelayError::UpstreamError(msg) =
                    error
                {
                    return Err(ErasureError::invalid(msg));
                }
            }
            return Err(key_proof_unavailable(error));
        }
    };
    evidence.key_proof = Some(proof);
    let expected_operation_id = evidence.operation_id().map_err(ErasureError::invalid)?;
    let expected_signed_at = evidence.signed_at().map_err(ErasureError::invalid)?;
    let has_supplied_revocation_proof = evidence.revocation_proof.is_some();
    let revocation_result = match evidence.revocation_proof.take() {
        Some(proof) => verify_supplied_chat_device_revocation_proof(
            resolver,
            &adm.did,
            &device_id,
            &admitted_key,
            &expected_operation_id,
            expected_signed_at,
            &proof,
        )
        .await
        .map(|()| proof),
        None => {
            fetch_chat_device_revocation_proof(
                resolver,
                &adm.did,
                &device_id,
                &admitted_key,
                &expected_operation_id,
                expected_signed_at,
            )
            .await
        }
    };
    let revocation_proof = match revocation_result {
        Ok(proof) => proof,
        Err(SpaceRelayError::DeviceRevoked(reason)) => {
            tracing::warn!(%reason, "deleteAccountData refused: device revocation proof rejected device");
            if let Some(response) = completed_write_for_admission(pool, &adm).await? {
                return Ok(response);
            }
            return Err(ErasureError::device_revoked());
        }
        Err(error) => {
            if let Some(response) = completed_write_for_admission(pool, &adm).await? {
                return Ok(response);
            }
            if has_supplied_revocation_proof {
                if let SpaceRelayError::InvalidRequest(msg) | SpaceRelayError::UpstreamError(msg) =
                    error
                {
                    return Err(ErasureError::invalid(msg));
                }
            }
            return Err(key_proof_unavailable(error));
        }
    };
    evidence.revocation_proof = Some(revocation_proof);
    let c33_peers = match resolve_c33_peer_homes(pool, &adm.did).await {
        Ok(peers) => peers,
        Err(error) => {
            if let Some(response) = completed_write_for_admission(pool, &adm).await? {
                return Ok(response);
            }
            return Err(error);
        }
    };
    let mut w = match begin_deletion_write(pool, adm).await? {
        DeletionBegun::Replay(response) => return Ok(response),
        DeletionBegun::Fresh(w) => w,
    };
    if w.caller.signing_key != admitted_key {
        return Err(ErasureError::device_revoked());
    }
    let (caller, at) = (w.caller.clone(), w.instant);
    #[cfg(feature = "compat-servers")]
    let sequenced = purge_account_with_recovery(
        &mut w.tx,
        &caller.did,
        at,
        rt.i13_receipt_signer(),
        &c33_peers,
        Some(&evidence),
        rt.recovery_tombstones().map(Arc::as_ref),
    )
    .await?;
    #[cfg(not(feature = "compat-servers"))]
    let sequenced = purge_account(
        &mut w.tx,
        &caller.did,
        at,
        rt.i13_receipt_signer(),
        &c33_peers,
        Some(&evidence),
    )
    .await?;
    let resp = w
        .finish_write(serde_json::to_vec(&json!({})).map_err(|_| ErasureError::internal())?)
        .await?;
    if sequenced > 0 {
        rt.notify_events();
    }
    Ok(resp)
}
