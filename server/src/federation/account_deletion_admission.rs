//! Admission and retry records for `blue.catbird.chat.deleteAccountData`.
//!
//! A deletion carries two proofs of who asked for it:
//!
//! * a standard atproto service-auth JWT whose `lxm` is the endpoint. Its nonce is bound
//!   to this exact signed request, so the same JWT admits a retry until it expires and
//!   admits nothing else;
//! * a write body signed by an enrolled chat device's Ed25519 key, which binds the
//!   operation id, the device, the endpoint and the payload digest.
//!
//! The device and its key are locked `FOR SHARE` inside the request transaction and must be
//! current, which orders the deletion against a revocation of that device. The operation id
//! makes the request idempotent: `chat.account_deletion_receipts` replays its response.
//!
//! The header names and the signature domain say `partridge` because released clients
//! already sign those bytes.

use axum::http::{HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::account_deletion::AccountDeletionError;
use super::receipt::{
    parse_device_id, WriteBodyWire, CHAT_DELETE_ACCOUNT_DATA_NSID, WRITE_DOMAIN, WRITE_SKEW_SECONDS,
};
use crate::auth::AuthError;
use crate::storage::DbPool;

/// Base64url of the signed write body, exactly as the device signed it.
pub const WRITE_BODY_HEADER: &str = "catbird-partridge-write";
/// Base64url of the device's Ed25519 signature over the write body.
pub const WRITE_SIGNATURE_HEADER: &str = "catbird-partridge-write-signature";
/// Base64url of an optional CAR proof of the device's own repository record.
pub const KEY_PROOF_HEADER: &str = "catbird-partridge-key-proof";
/// Base64url of an optional CAR proof of the device's self-revocation record.
pub const REVOCATION_PROOF_HEADER: &str = "catbird-partridge-revocation-proof";

type Result<T> = std::result::Result<T, AccountDeletionError>;

/// The deleting device, current when it was loaded.
#[derive(Clone, Debug)]
pub struct Caller {
    pub did: String,
    pub device_id: Uuid,
    pub signing_key: [u8; 32],
}

/// A deletion request whose token and device signature verified.
#[derive(Clone, Debug)]
pub struct Admission {
    pub did: String,
    pub device_id: Uuid,
    /// The instant the request was admitted, in whole milliseconds.
    pub instant: DateTime<Utc>,
    pub write: WriteBody,
}

/// The checked fields of a signed write body.
#[derive(Clone, Debug)]
pub struct WriteBody {
    pub operation_id: [u8; 16],
    pub payload_sha256: [u8; 32],
}

fn now_ms() -> DateTime<Utc> {
    let now = crate::sim_hooks::current_utc();
    DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

fn service_auth_failure(error: AuthError) -> AccountDeletionError {
    tracing::warn!(?error, "account deletion service auth failed");
    match error {
        AuthError::TokenExpired => AccountDeletionError::new(
            StatusCode::UNAUTHORIZED,
            "AccountSessionExpired",
            "service-auth token expired",
        ),
        AuthError::RateLimitExceeded { retry_after_secs } => {
            AccountDeletionError::new(StatusCode::TOO_MANY_REQUESTS, "RateLimited", "rate limited")
                .with_retry_after(retry_after_secs)
        }
        AuthError::Internal(_) => AccountDeletionError::internal(),
        // The operator took this account down in Ozone.
        AuthError::AccountTakendown => AccountDeletionError::new(
            StatusCode::FORBIDDEN,
            "AccountTakedown",
            "the operator has taken this account down",
        ),
        // The caller's DID document could not be fetched now: nothing was
        // decided, so this is not a refusal.
        AuthError::DidResolutionUnavailable(_) => AccountDeletionError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "the caller's DID document could not be fetched now",
        )
        .with_retry_after(5),
        _ => AccountDeletionError::not_authorized("service auth failed"),
    }
}

/// Decode one base64url header.
pub fn header_b64(headers: &HeaderMap, name: &str) -> Result<Vec<u8>> {
    optional_header_b64(headers, name)?
        .ok_or_else(|| AccountDeletionError::invalid(format!("missing {name} header")))
}

/// Decode one base64url header when it is present.
pub fn optional_header_b64(headers: &HeaderMap, name: &str) -> Result<Option<Vec<u8>>> {
    headers
        .get(name)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                .ok_or_else(|| AccountDeletionError::invalid(format!("{name} is not base64url")))
        })
        .transpose()
}

/// Digest of the signed request, so a token admits retries of this deletion only. The
/// unsigned proof headers are left out: a client may add them after a failed lookup.
fn intent_digest(headers: &HeaderMap, body: &[u8]) -> [u8; 32] {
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

/// Admit `deleteAccountData`: service auth, then a write body signed by an enrolled chat
/// device over this exact `body`. A DID without a local device cannot prove that its
/// server-side history is empty, so it is refused without spending the token's nonce.
pub async fn admit(
    pool: &DbPool,
    cutover_enabled: bool,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Admission> {
    if !cutover_enabled {
        return Err(AccountDeletionError::new(
            StatusCode::BAD_REQUEST,
            "CutoverRequired",
            "the clean-chat protocol is not active on this service",
        ));
    }
    let principal = crate::auth::verify_account_deletion_service_principal(
        headers,
        pool,
        CHAT_DELETE_ACCOUNT_DATA_NSID,
    )
    .await
    .map_err(service_auth_failure)?;
    let enrolled: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did = $1)")
            .bind(principal.did())
            .fetch_one(pool)
            .await?;
    if !enrolled {
        return Err(AccountDeletionError::not_authorized(
            "account deletion requires an enrolled chat device to prove its server-side history",
        ));
    }
    let signed = header_b64(headers, WRITE_BODY_HEADER)?;
    let signature = header_b64(headers, WRITE_SIGNATURE_HEADER)?;
    let admission = verify_signed_write(pool, principal.did(), &signed, &signature, body).await?;
    crate::auth::bind_account_deletion_service_nonce(
        &principal,
        pool,
        intent_digest(headers, body),
    )
    .await
    .map_err(service_auth_failure)?;
    Ok(admission)
}

/// Verify the write body `signed` over `body` under the key of a current device of `did`.
async fn verify_signed_write(
    pool: &DbPool,
    did: &str,
    signed: &[u8],
    signature: &[u8],
    body: &[u8],
) -> Result<Admission> {
    let instant = now_ms();
    let wire: WriteBodyWire = serde_json::from_slice(signed)
        .map_err(|error| AccountDeletionError::invalid(format!("signed write body: {error}")))?;
    let device_id =
        parse_device_id(&wire.actor_device_id).map_err(AccountDeletionError::invalid)?;
    let write = check_write_body(&wire, body, instant)?;

    let mut conn = pool.acquire().await?;
    let caller = load_current_device(&mut conn, did, device_id, false).await?;
    verify_device_signature(&caller.signing_key, signed, signature)?;
    crate::chat_protocol::device_activity::mark_authenticated_deletion_activity(
        &mut conn, did, device_id, instant,
    )
    .await?;
    Ok(Admission {
        did: did.to_owned(),
        device_id,
        instant,
        write,
    })
}

/// Verify the device's signature over the write body `signed`.
pub fn verify_device_signature(
    signing_key: &[u8; 32],
    signed: &[u8],
    signature: &[u8],
) -> Result<()> {
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| AccountDeletionError::invalid("write signature must be 64 bytes"))?;
    let key =
        VerifyingKey::from_bytes(signing_key).map_err(|_| AccountDeletionError::internal())?;
    key.verify_strict(
        &[WRITE_DOMAIN, signed].concat(),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| {
        AccountDeletionError::new(
            StatusCode::UNAUTHORIZED,
            "InvalidSignature",
            "the write signature does not verify under the current device key",
        )
    })
}

fn hex_array<const N: usize>(what: &str, value: &str) -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    if value.bytes().any(|byte| byte.is_ascii_uppercase())
        || hex::decode_to_slice(value, &mut bytes).is_err()
    {
        return Err(AccountDeletionError::invalid(format!(
            "{what} must be {} lowercase hex digits",
            2 * N
        )));
    }
    Ok(bytes)
}

fn check_write_body(
    wire: &WriteBodyWire,
    body: &[u8],
    instant: DateTime<Utc>,
) -> Result<WriteBody> {
    if wire.endpoint_nsid != CHAT_DELETE_ACCOUNT_DATA_NSID {
        return Err(AccountDeletionError::invalid(
            "endpointNsid does not name this endpoint",
        ));
    }
    let payload_sha256: [u8; 32] = Sha256::digest(body).into();
    if hex_array::<32>("payloadSha256", &wire.payload_sha256)? != payload_sha256 {
        return Err(AccountDeletionError::invalid(
            "payloadSha256 does not match the request body",
        ));
    }
    let operation_id = hex_array::<16>("operationId", &wire.operation_id)?;
    let signed_at = DateTime::parse_from_rfc3339(&wire.signed_at)
        .map_err(|_| AccountDeletionError::invalid("signedAt is not an RFC 3339 datetime"))?;
    if (signed_at.with_timezone(&Utc) - instant)
        .num_seconds()
        .abs()
        > WRITE_SKEW_SECONDS
    {
        return Err(AccountDeletionError::invalid(
            "signedAt is outside the accepted window",
        ));
    }
    Ok(WriteBody {
        operation_id,
        payload_sha256,
    })
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    status: String,
    signing_public_key: Vec<u8>,
    device_revoked: bool,
    key_revoked: bool,
}

/// The caller's device and key, which must be current. With `lock`, both rows are held
/// `FOR SHARE` until the transaction ends.
async fn load_current_device(
    conn: &mut PgConnection,
    did: &str,
    device_id: Uuid,
    lock: bool,
) -> Result<Caller> {
    let lock_clause = if lock { "FOR SHARE OF d, k" } else { "" };
    let row: Option<DeviceRow> = sqlx::query_as(&format!(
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
    ))
    .bind(did)
    .bind(device_id)
    .fetch_optional(&mut *conn)
    .await?;
    let row =
        row.ok_or_else(|| AccountDeletionError::not_authorized("device is not registered"))?;
    if row.status == "revoked" || row.device_revoked || row.key_revoked {
        return Err(AccountDeletionError::device_revoked());
    }
    if row.status != "active" {
        return Err(AccountDeletionError::not_authorized(
            "device is pending approval",
        ));
    }
    Ok(Caller {
        did: did.to_owned(),
        device_id,
        signing_key: row
            .signing_public_key
            .as_slice()
            .try_into()
            .map_err(|_| AccountDeletionError::internal())?,
    })
}

/// An open request transaction holding the caller's device lock.
pub struct RequestTx {
    pub tx: Transaction<'static, Postgres>,
    pub caller: Caller,
    pub instant: DateTime<Utc>,
    write: WriteBody,
}

/// What opening the request transaction found.
pub enum Begun {
    /// The operation already completed with this response.
    Replay(Vec<u8>),
    Fresh(Box<RequestTx>),
}

/// Open the request transaction: lock the device, then replay a completed operation with
/// the same id, or refuse one whose payload or device differs.
pub async fn begin(pool: &DbPool, admission: &Admission) -> Result<Begun> {
    let mut tx = pool.begin().await?;
    let caller = load_current_device(&mut tx, &admission.did, admission.device_id, true).await?;
    lock_operation(&mut tx, admission).await?;
    if let Some(response) = completed_operation(&mut tx, admission).await? {
        return Ok(Begun::Replay(response));
    }
    Ok(Begun::Fresh(Box::new(RequestTx {
        tx,
        caller,
        instant: admission.instant,
        write: admission.write.clone(),
    })))
}

/// Serialize requests for one operation. The key is the one servers that still host
/// Partridge take, so the two never run the same operation side by side.
async fn lock_operation(conn: &mut PgConnection, admission: &Admission) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "partridge.operations:{}:{}",
            admission.did,
            hex::encode(admission.write.operation_id)
        ))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn completed_operation(
    conn: &mut PgConnection,
    admission: &Admission,
) -> Result<Option<Vec<u8>>> {
    let row: Option<(Vec<u8>, Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT payload_sha256, actor_device_id, response \
           FROM chat.account_deletion_receipts \
          WHERE owner_did = $1 AND operation_id = $2",
    )
    .bind(&admission.did)
    .bind(admission.write.operation_id.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    match row {
        None => Ok(None),
        Some((digest, actor_device_id, response))
            if digest == admission.write.payload_sha256
                && actor_device_id == admission.device_id =>
        {
            Ok(Some(response))
        }
        Some(_) => Err(idempotency_conflict(
            "operationId was already used for a different request",
        )),
    }
}

fn idempotency_conflict(message: &str) -> AccountDeletionError {
    AccountDeletionError::new(StatusCode::CONFLICT, "IdempotencyConflict", message)
}

/// Recheck an admitted deletion after an outbound proof or peer lookup failed. It takes the
/// same operation lock as [`begin`], so a concurrent request that already started its
/// final transaction finishes first.
pub async fn completed(pool: &DbPool, admission: &Admission) -> Result<Option<Vec<u8>>> {
    let mut tx = pool.begin().await?;
    lock_operation(&mut tx, admission).await?;
    let response = completed_operation(&mut tx, admission).await?;
    tx.commit().await?;
    Ok(response)
}

impl RequestTx {
    /// End a fresh-operation probe before any outbound proof lookup.
    pub async fn abort(self) -> Result<()> {
        self.tx.rollback().await?;
        Ok(())
    }

    /// Record the operation's response and commit.
    pub async fn finish(mut self, response: Vec<u8>) -> Result<Vec<u8>> {
        let inserted = sqlx::query(
            "INSERT INTO chat.account_deletion_receipts \
               (owner_did, operation_id, endpoint_nsid, payload_sha256, actor_device_id, \
                response, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(&self.caller.did)
        .bind(self.write.operation_id.as_slice())
        .bind(CHAT_DELETE_ACCOUNT_DATA_NSID)
        .bind(self.write.payload_sha256.as_slice())
        .bind(self.caller.device_id)
        .bind(&response)
        .bind(self.instant)
        .execute(&mut *self.tx)
        .await?;
        if inserted.rows_affected() == 1 {
            self.tx.commit().await?;
            return Ok(response);
        }
        self.tx.rollback().await?;
        Err(idempotency_conflict(
            "this operation completed concurrently; retry to replay it",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse as _;

    /// A caller DID document that could not be fetched now is a retryable 503, never a
    /// 401; a genuine authentication failure stays 401.
    #[test]
    fn a_did_document_outage_is_retryable_and_a_refusal_stays_401() {
        let outage = service_auth_failure(AuthError::DidResolutionUnavailable(
            "authority answered 503".into(),
        ));
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = outage.into_response();
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
        );
        let refusal = service_auth_failure(AuthError::DidResolutionFailed(
            "authority answered 404".into(),
        ));
        assert_eq!(
            (refusal.status(), refusal.name()),
            (StatusCode::UNAUTHORIZED, "NotAuthorized")
        );
    }

    /// An operator takedown keeps its own name and status, so the client can
    /// tell it apart from a failed sign-in.
    #[test]
    fn a_takedown_is_403_account_takedown() {
        let takedown = service_auth_failure(AuthError::AccountTakendown);
        assert_eq!(
            (takedown.status(), takedown.name()),
            (StatusCode::FORBIDDEN, "AccountTakedown")
        );
    }

    #[test]
    fn hex_fields_are_exact_lowercase() {
        assert_eq!(hex_array::<2>("x", "0aff").unwrap(), [0x0a, 0xff]);
        for bad in ["0AFF", "0af", "0aff00", "zzzz", ""] {
            assert!(hex_array::<2>("x", bad).is_err(), "{bad}");
        }
    }
}
