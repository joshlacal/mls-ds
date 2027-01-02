//! `blue.catbird.chat.deleteAccountData`: delete the caller's account data here.
//!
//! The request carries a device-signed write body and, optionally, the device's repository
//! proofs. `federation::account_deletion_admission` admits it and
//! `federation::account_deletion` runs the deletion.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use super::ChatRuntime;
use crate::federation::account_deletion::{
    has_pending_peer_erasure, purge_account, resolve_c33_peer_homes, AccountDeletionError,
};
use crate::federation::account_deletion_admission::{
    self as admission, Admission, Begun, KEY_PROOF_HEADER, REVOCATION_PROOF_HEADER,
    WRITE_BODY_HEADER, WRITE_SIGNATURE_HEADER,
};
use crate::federation::device_repo_proof::{
    fetch_chat_device_key_proof, fetch_chat_device_revocation_proof,
    verify_supplied_chat_device_key_proof, verify_supplied_chat_device_revocation_proof,
    DeviceRepoProofError,
};
use crate::federation::receipt::{AccountDeletionActorWrite, AccountDeletionEvidence};
use crate::storage::DbPool;

/// Asks for an answer about the deletions this server relays to other servers.
const REQUIRE_COMPLETION_HEADER: &str = "catbird-require-erasure-completion";

/// An input object with no fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyIn {}

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    match delete(&pool, &runtime, &headers, &bytes).await {
        Ok(body) => ([(CONTENT_TYPE, "application/json")], body).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn delete(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    bytes: &Bytes,
) -> Result<Vec<u8>, AccountDeletionError> {
    let admitted = admission::admit(pool, runtime.cutover_enabled(), headers, bytes).await?;
    let EmptyIn {} = serde_json::from_slice(bytes)
        .map_err(|error| AccountDeletionError::invalid(error.to_string()))?;
    let require_completion = match headers.get(REQUIRE_COMPLETION_HEADER) {
        None => false,
        Some(value) if value == "1" => true,
        Some(_) => {
            return Err(AccountDeletionError::invalid(
                "invalid hosted erasure completion preference",
            ))
        }
    };
    let completed = delete_admitted(pool, runtime, headers, bytes, &admitted).await?;
    if !require_completion {
        return Ok(completed);
    }
    if has_pending_peer_erasure(pool, &admitted.did, &admitted.write.operation_id).await? {
        return Err(AccountDeletionError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "PeerErasurePending",
            "Remote erasure deliveries are pending. Keep the account and retry this operation.",
        )
        .with_retry_after(5));
    }
    // A local reply records admission. Legacy rows, an empty queue and first-hop
    // delivery cannot establish complete lifetime coverage or downstream erasure.
    Err(AccountDeletionError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "PeerErasureUnverified",
        "Complete peer erasure cannot be verified. Keep the account available for recovery.",
    ))
}

/// The evidence every `accountDeletedEntry` of this deletion carries: the exact write body
/// and signature that were admitted, and the device's optional proofs from the headers.
fn deletion_evidence(
    headers: &HeaderMap,
    bytes: &Bytes,
) -> Result<AccountDeletionEvidence, AccountDeletionError> {
    let evidence = AccountDeletionEvidence {
        actor_write: AccountDeletionActorWrite {
            write_body: admission::header_b64(headers, WRITE_BODY_HEADER)?,
            signature: admission::header_b64(headers, WRITE_SIGNATURE_HEADER)?,
            payload_bytes: Some(bytes.to_vec()),
        },
        key_proof: admission::optional_header_b64(headers, KEY_PROOF_HEADER)?,
        revocation_proof: admission::optional_header_b64(headers, REVOCATION_PROOF_HEADER)?,
    };
    evidence
        .check_shape()
        .map_err(AccountDeletionError::invalid)?;
    Ok(evidence)
}

/// A proof the client supplied is refused when it is wrong; one that could not be fetched
/// or checked now is worth a retry.
fn proof_failure(error: DeviceRepoProofError, supplied: bool) -> AccountDeletionError {
    match error {
        DeviceRepoProofError::DeviceRevoked(reason) => {
            tracing::warn!(%reason, "deleteAccountData refused: device revocation proof rejected device");
            AccountDeletionError::device_revoked()
        }
        DeviceRepoProofError::InvalidRequest(message)
        | DeviceRepoProofError::UpstreamError(message)
            if supplied =>
        {
            AccountDeletionError::invalid(message)
        }
        error => {
            tracing::warn!(%error, "deleteAccountData refused: device repository proof unavailable");
            AccountDeletionError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "the deleting device's signed repository proof could not be verified; retry before removing the PDS repository",
            )
            .with_retry_after(5)
        }
    }
}

/// Another identical request may have committed while this one was asking a repository that
/// the deletion itself may have removed, so its response goes before this one's failure.
async fn completed_or(
    pool: &DbPool,
    admitted: &Admission,
    error: AccountDeletionError,
) -> Result<Vec<u8>, AccountDeletionError> {
    admission::completed(pool, admitted).await?.ok_or(error)
}

async fn delete_admitted(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    bytes: &Bytes,
    admitted: &Admission,
) -> Result<Vec<u8>, AccountDeletionError> {
    // A completed operation replays without asking a repository that may have been deleted
    // since the first call. A fresh probe releases its device lock before any DID or PDS
    // HTTP work.
    let probe = match admission::begin(pool, admitted).await? {
        Begun::Replay(response) => return Ok(response),
        Begun::Fresh(probe) => probe,
    };
    let admitted_key = probe.caller.signing_key;
    (*probe).abort().await?;
    let mut evidence = deletion_evidence(headers, bytes)?;
    admission::verify_device_signature(
        &admitted_key,
        &evidence.actor_write.write_body,
        &evidence.actor_write.signature,
    )?;
    let Some(resolver) = runtime.resolver() else {
        let unavailable = AccountDeletionError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "device repository proof resolver is unavailable",
        );
        return completed_or(pool, admitted, unavailable).await;
    };
    let did = &admitted.did;
    let device_id = admitted.device_id.to_string();

    let supplied = evidence.key_proof.is_some();
    let key_proof = match evidence.key_proof.take() {
        Some(proof) => {
            verify_supplied_chat_device_key_proof(resolver, did, &device_id, &admitted_key, &proof)
                .await
                .map(|()| proof)
        }
        None => fetch_chat_device_key_proof(resolver, did, &device_id, &admitted_key).await,
    };
    evidence.key_proof = match key_proof {
        Ok(proof) => Some(proof),
        Err(error) => {
            return completed_or(pool, admitted, proof_failure(error, supplied)).await;
        }
    };

    let operation_id = evidence
        .operation_id()
        .map_err(AccountDeletionError::invalid)?;
    let signed_at = evidence
        .signed_at()
        .map_err(AccountDeletionError::invalid)?;
    let supplied = evidence.revocation_proof.is_some();
    let revocation_proof = match evidence.revocation_proof.take() {
        Some(proof) => verify_supplied_chat_device_revocation_proof(
            resolver,
            did,
            &device_id,
            &admitted_key,
            &operation_id,
            signed_at,
            &proof,
        )
        .await
        .map(|()| proof),
        None => {
            fetch_chat_device_revocation_proof(
                resolver,
                did,
                &device_id,
                &admitted_key,
                &operation_id,
                signed_at,
            )
            .await
        }
    };
    evidence.revocation_proof = match revocation_proof {
        Ok(proof) => Some(proof),
        Err(error) => {
            return completed_or(pool, admitted, proof_failure(error, supplied)).await;
        }
    };

    // Peer homes resolve over HTTP, so before the transaction opens.
    let c33_peers = match resolve_c33_peer_homes(pool, did).await {
        Ok(peers) => peers,
        Err(error) => return completed_or(pool, admitted, error).await,
    };
    let mut request = match admission::begin(pool, admitted).await? {
        Begun::Replay(response) => return Ok(response),
        Begun::Fresh(request) => request,
    };
    // The device row is locked again after the external reads. A rotation or revocation
    // during that window cannot bind a proof for the old key to a write admitted under the
    // new one.
    if request.caller.signing_key != admitted_key {
        return Err(AccountDeletionError::device_revoked());
    }
    let at = request.instant;
    let sequenced = purge_account(
        &mut request.tx,
        did,
        at,
        runtime.i13_receipt_signer(),
        &c33_peers,
        Some(&evidence),
    )
    .await?;
    let response = request.finish(b"{}".to_vec()).await?;
    if sequenced > 0 {
        runtime.notify_events();
    }
    Ok(response)
}
