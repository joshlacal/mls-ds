// Standard ATProto service-auth cryptographic verification for clean chat.
//
// Successful values are deliberately *pre-replay* evidence. They are
// non-Clone, cannot be constructed outside this module, and do not represent
// device authority until the repository atomically consumes all replay keys
// and validates stored device state in the same transaction.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

use super::{
    model::AuthPrimitiveError,
    repository::auth::{ReplayAuditIds, RepositoryAuthorityClass, RepositoryAuthorityReceipt},
    transcript::{
        verify_signed_mutation, CanonicalSignedMutation, VerifiedEnrollmentBody,
        VerifiedSignedMutation,
    },
    validation::{
        validate_first_execution_signed_at, BareDid, CanonicalHttpMethod, CanonicalUuidV4,
        KeyThumbprint, NumericDate, TrustedRequestInstant, ValidatedChatNsid,
    },
};
use crate::auth::{VerifiedServicePrincipal, MLS_APPVIEW_SERVICE_REF};

/// Authentication evidence for clean chat routes (standard ATProto service auth).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PreReplayAuthenticationEvidence {
    StandardService(StandardServiceEvidence),
}

/// Standard ATProto service-auth evidence for MLS v2 AppView routes.
/// Carries no Nest, DPoP, or JKT authority.
#[derive(Debug)]
pub struct StandardServiceEvidence {
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub(crate) principal: VerifiedServicePrincipal,
    pub(crate) subject: BareDid,
    pub(crate) device_id: CanonicalUuidV4,
    pub(crate) endpoint: ValidatedChatNsid,
    pub(crate) method: CanonicalHttpMethod,
    pub(crate) trusted_instant: TrustedRequestInstant,
    pub(crate) enrollment_body: Option<VerifiedEnrollmentBody>,
    pub(crate) token_iat: NumericDate,
    pub(crate) token_exp: NumericDate,
    pub(crate) token_sha256: [u8; 32],
    pub(crate) jti_sha256: [u8; 32],
}

/// Cryptographic evidence that still requires one atomic repository operation
/// to consume replay identities and validate the exact stored device row.
/// It is neither final authority nor replay-consumed state.
#[derive(Debug)]
pub struct PreReplayCryptographicVerification {
    evidence: PreReplayAuthenticationEvidence,
}

impl PreReplayCryptographicVerification {
    /// Replicate pre-replay verification evidence solely when retrying a
    /// `SignedOperationAdmission` after a rolled-back transaction (for example,
    /// on `StaleOrMissingProjection`), avoiding double replay-nonce consumption.
    /// `PreReplayCryptographicVerification` intentionally remains `!Clone`.
    pub(crate) fn clone_for_rolled_back_retry(&self) -> Self {
        let PreReplayAuthenticationEvidence::StandardService(e) = &self.evidence;
        let evidence = PreReplayAuthenticationEvidence::StandardService(StandardServiceEvidence {
            principal: e.principal.clone(),
            subject: e.subject.clone(),
            device_id: e.device_id.clone(),
            endpoint: e.endpoint.clone(),
            method: e.method.clone(),
            trusted_instant: e.trusted_instant.clone(),
            enrollment_body: e
                .enrollment_body
                .as_ref()
                .map(VerifiedEnrollmentBody::clone_for_rolled_back_retry),
            token_iat: e.token_iat,
            token_exp: e.token_exp,
            token_sha256: e.token_sha256,
            jti_sha256: e.jti_sha256,
        });
        Self { evidence }
    }

    pub const fn is_standard_service_auth(&self) -> bool {
        matches!(
            self.evidence,
            PreReplayAuthenticationEvidence::StandardService(_)
        )
    }
    pub fn standard_service_evidence(&self) -> Option<&StandardServiceEvidence> {
        let PreReplayAuthenticationEvidence::StandardService(evidence) = &self.evidence;
        Some(evidence)
    }
    fn inner(&self) -> &StandardServiceEvidence {
        let PreReplayAuthenticationEvidence::StandardService(evidence) = &self.evidence;
        evidence
    }
    pub fn subject(&self) -> &BareDid {
        &self.inner().subject
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn audience(&self) -> &str {
        MLS_APPVIEW_SERVICE_REF
    }
    pub fn device_id(&self) -> &CanonicalUuidV4 {
        &self.inner().device_id
    }
    pub fn dpop_jkt(&self) -> Option<&KeyThumbprint> {
        None
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn auth_time(&self) -> Option<NumericDate> {
        Some(self.inner().token_iat)
    }
    pub fn enrollment_body(&self) -> Option<&VerifiedEnrollmentBody> {
        self.inner().enrollment_body.as_ref()
    }
    pub fn validate_enrollment_first_execution_signed_at(&self) -> Result<(), AuthPrimitiveError> {
        let body = self
            .enrollment_body()
            .ok_or_else(|| AuthPrimitiveError::invalid("authentication is not enrollment"))?;
        validate_first_execution_signed_at(body.signed_at(), self.trusted_instant())
    }
    pub fn endpoint(&self) -> &ValidatedChatNsid {
        &self.inner().endpoint
    }
    pub fn method(&self) -> &CanonicalHttpMethod {
        &self.inner().method
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn htu(&self) -> &str {
        ""
    }
    pub fn trusted_instant(&self) -> &TrustedRequestInstant {
        &self.inner().trusted_instant
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn chat_instance(&self) -> Option<&CanonicalUuidV4> {
        None
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn token_iat(&self) -> NumericDate {
        self.inner().token_iat
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn token_exp(&self) -> NumericDate {
        self.inner().token_exp
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn proof_iat(&self) -> NumericDate {
        self.inner().token_iat
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn token_sha256(&self) -> &[u8; 32] {
        &self.inner().token_sha256
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub fn proof_sha256(&self) -> &[u8; 32] {
        &self.inner().jti_sha256
    }
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub const fn requires_atomic_replay_consumption(&self) -> bool {
        true
    }
}

// Retained for test-support, feature-gated proof hooks, or integration test harnesses.
#[allow(dead_code)]
fn canonical_uuid_from_digest(bytes: &[u8]) -> Result<CanonicalUuidV4, AuthPrimitiveError> {
    let digest = Sha256::digest(bytes);
    let mut uuid_bytes: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("service-auth replay digest"))?;
    uuid_bytes[6] = (uuid_bytes[6] & 0x0f) | 0x40;
    uuid_bytes[8] = (uuid_bytes[8] & 0x3f) | 0x80;
    CanonicalUuidV4::parse(&Uuid::from_bytes(uuid_bytes).hyphenated().to_string())
}

/// Create verified standard ATProto service-auth evidence.
/// Contains only VerifiedServicePrincipal and request parameters — no compatibility JKT.
pub(crate) fn standard_service_auth_evidence(
    principal: VerifiedServicePrincipal,
    device_id: &str,
    method: CanonicalHttpMethod,
    trusted_instant: TrustedRequestInstant,
    enrollment_body: Option<VerifiedEnrollmentBody>,
) -> Result<PreReplayCryptographicVerification, AuthPrimitiveError> {
    let subject = BareDid::parse(principal.did())?;
    let device_id = CanonicalUuidV4::parse(device_id)?;
    let endpoint = ValidatedChatNsid::parse(principal.endpoint_nsid())?;
    if let Some(body) = &enrollment_body {
        if body.subject().as_str() != subject.as_str()
            || body.device_id().as_str() != device_id.as_str()
        {
            return Err(AuthPrimitiveError::invalid(
                "enrollment body actor/device does not match service principal",
            ));
        }
    }
    let token_sha256 = Sha256::digest(principal.token_bytes()).into();
    let jti_sha256 = Sha256::digest(principal.jti().as_bytes()).into();
    let token_iat = NumericDate::new(principal.iat())?;
    let token_exp = NumericDate::new(principal.exp())?;
    Ok(PreReplayCryptographicVerification {
        evidence: PreReplayAuthenticationEvidence::StandardService(StandardServiceEvidence {
            principal,
            subject,
            device_id,
            endpoint,
            method,
            trusted_instant,
            enrollment_body,
            token_iat,
            token_exp,
            token_sha256,
            jti_sha256,
        }),
    })
}

/// Final, non-Clone request authority. The only constructors require the
/// repository's sealed receipt proving that replay consumption committed.
#[derive(Debug)]
pub struct VerifiedChatDeviceRequest {
    pre_replay: PreReplayCryptographicVerification,
    mutation: Option<VerifiedSignedMutation>,
    repository_receipt: RepositoryAuthorityReceipt,
}

impl VerifiedChatDeviceRequest {
    pub fn is_standard_service_auth(&self) -> bool {
        self.pre_replay.is_standard_service_auth()
    }

    pub fn subject(&self) -> &BareDid {
        self.pre_replay.subject()
    }

    pub fn device_id(&self) -> &CanonicalUuidV4 {
        self.pre_replay.device_id()
    }

    pub fn dpop_jkt(&self) -> Option<&KeyThumbprint> {
        self.pre_replay.dpop_jkt()
    }

    pub fn endpoint(&self) -> &ValidatedChatNsid {
        self.pre_replay.endpoint()
    }

    pub fn trusted_instant(&self) -> &TrustedRequestInstant {
        self.pre_replay.trusted_instant()
    }

    pub fn mutation(&self) -> Option<&VerifiedSignedMutation> {
        self.mutation.as_ref().or_else(|| {
            self.pre_replay
                .enrollment_body()
                .map(VerifiedEnrollmentBody::mutation)
        })
    }

    pub(super) fn repository_receipt(&self) -> &RepositoryAuthorityReceipt {
        &self.repository_receipt
    }

    pub(super) fn pre_replay(&self) -> &PreReplayCryptographicVerification {
        &self.pre_replay
    }
}

pub(super) fn mint_unsigned_repository_authority(
    pre_replay: PreReplayCryptographicVerification,
    repository_receipt: RepositoryAuthorityReceipt,
) -> VerifiedChatDeviceRequest {
    VerifiedChatDeviceRequest {
        pre_replay,
        mutation: None,
        repository_receipt,
    }
}

pub(super) fn mint_signed_repository_authority(
    pre_replay: PreReplayCryptographicVerification,
    canonical: CanonicalSignedMutation,
    stored_public_key: &[u8],
    repository_receipt: RepositoryAuthorityReceipt,
) -> Result<VerifiedChatDeviceRequest, AuthPrimitiveError> {
    // Host clock by design: `signed_at` is the client's signed wall time, and
    // the window bounds client/server wall-clock skew at request arrival (like
    // the JWT iat/exp and DPoP iat checks on the same trusted instant). No
    // database timestamp takes part in this comparison.
    validate_first_execution_signed_at(canonical.signed_at(), pre_replay.trusted_instant())?;
    let mutation = verify_signed_mutation(canonical, stored_public_key)?;
    Ok(VerifiedChatDeviceRequest {
        pre_replay,
        mutation: Some(mutation),
        repository_receipt,
    })
}

pub(super) fn mint_enrollment_repository_authority(
    pre_replay: PreReplayCryptographicVerification,
    repository_receipt: RepositoryAuthorityReceipt,
) -> Result<VerifiedChatDeviceRequest, AuthPrimitiveError> {
    pre_replay.validate_enrollment_first_execution_signed_at()?;
    Ok(VerifiedChatDeviceRequest {
        pre_replay,
        mutation: None,
        repository_receipt,
    })
}

// ---------------------------------------------------------------------------
// Opaque existing-device read admission (Stage B).
//
// A committed `VerifiedChatDeviceRequest` is the only input. Sealing produces
// an opaque `VerifiedReadAdmission` whose private binding retains the exact
// repository-locked coordinates. Handlers can name that value but can read
// nothing from it: there is no getter, no `Clone`/`Copy`, no `Debug`, no
// serde, and no constructor other than `seal_read_admission`.
//
// Authority is spent through closed per-endpoint budgets. `GetDevices` mints
// exactly one attempt; `GetOwnDevices` mints exactly three. Each attempt is
// consumed by verifying one separately locked database row, and only that
// consuming verification mints `VerifiedExistingDeviceReadRow`.
// ---------------------------------------------------------------------------

/// Redacted read-admission failure. Every variant is a unit variant, so no
/// `Debug` rendering can carry requester DID, device, JKT, generation, key,
/// replay, or transaction material. Deliberately non-`Clone`, non-`Copy`, and
/// non-serde.
#[derive(Debug)]
pub(crate) enum ReadAdmissionBindingError {
    /// The committed receipt is not an existing-device authority.
    AuthorityClass,
    /// The request carries a mutation, enrollment, rebind, auth-transaction,
    /// or operation shape that no read endpoint accepts.
    OperationShape,
    /// The validated endpoint is not the budget's closed endpoint.
    EndpointBinding,
    /// The canonical method is not the endpoint-owned method.
    MethodBinding,
    /// Repository-locked DID/device coordinates are absent or drifted.
    RequesterCoordinates,
    /// The textual JKT is absent, noncanonical, not exactly 32 bytes, or
    /// drifted from the sealed digest.
    Thumbprint,
    /// The authentication generation is absent, not a positive signed `i64`,
    /// or drifted.
    Generation,
    /// The active key ID or locked signing-key digest is absent or drifted.
    KeyBinding,
    /// The locked device row is not active.
    DeviceStatus,
    /// The locked device key carries a revocation instant.
    KeyRevoked,
    /// The locked row failed its structural evidence checks.
    LockedRowShape,
    /// A protected operation ran under a transaction other than the one that
    /// produced the verified row.
    TransactionIdentity,
    /// The retained trusted instant could not be reduced to a whole-second
    /// repository-owned base timestamp.
    BoundedTimestamp,
}

/// The two closed read endpoints owned by the conversion methods. They are
/// module constants, never caller arguments.
const GET_DEVICES_ENDPOINT_NSID: &str = "blue.catbird.chat.getDevices";
const GET_OWN_DEVICES_ENDPOINT_NSID: &str = "blue.catbird.chat.getOwnDevices";
/// Canonical method owned by both closed read endpoints.
const READ_ENDPOINT_CANONICAL_METHOD: &str = "GET";
/// The fixed `GetOwnDevices` attempt budget. A fourth element is
/// unrepresentable because the field is a fixed-size array of exactly this
/// length and no push/reset/mint operation exists.
const GET_OWN_DEVICES_ATTEMPT_BUDGET: usize = 3;

/// Private admission binding. Every field is repository-locked evidence taken
/// from the committed receipt; nothing here is caller-supplied.
struct ReadAdmissionBinding {
    endpoint: ValidatedChatNsid,
    method: CanonicalHttpMethod,
    locked_did: String,
    locked_device_id: Uuid,
    locked_jkt_digest: Option<[u8; 32]>,
    locked_auth_generation: i64,
    locked_key_id: String,
    locked_signing_key_sha256: [u8; 32],
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    replay_ids: ReplayAuditIds,
    trusted_instant: TrustedRequestInstant,
}

/// Opaque committed read authority. Constructible only by
/// [`seal_read_admission`], readable by nobody.
pub(crate) struct VerifiedReadAdmission {
    binding: ReadAdmissionBinding,
}

/// Closed one-attempt `GetDevices` budget.
pub(in crate::chat_protocol) struct GetDevicesReadAdmission {
    attempt: ReadAdmissionAttempt,
}

/// Closed one-attempt historical candidate-key read budget.
pub(in crate::chat_protocol) struct GetDeviceKeyReadAdmission {
    attempt: ReadAdmissionAttempt,
}

/// Closed fixed three-attempt `GetOwnDevices` budget.
pub(in crate::chat_protocol) struct GetOwnDevicesReadAdmission {
    attempts: [ReadAdmissionAttempt; GET_OWN_DEVICES_ATTEMPT_BUDGET],
}

/// One spendable read attempt. It is minted only by a budget conversion and is
/// destroyed by the single consuming verification below.
pub(in crate::chat_protocol) struct ReadAdmissionAttempt {
    binding: Arc<ReadAdmissionBinding>,
}

/// Borrowed carrier for the two `WHERE` bind parameters of the ordered device
/// and key `FOR UPDATE` statements, and nothing else.
///
/// It is the transfer described by the sealed authority: the lock coordinates
/// "are transferred only within the private consuming operation from the
/// attempt to the exact repository lock path". The borrow is what enforces
/// "within" — this carrier cannot outlive the attempt it came from, so it
/// cannot escape the facade.
///
/// It deliberately carries **no** textual JKT, generation, key evidence,
/// replay evidence, request object, budget, or transaction identity. That is
/// load-bearing, not conservatism: if the JKT or the generation reached the
/// repository through this seam, the repository would hand them straight back
/// and [`ReadAdmissionAttempt::consume_verify_locked_row`] would be comparing
/// the hidden binding against itself, making every drift check vacuous. Those
/// values must reach the facade only as row values read out of the locked
/// rows themselves. The authority independently states that they have no
/// getter.
pub(in crate::chat_protocol) struct ReadLockCoordinates<'a> {
    pub(in crate::chat_protocol) did: &'a str,
    pub(in crate::chat_protocol) device_id: Uuid,
}

/// Structural evidence carried from two separately locked repository rows to
/// the hidden receipt verifier. Constructing it proves nothing about
/// authority.
pub(in crate::chat_protocol) struct LockedReadDatabaseRow {
    transaction_id: Box<str>,
    did: Box<str>,
    device_id: Uuid,
    device_status: Box<str>,
    textual_jkt: Option<Box<str>>,
    auth_generation: i64,
    key_id: Box<str>,
    signing_public_key_sha256: [u8; 32],
    key_revoked_at: Option<DateTime<Utc>>,
}

/// Exact private same-transaction proof. It exposes no raw field or getter;
/// the only observable behaviour is the same-transaction check and the
/// whole-second base-timestamp derivation below.
pub(in crate::chat_protocol) struct VerifiedExistingDeviceReadRow {
    transaction_id: Box<str>,
    trusted_instant: TrustedRequestInstant,
}

/// Decode a canonical textual JWK thumbprint to its exact raw 32-byte digest.
///
/// This is a URL-safe, no-padding base64 decode, an exact 32-byte conversion,
/// and a re-encode equality check. The JKT text is never hashed: SHA-256 of the
/// text would produce a different value entirely.
fn decode_canonical_thumbprint_digest(
    textual_jkt: &str,
) -> Result<[u8; 32], ReadAdmissionBindingError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(textual_jkt)
        .map_err(|_| ReadAdmissionBindingError::Thumbprint)?;
    let digest: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ReadAdmissionBindingError::Thumbprint)?;
    if URL_SAFE_NO_PAD.encode(digest) != textual_jkt {
        return Err(ReadAdmissionBindingError::Thumbprint);
    }
    Ok(digest)
}

/// Seal one committed, successful `VerifiedChatDeviceRequest` into an opaque
/// read admission.
///
/// The request must be an existing-device authority with no mutation and no
/// operation identifier, and its cryptographic subject/device/JKT must equal
/// the coordinates the repository actually locked. `context::admit_unsigned_read`
/// is the sole non-test caller.
pub(crate) fn seal_read_admission(
    request: VerifiedChatDeviceRequest,
) -> Result<VerifiedReadAdmission, ReadAdmissionBindingError> {
    if request.mutation().is_some() {
        return Err(ReadAdmissionBindingError::OperationShape);
    }
    let pre_replay = request.pre_replay();
    if pre_replay.enrollment_body().is_some() {
        return Err(ReadAdmissionBindingError::OperationShape);
    }

    let receipt = request.repository_receipt();
    if receipt.class() != RepositoryAuthorityClass::ExistingDevice {
        return Err(ReadAdmissionBindingError::AuthorityClass);
    }
    if receipt.operation_id().is_some() {
        return Err(ReadAdmissionBindingError::OperationShape);
    }

    let endpoint = pre_replay.endpoint().clone();
    let endpoint_owned_method = endpoint
        .dpop_method()
        .map_err(|_| ReadAdmissionBindingError::MethodBinding)?;
    if pre_replay.method() != &endpoint_owned_method {
        return Err(ReadAdmissionBindingError::MethodBinding);
    }

    // Exactly one seam into the receipt. The pre-existing raw mutation getters
    // (`locked_jkt`, `locked_auth_generation`, `locked_key_id`,
    // `locked_signing_key_sha256`) are deliberately NOT invoked on the read
    // path; the coordinate accessor already guarantees an existing-device
    // class, complete device-then-key evidence, and a positive signed `i64`
    // generation.
    let coordinates = receipt
        .locked_existing_device_read_coordinates()
        .ok_or(ReadAdmissionBindingError::RequesterCoordinates)?;

    if coordinates.did != pre_replay.subject().as_str()
        || coordinates.device_id.as_bytes() != pre_replay.device_id().as_bytes()
    {
        return Err(ReadAdmissionBindingError::RequesterCoordinates);
    }
    let locked_jkt_digest = if let Some(jkt) = pre_replay.dpop_jkt() {
        if coordinates.textual_jkt != Some(jkt.as_str()) {
            return Err(ReadAdmissionBindingError::Thumbprint);
        }
        Some(decode_canonical_thumbprint_digest(jkt.as_str())?)
    } else {
        None
    };
    if coordinates.auth_generation <= 0 {
        return Err(ReadAdmissionBindingError::Generation);
    }

    let locked_did = coordinates.did.to_owned();
    let locked_device_id = coordinates.device_id;
    let locked_auth_generation = coordinates.auth_generation;
    let locked_key_id = coordinates.key_id.to_owned();
    let locked_signing_key_sha256 = *coordinates.signing_key_sha256;

    let replay_ids = receipt.replay_ids();
    let trusted_instant = pre_replay.trusted_instant().clone();

    Ok(VerifiedReadAdmission {
        binding: ReadAdmissionBinding {
            endpoint,
            method: endpoint_owned_method,
            locked_did,
            locked_device_id,
            locked_jkt_digest,
            locked_auth_generation,
            locked_key_id,
            locked_signing_key_sha256,
            replay_ids,
            trusted_instant,
        },
    })
}

impl VerifiedReadAdmission {
    /// Private endpoint gate shared by both conversions. It is not a seam: the
    /// closed endpoint/method are module constants supplied by the two public
    /// conversion methods below, never by a caller.
    fn into_closed_endpoint_binding(
        self,
        endpoint_nsid: &'static str,
        canonical_method: &'static str,
    ) -> Result<ReadAdmissionBinding, ReadAdmissionBindingError> {
        if self.binding.endpoint.as_str() != endpoint_nsid {
            return Err(ReadAdmissionBindingError::EndpointBinding);
        }
        let endpoint_owned_method = self
            .binding
            .endpoint
            .dpop_method()
            .map_err(|_| ReadAdmissionBindingError::MethodBinding)?;
        if self.binding.method != endpoint_owned_method
            || self.binding.method.as_str() != canonical_method
        {
            return Err(ReadAdmissionBindingError::MethodBinding);
        }
        Ok(self.binding)
    }

    /// Mint the closed `GetDevices` budget: exactly one attempt.
    pub(in crate::chat_protocol) fn into_get_devices_read_admission(
        self,
    ) -> Result<GetDevicesReadAdmission, ReadAdmissionBindingError> {
        let binding = self.into_closed_endpoint_binding(
            GET_DEVICES_ENDPOINT_NSID,
            READ_ENDPOINT_CANONICAL_METHOD,
        )?;
        Ok(GetDevicesReadAdmission {
            attempt: ReadAdmissionAttempt {
                binding: Arc::new(binding),
            },
        })
    }

    /// Mint one exact-endpoint attempt for an immutable candidate-key read.
    pub(in crate::chat_protocol) fn into_get_device_key_read_admission(
        self,
    ) -> Result<GetDeviceKeyReadAdmission, ReadAdmissionBindingError> {
        let binding = self.into_closed_endpoint_binding(
            "blue.catbird.chat.getDeviceKey",
            READ_ENDPOINT_CANONICAL_METHOD,
        )?;
        Ok(GetDeviceKeyReadAdmission {
            attempt: ReadAdmissionAttempt {
                binding: Arc::new(binding),
            },
        })
    }

    /// Mint the closed `GetOwnDevices` budget: exactly three attempts.
    pub(in crate::chat_protocol) fn into_get_own_devices_read_admission(
        self,
    ) -> Result<GetOwnDevicesReadAdmission, ReadAdmissionBindingError> {
        let binding = Arc::new(self.into_closed_endpoint_binding(
            GET_OWN_DEVICES_ENDPOINT_NSID,
            READ_ENDPOINT_CANONICAL_METHOD,
        )?);
        Ok(GetOwnDevicesReadAdmission {
            attempts: [
                ReadAdmissionAttempt {
                    binding: Arc::clone(&binding),
                },
                ReadAdmissionAttempt {
                    binding: Arc::clone(&binding),
                },
                ReadAdmissionAttempt { binding },
            ],
        })
    }
}

impl GetDevicesReadAdmission {
    pub(in crate::chat_protocol) fn into_attempt(self) -> ReadAdmissionAttempt {
        self.attempt
    }
}

impl GetDeviceKeyReadAdmission {
    pub(in crate::chat_protocol) fn into_attempt(self) -> ReadAdmissionAttempt {
        self.attempt
    }
}

impl GetOwnDevicesReadAdmission {
    pub(in crate::chat_protocol) fn into_attempts(
        self,
    ) -> [ReadAdmissionAttempt; GET_OWN_DEVICES_ATTEMPT_BUDGET] {
        self.attempts
    }
}

impl LockedReadDatabaseRow {
    /// Structural evidence only.
    ///
    /// Returning `Ok` proves that two separately locked rows produced a
    /// well-shaped device/key tuple inside one transaction. It proves nothing
    /// about authority: only [`ReadAdmissionAttempt::consume_verify_locked_row`]
    /// can turn this into a verified row.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::chat_protocol) fn from_repository_lock(
        transaction_id: Box<str>,
        did: Box<str>,
        device_id: Uuid,
        device_status: Box<str>,
        textual_jkt: Option<Box<str>>,
        auth_generation: i64,
        key_id: Box<str>,
        signing_public_key_sha256: [u8; 32],
        key_revoked_at: Option<DateTime<Utc>>,
    ) -> Result<Self, ReadAdmissionBindingError> {
        if transaction_id.is_empty()
            || did.is_empty()
            || device_status.is_empty()
            || key_id.is_empty()
            || device_id.is_nil()
            || auth_generation <= 0
        {
            return Err(ReadAdmissionBindingError::LockedRowShape);
        }
        if let Some(jkt) = &textual_jkt {
            decode_canonical_thumbprint_digest(jkt)
                .map_err(|_| ReadAdmissionBindingError::LockedRowShape)?;
        }
        Ok(Self {
            transaction_id,
            did,
            device_id,
            device_status,
            textual_jkt,
            auth_generation,
            key_id,
            signing_public_key_sha256,
            key_revoked_at,
        })
    }
}

impl ReadAdmissionAttempt {
    /// The exact repository-locked DID and device UUID to bind into the
    /// ordered `chat.devices` then `chat.device_keys` `FOR UPDATE` statements.
    ///
    /// Deliberately takes `&self` and does **not** consume the attempt: the
    /// attempt must still be spent by
    /// [`ReadAdmissionAttempt::consume_verify_locked_row`], or the
    /// one-attempt-one-verified-row accounting would break and a budget could
    /// authorize a lock it never verified.
    pub(in crate::chat_protocol) fn lock_coordinates(&self) -> ReadLockCoordinates<'_> {
        ReadLockCoordinates {
            did: self.binding.locked_did.as_str(),
            device_id: self.binding.locked_device_id,
        }
    }

    /// Spend this attempt against one separately locked device/key row.
    ///
    /// The attempt is consumed by value, so no attempt can be reused and no
    /// failed verification leaves spendable authority behind. Device activity
    /// and key revocation stay separate checks.
    pub(in crate::chat_protocol) fn consume_verify_locked_row(
        self,
        row: LockedReadDatabaseRow,
    ) -> Result<VerifiedExistingDeviceReadRow, ReadAdmissionBindingError> {
        let binding = self.binding;
        if &*row.device_status != "active"
            && !(binding.endpoint.as_str() == GET_OWN_DEVICES_ENDPOINT_NSID
                && &*row.device_status == "pending_approval")
        {
            return Err(ReadAdmissionBindingError::DeviceStatus);
        }
        if row.key_revoked_at.is_some() {
            return Err(ReadAdmissionBindingError::KeyRevoked);
        }
        if &*row.did != binding.locked_did.as_str() || row.device_id != binding.locked_device_id {
            return Err(ReadAdmissionBindingError::RequesterCoordinates);
        }
        if let Some(expected_digest) = binding.locked_jkt_digest {
            let textual = row
                .textual_jkt
                .as_deref()
                .ok_or(ReadAdmissionBindingError::Thumbprint)?;
            if decode_canonical_thumbprint_digest(textual)? != expected_digest {
                return Err(ReadAdmissionBindingError::Thumbprint);
            }
        }
        if row.auth_generation <= 0 || row.auth_generation != binding.locked_auth_generation {
            return Err(ReadAdmissionBindingError::Generation);
        }
        if &*row.key_id != binding.locked_key_id.as_str()
            || row.signing_public_key_sha256 != binding.locked_signing_key_sha256
        {
            return Err(ReadAdmissionBindingError::KeyBinding);
        }
        Ok(VerifiedExistingDeviceReadRow {
            transaction_id: row.transaction_id,
            trusted_instant: binding.trusted_instant.clone(),
        })
    }
}

impl VerifiedExistingDeviceReadRow {
    /// Confirm this proof belongs to the transaction that is about to run a
    /// protected query. A proof minted under transaction A is terminal — never
    /// a retryable snapshot conflict — under transaction B.
    ///
    /// This is a checker, not a getter: the retained identity never leaves.
    pub(in crate::chat_protocol) fn verify_same_transaction(
        &self,
        transaction_id: &str,
    ) -> Result<(), ReadAdmissionBindingError> {
        if &*self.transaction_id == transaction_id {
            Ok(())
        } else {
            Err(ReadAdmissionBindingError::TransactionIdentity)
        }
    }

    /// The repository-owned base timestamp for a durable session built under
    /// this proof: the retained trusted request instant truncated to a whole
    /// second.
    ///
    /// This is a **derivation, not a getter**. The retained
    /// `TrustedRequestInstant` never leaves the type, and no sub-second value
    /// can cross this boundary: `TrustedRequestInstant::capture` samples at
    /// millisecond precision, and `inventory::unix_seconds` rejects any
    /// timestamp whose `timestamp_subsec_nanos()` is nonzero. Truncating here
    /// makes that a structural property of the boundary rather than a
    /// convention the repository has to remember.
    ///
    /// It deliberately takes **no TTL, duration, or expiry** and computes no
    /// `expires_at`. The bound is repository-owned: `inventory.rs` owns the
    /// session TTL constant and derives the expiry from this base itself. A
    /// session-policy value has no business inside the admission module.
    pub(in crate::chat_protocol) fn bounded_snapshot_created_at(
        &self,
    ) -> Result<DateTime<Utc>, ReadAdmissionBindingError> {
        DateTime::from_timestamp(self.trusted_instant.datetime().timestamp(), 0)
            .ok_or(ReadAdmissionBindingError::BoundedTimestamp)
    }
}

// ---------------------------------------------------------------------------
// B-read seam (seam authority amendment §2, fix round 3 §9): the two additive
// `VerifiedReadAdmission` conversions that validate the hidden endpoint and
// canonical method against `&'static str` NSID/method constants before minting
// attempts. The constants come only from B-read's closed endpoint enums via
// `read_authority.rs`'s two free functions; this file stays lexically
// self-contained (no crate-qualified chat_protocol references) so the eleven
// integration crates that path-include it keep compiling. This block is the
// entire B-read slice of `dpop.rs`; it is placed AFTER the sealed read section
// so the sealed B-auth read-section guards keep their window and count. No new
// `use` statement was added.
// ---------------------------------------------------------------------------

impl VerifiedReadAdmission {
    /// B-read seam: validate the hidden endpoint/method and mint exactly one
    /// attempt for an ordinary read endpoint.
    ///
    /// The hidden binding is validated against the `&'static str` NSID and
    /// canonical method supplied by B-read's closed ordinary-endpoint enum
    /// BEFORE any SQL: a foreign ordinary endpoint or a method mismatch fails
    /// with `EndpointBinding`/`MethodBinding` and spends nothing.
    pub(in crate::chat_protocol) fn into_single_read_attempt(
        self,
        endpoint_nsid: &'static str,
        canonical_method: &'static str,
    ) -> Result<ReadAdmissionAttempt, ReadAdmissionBindingError> {
        let binding = self.into_closed_endpoint_binding(endpoint_nsid, canonical_method)?;
        Ok(ReadAdmissionAttempt {
            binding: Arc::new(binding),
        })
    }

    /// B-read seam: validate the hidden endpoint/method and mint exactly three
    /// attempts for the inventory endpoint.
    ///
    /// A fourth element is unrepresentable because the field is a fixed-size
    /// array of exactly this length and no push/reset/mint operation exists.
    pub(in crate::chat_protocol) fn into_inventory_read_attempts(
        self,
        endpoint_nsid: &'static str,
        canonical_method: &'static str,
    ) -> Result<[ReadAdmissionAttempt; 3], ReadAdmissionBindingError> {
        let binding = Arc::new(self.into_closed_endpoint_binding(endpoint_nsid, canonical_method)?);
        Ok([
            ReadAdmissionAttempt {
                binding: Arc::clone(&binding),
            },
            ReadAdmissionAttempt {
                binding: Arc::clone(&binding),
            },
            ReadAdmissionAttempt { binding },
        ])
    }
}

#[cfg(test)]
pub(crate) mod repository_test_evidence {
    use super::super::validation::CanonicalTimestamp;
    use super::*;

    fn standard_test_evidence(
        subject: BareDid,
        device_id: CanonicalUuidV4,
        endpoint: ValidatedChatNsid,
        method: CanonicalHttpMethod,
        trusted_instant: TrustedRequestInstant,
        token_jti_value: uuid::Uuid,
        enrollment_body: Option<VerifiedEnrollmentBody>,
    ) -> PreReplayCryptographicVerification {
        let now = trusted_instant.datetime().timestamp();
        let principal =
            VerifiedServicePrincipal::for_federated_s2s(subject.as_str(), endpoint.as_str());
        let jti_text = token_jti_value.hyphenated().to_string();
        PreReplayCryptographicVerification {
            evidence: PreReplayAuthenticationEvidence::StandardService(StandardServiceEvidence {
                principal,
                subject,
                device_id,
                endpoint,
                method,
                trusted_instant,
                enrollment_body,
                token_iat: NumericDate::new(now - 10).expect("test token iat is valid"),
                token_exp: NumericDate::new(now + 50).expect("test token exp is valid"),
                token_sha256: Sha256::digest(token_jti_value.as_bytes()).into(),
                jti_sha256: Sha256::digest(jti_text.as_bytes()).into(),
            }),
        }
    }

    // Retained for test-support / integration test harnesses.
    #[allow(dead_code)]
    pub(crate) fn ordinary_missing_device() -> PreReplayCryptographicVerification {
        ordinary_missing_device_with_replay(
            uuid::Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
            [0; 12],
        )
    }

    pub(crate) fn ordinary_missing_device_with_replay(
        token_jti_value: uuid::Uuid,
        _proof_jti_bytes: [u8; 12],
    ) -> PreReplayCryptographicVerification {
        let subject = BareDid::parse("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
            .expect("fixed test DID is canonical");
        let device_id = CanonicalUuidV4::parse("11111111-1111-4111-8111-111111111111")
            .expect("fixed test device UUID is canonical");
        let trusted_instant = TrustedRequestInstant::from_canonical_for_test(
            CanonicalTimestamp::parse("2026-07-22T12:00:00.000Z")
                .expect("fixed trusted timestamp is canonical"),
        );
        let endpoint = ValidatedChatNsid::parse("blue.catbird.chat.getDevices")
            .expect("fixed endpoint is canonical");
        let method = CanonicalHttpMethod::parse("GET").expect("fixed method is canonical");
        standard_test_evidence(
            subject,
            device_id,
            endpoint,
            method,
            trusted_instant,
            token_jti_value,
            None,
        )
    }

    pub(crate) fn ordinary_registered_device(
        token_jti_value: uuid::Uuid,
        _proof_jti_bytes: [u8; 12],
        endpoint_name: &str,
        trusted_at: &str,
    ) -> PreReplayCryptographicVerification {
        let subject = BareDid::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
            .expect("fixed test DID is canonical");
        let device_id = CanonicalUuidV4::parse("3b241101-e2bb-4255-8caf-4136c566a962")
            .expect("fixed test device UUID is canonical");
        let trusted_instant = TrustedRequestInstant::from_canonical_for_test(
            CanonicalTimestamp::parse(trusted_at).expect("trusted test timestamp is canonical"),
        );
        let endpoint =
            ValidatedChatNsid::parse(endpoint_name).expect("test endpoint is in the closed set");
        let method = endpoint
            .dpop_method()
            .expect("test endpoint has a canonical HTTP method");
        standard_test_evidence(
            subject,
            device_id,
            endpoint,
            method,
            trusted_instant,
            token_jti_value,
            None,
        )
    }

    pub(crate) fn ordinary_device_with_binding(
        token_jti_value: uuid::Uuid,
        _proof_jti_bytes: [u8; 12],
        endpoint_name: &str,
        trusted_at: &str,
        subject_value: &str,
        device_id_value: uuid::Uuid,
        _dpop_jkt_value: &str,
    ) -> PreReplayCryptographicVerification {
        let subject = BareDid::parse(subject_value).expect("test DID is canonical");
        let device_id = CanonicalUuidV4::parse(&device_id_value.hyphenated().to_string())
            .expect("test device UUID is canonical");
        let trusted_instant = TrustedRequestInstant::from_canonical_for_test(
            CanonicalTimestamp::parse(trusted_at).expect("trusted test timestamp is canonical"),
        );
        let endpoint =
            ValidatedChatNsid::parse(endpoint_name).expect("test endpoint is in the closed set");
        let method = endpoint
            .dpop_method()
            .expect("test endpoint has a canonical HTTP method");
        standard_test_evidence(
            subject,
            device_id,
            endpoint,
            method,
            trusted_instant,
            token_jti_value,
            None,
        )
    }

    pub(crate) fn enrollment_with_replay(
        body: VerifiedEnrollmentBody,
        token_jti_value: uuid::Uuid,
        _proof_jti_bytes: [u8; 12],
        _auth_txn_value: uuid::Uuid,
        trusted_at: &str,
    ) -> PreReplayCryptographicVerification {
        let subject = BareDid::parse(body.subject().as_str()).expect("test DID is canonical");
        let device_id =
            CanonicalUuidV4::parse(body.device_id().as_str()).expect("test device is canonical");
        let trusted_instant = TrustedRequestInstant::from_canonical_for_test(
            CanonicalTimestamp::parse(trusted_at).expect("trusted test timestamp is canonical"),
        );
        let endpoint = ValidatedChatNsid::parse("blue.catbird.chat.enrollDevice")
            .expect("enrollment endpoint is canonical");
        let method = CanonicalHttpMethod::parse("POST").expect("POST is canonical");
        standard_test_evidence(
            subject,
            device_id,
            endpoint,
            method,
            trusted_instant,
            token_jti_value,
            Some(body),
        )
    }
}
