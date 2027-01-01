//! Authenticated home/sequencer membership handoff for ordinary groups.

use super::super::{outbound::OutboundError, FederationError};
use super::*;
use crate::chat_protocol::{
    dpop,
    error::{ChatEndpoint, ChatProtocolErrorCode},
    repository::auth,
    transcript::{decode_canonical_signed_mutation, VerifiedMutationProjection},
    validation::{BareDid, CanonicalHttpMethod, CanonicalUuidV4, TrustedRequestInstant},
};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};

#[path = "group_recovery_reads.rs"]
mod recovery_reads;
pub(crate) use recovery_reads::{recovery_window_for_home, try_relay_recovery_entries};

const DIRECTORY_NSID: &str = "blue.catbird.mlsDS.resolveGroupDevices";
const PACKAGE_NSID: &str = "blue.catbird.mlsDS.fetchKeyPackage";
#[allow(dead_code)]
const LABYRINTH_DIRECTORY_NSID: &str = "blue.catbird.mlsDS.getPartridgeDirectory";
const GROUP_STATE_NSID: &str = "blue.catbird.mlsDS.getGroupConversationState";
#[allow(dead_code)]
const GROUP_ROSTER_NSID: &str = "blue.catbird.mlsDS.getGroupConversationRoster";
#[allow(dead_code)]
const GROUP_RATCHET_TREE_NSID: &str = "blue.catbird.mlsDS.getGroupRatchetTree";
#[allow(dead_code)]
const GROUP_CHANNEL_ARCHIVE_TOKEN_NSID: &str = "blue.catbird.mlsDS.getGroupChannelArchiveToken";
const LABYRINTH_MEMBER_DEVICES_ENDPOINT: &str = "blue.catbird.partridge.getMemberDevices";
const GROUP_WELCOMES_NSID: &str = "blue.catbird.mlsDS.getGroupPendingWelcomes";

const CLAIM_GROUP_PACKAGE_EXPORT_SQL: &str = r#"
    INSERT INTO chat.group_key_package_exports AS lease
        (key_package_ref,conversation_id,recovery_request_id,sequencer_did,expires_at)
    VALUES($1,$2,$3,$4,$5)
    ON CONFLICT(key_package_ref) DO UPDATE SET
        conversation_id=EXCLUDED.conversation_id,recovery_request_id=EXCLUDED.recovery_request_id,
        sequencer_did=EXCLUDED.sequencer_did,expires_at=EXCLUDED.expires_at
    WHERE lease.transfer_request_sha256 IS NULL AND (lease.expires_at <= $6 OR
        (lease.conversation_id,lease.recovery_request_id,lease.sequencer_did) =
        (EXCLUDED.conversation_id,EXCLUDED.recovery_request_id,EXCLUDED.sequencer_did))
"#;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupDevice {
    user_did: String,
    device_id: Uuid,
    key_id: String,
    auth_generation: i64,
    signing_public_key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupPackage {
    device: GroupDevice,
    wrapper: Vec<u8>,
    created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transfer_request_sha256: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transfer_package_ref: Option<[u8; 32]>,
}

pub(super) fn routes() -> Router<GroupRelayState> {
    let router = Router::new()
        .merge(recovery_reads::route())
        .route(
            "/xrpc/blue.catbird.mlsDS.resolveGroupDevices",
            post(ClockScoped(resolve_devices)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.fetchKeyPackage",
            post(ClockScoped(fetch_package))
                .layer(DefaultBodyLimit::max(SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES)),
        );
    #[cfg(feature = "compat-servers")]
    let router = router.route(
        "/xrpc/blue.catbird.mlsDS.getPartridgeDirectory",
        post(ClockScoped(get_labyrinth_directory)).layer(DefaultBodyLimit::max(65_536)),
    );
    router
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupConversationState",
            post(ClockScoped(get_group_state)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupConversationRoster",
            post(ClockScoped(get_group_roster)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupRatchetTree",
            post(ClockScoped(get_group_ratchet_tree)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupChannelArchiveToken",
            post(ClockScoped(get_group_channel_archive_token)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupPendingWelcomes",
            post(ClockScoped(get_group_pending_welcomes)).layer(DefaultBodyLimit::max(65_536)),
        )
}

fn resolver(pool: &DbPool) -> super::super::resolver::DsResolver {
    super::super::resolver::DsResolver::new(
        pool.clone(),
        super::super::resolver::build_resolver_http_client(),
        crate::identity::service_did_base(),
        crate::identity::self_endpoint(),
        None,
        300,
    )
}

fn service_auth() -> Result<super::super::service_auth::ServiceAuthClient, String> {
    let pem = super::super::canonical_relay::configured_s2s_signing_key_pem()
        .map_err(|e| e.to_string())?;
    super::super::service_auth::ServiceAuthClient::from_es256_pem(
        crate::identity::service_did_base(),
        pem.as_bytes(),
        Some("#atproto".to_owned()),
    )
    .map_err(|e| e.to_string())
}

async fn call_home(
    pool: &DbPool,
    home: &str,
    nsid: &str,
    payload: &Value,
) -> Result<Value, FederationError> {
    let (status, response) = call_home_response(pool, home, nsid, payload).await?;
    if !(200..300).contains(&status) {
        return Err(FederationError::RemoteError {
            status,
            body: String::from_utf8_lossy(&response).into_owned(),
        });
    }
    Ok(serde_json::from_slice(&response)?)
}

/// One membership call to a peer home. A closed federation gate, or a peer the
/// policy does not admit, refuses it before any resolution, DNS lookup or
/// connection; the typed error keeps what decided nothing
/// (`FederationError::is_retryable`) apart from a refusal.
async fn call_home_response(
    pool: &DbPool,
    home: &str,
    nsid: &str,
    payload: &Value,
) -> Result<(u16, Vec<u8>), FederationError> {
    call_home_response_via(pool, None, home, nsid, payload).await
}

async fn call_home_response_via(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    home: &str,
    nsid: &str,
    payload: &Value,
) -> Result<(u16, Vec<u8>), FederationError> {
    super::super::peer_policy::enforce_direct_call_peer_policy(pool, home).await?;
    let destination = match route_resolver {
        Some(resolver) => resolver.resolve_ds_destination(home).await?,
        None => resolver(pool).resolve_ds_destination(home).await?,
    };
    #[cfg(any(test, feature = "test-support"))]
    if super::configured_group_relay_hmac_secret().is_some()
        && super::super::canonical_relay::configured_s2s_signing_key_pem().is_err()
    {
        let secret = super::configured_group_relay_hmac_secret().unwrap_or_default();
        let body_bytes =
            serde_json::to_vec(payload).map_err(|e| FederationError::InvalidEnvelope {
                reason: e.to_string(),
            })?;
        let caller_did = route_resolver
            .map(|r| r.self_did().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(crate::identity::service_did_base);
        let url = format!(
            "{}/xrpc/{nsid}",
            destination.url.as_str().trim_end_matches('/')
        );
        let client = super::group_s2s_client(&destination).await?;
        let req = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        let req = super::attach_group_s2s_auth(
            req,
            crate::identity::canonical_did(&caller_did),
            crate::identity::canonical_did(home),
            nsid,
            secret.as_bytes(),
            &body_bytes,
        )?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        let resp = crate::sim_hooks::send_reqwest(req.body(body_bytes))
            .await
            .map_err(|error| FederationError::DsUnreachable {
                endpoint: destination.host.clone(),
                reason: error.to_string(),
            })?;
        let status = resp.status();
        let limit = if status.is_success() {
            SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES
        } else {
            ERROR_RESPONSE_MAX_BYTES
        };
        let bytes = collect_bounded(resp, ResponseBodyBudget::new(limit, deadline))
            .await
            .map_err(|error| FederationError::DsUnreachable {
                endpoint: destination.host.clone(),
                reason: error.to_string(),
            })?;
        return Ok((status.as_u16(), bytes.to_vec()));
    }
    let token = service_auth()
        .map_err(|reason| FederationError::ConfigError { reason })?
        .mint_token(home, nsid)?;
    super::super::outbound::OutboundClient::new(10, 15)
        .call_procedure_pinned_raw(
            &destination,
            nsid,
            &token,
            payload,
            SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES,
        )
        .await
        .map_err(|error| match error {
            OutboundError::FederationDisabled { reason } => {
                FederationError::FederationDisabled { reason }
            }
            error if error.is_retryable() => FederationError::DsUnreachable {
                endpoint: destination.host.clone(),
                reason: error.to_string(),
            },
            error => FederationError::InvalidEnvelope {
                reason: error.to_string(),
            },
        })
}

/// This home's directory of `user_did`'s current devices, each authorized by
/// the user's PDS. A resolver, PDS or store that could not answer now stays
/// retryable (`FederationError::is_retryable`); anything else is a refusal.
async fn devices_for_user(
    pool: &DbPool,
    user_did: &str,
) -> Result<Vec<GroupDevice>, FederationError> {
    devices_for_user_via(pool, None, user_did).await
}

async fn devices_for_user_via(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    user_did: &str,
) -> Result<Vec<GroupDevice>, FederationError> {
    let refused = |reason: &str| FederationError::Forbidden(reason.to_owned());
    BareDid::parse(user_did).map_err(|e| refused(&e.to_string()))?;
    let fallback_resolver;
    let active_resolver = match route_resolver {
        Some(r) => r,
        None => {
            fallback_resolver = resolver(pool);
            &fallback_resolver
        }
    };
    let home = active_resolver.resolve_authoritative_ds(user_did).await?;
    if !crate::identity::dids_equivalent(&home.did, active_resolver.self_did()) {
        return Err(refused(
            "device directory request is not at the user's home",
        ));
    }
    let keys = active_resolver
        .resolve_authorized_device_keys(user_did)
        .await?;
    let rows: Vec<(Uuid, String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT d.device_id, k.key_id, d.auth_generation, k.signing_public_key \
           FROM chat.devices d JOIN chat.device_keys k USING (user_did, device_id) \
          WHERE d.user_did = $1 AND d.status = 'active' AND d.revoked_at IS NULL \
            AND k.revoked_at IS NULL AND k.enrollment_auth_generation <= d.auth_generation \
            AND NOT EXISTS (SELECT 1 FROM chat.device_keys newer \
                WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                  AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                  AND newer.enrollment_auth_generation<=d.auth_generation) \
          ORDER BY d.device_id, k.key_id",
    )
    .bind(user_did)
    .fetch_all(pool)
    .await?;
    let devices: Vec<_> = rows
        .into_iter()
        .filter_map(|(device_id, key_id, auth_generation, key)| {
            keys.iter()
                .any(|authorized| authorized == &key)
                .then(|| GroupDevice {
                    user_did: user_did.to_owned(),
                    device_id,
                    key_id,
                    auth_generation,
                    signing_public_key: key,
                })
        })
        .collect();
    if devices.is_empty() {
        return Err(refused("user has no active PDS-authorized group device"));
    }
    Ok(devices)
}

/// Obtain only current, home-vouched directory authority; this never stages rows.
/// A home, PDS or store that could not answer now stays retryable
/// (`FederationError::is_retryable`); a key no home vouches for is `Forbidden`.
pub(crate) async fn active_device_key(
    pool: &DbPool,
    user_did: &str,
    device_id: Uuid,
    key_id: &str,
) -> Result<(Vec<u8>, i64), FederationError> {
    let resolver = resolver(pool);
    let home = resolver.resolve_authoritative_ds(user_did).await?;
    let devices = if crate::identity::dids_equivalent(&home.did, resolver.self_did()) {
        devices_for_user(pool, user_did).await?
    } else {
        remote_devices(
            pool,
            &BTreeMap::from([(user_did.to_owned(), Some(home.did))]),
        )
        .await?
    };
    devices
        .into_iter()
        .find(|device| device.device_id == device_id && device.key_id == key_id)
        .map(|device| (device.signing_public_key, device.auth_generation))
        .ok_or_else(|| {
            FederationError::Forbidden("device key is not current at its authoritative home".into())
        })
}

async fn resolve_devices(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = verify_s2s_caller(&state, &headers, DIRECTORY_NSID, &body).await {
        return response;
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let Some(user) = request.get("userDid").and_then(Value::as_str) else {
        return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing userDid");
    };
    match devices_for_user(&state.pool, user).await {
        Ok(devices) => Json(json!({ "devices": devices })).into_response(),
        // Its caller keeps a 4xx as a refusal; this home deciding nothing now
        // must stay retryable there.
        Err(e) if e.is_retryable() => s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            e.to_string(),
        ),
        Err(e) => s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", e.to_string()),
    }
}

/// Every device a remote member's home vouches for, each authorized by the
/// member's PDS. A home or PDS that could not answer now stays retryable; an
/// invalid or unauthorized directory is a refusal (`Forbidden`).
async fn remote_devices(
    pool: &DbPool,
    routes: &BTreeMap<String, Option<String>>,
) -> Result<Vec<GroupDevice>, FederationError> {
    let refused = |reason: &str| FederationError::Forbidden(reason.to_owned());
    let resolver = resolver(pool);
    let mut devices = Vec::new();
    for (user, home) in routes {
        let Some(home) = home else { continue };
        let response = call_home(pool, home, DIRECTORY_NSID, &json!({ "userDid": user })).await?;
        let rows: Vec<GroupDevice> = serde_json::from_value(response["devices"].clone())?;
        let authorized = resolver.resolve_authorized_device_keys(user).await?;
        if rows.is_empty() {
            return Err(refused("empty remote group device directory"));
        }
        for device in rows {
            if device.user_did != *user
                || device.device_id.get_version_num() != 4
                || !(1..=9_007_199_254_740_991).contains(&device.auth_generation)
                || device.signing_public_key.len() != 32
                || crate::chat_protocol::validation::ed25519_key_id(&device.signing_public_key)
                    .map_err(|e| FederationError::Forbidden(e.to_string()))?
                    .as_str()
                    != device.key_id
                || !authorized
                    .iter()
                    .any(|key| key == &device.signing_public_key)
            {
                return Err(refused("remote group device is not PDS-authorized"));
            }
            devices.push(device);
        }
    }
    devices.sort_by(|left, right| {
        (&left.user_did, left.device_id, &left.key_id).cmp(&(
            &right.user_did,
            right.device_id,
            &right.key_id,
        ))
    });
    if devices
        .windows(2)
        .any(|pair| pair[0].user_did == pair[1].user_did && pair[0].device_id == pair[1].device_id)
    {
        return Err(refused("duplicate remote group device"));
    }
    Ok(devices)
}

async fn stage_devices(
    tx: &mut Transaction<'_, Postgres>,
    devices: &[GroupDevice],
    at: DateTime<Utc>,
) -> Result<(), FederationError> {
    for device in devices {
        stage_verified_remote_device(
            tx,
            &device.user_did,
            device.device_id,
            &device.key_id,
            device.auth_generation,
            &device.signing_public_key,
            at,
        )
        .await?;
    }
    Ok(())
}

/// Reconcile a home/PDS-verified key without replacing any historical identity.
/// A conflicting or invalid identity is `Forbidden`; this store failing is
/// `Database`.
pub(crate) async fn stage_verified_remote_device(
    tx: &mut Transaction<'_, Postgres>,
    user_did: &str,
    device_id: Uuid,
    key_id: &str,
    auth_generation: i64,
    signing_public_key: &[u8],
    at: DateTime<Utc>,
) -> Result<(), FederationError> {
    let refused = |reason: &str| FederationError::Forbidden(reason.to_owned());
    BareDid::parse(user_did).map_err(|e| refused(&e.to_string()))?;
    if device_id.get_version_num() != 4
        || !(1..=9_007_199_254_740_991).contains(&auth_generation)
        || crate::chat_protocol::validation::ed25519_key_id(signing_public_key)
            .map_err(|e| refused(&e.to_string()))?
            .as_str()
            != key_id
    {
        return Err(refused("invalid verified remote device identity"));
    }
    // Share enrollment's identity-slot lock, including the absent-device case.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{user_did}#{device_id}"))
        .execute(&mut **tx)
        .await?;
    let current: Option<(String, i64, bool)> = sqlx::query_as(
        "SELECT status,auth_generation,device_origin = 'local' FROM chat.devices \
         WHERE user_did=$1 AND device_id=$2 FOR UPDATE",
    )
    .bind(user_did)
    .bind(device_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((status, generation, local)) = current {
        if status != "active" || generation > auth_generation {
            return Err(refused(
                "remote group device is revoked or its generation regressed",
            ));
        }
        if local && generation != auth_generation {
            return Err(refused(
                "remote directory cannot rebind a locally enrolled device",
            ));
        }
        type RowTuple402 = (String, Vec<u8>, i64, Option<DateTime<Utc>>);
        let key: Option<RowTuple402> = sqlx::query_as(
            "SELECT key_id,signing_public_key,enrollment_auth_generation,revoked_at \
             FROM chat.device_keys WHERE user_did=$1 AND device_id=$2 \
             ORDER BY enrollment_auth_generation DESC LIMIT 1 FOR UPDATE",
        )
        .bind(user_did)
        .bind(device_id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((current_key_id, key, activated, revoked_at)) = key else {
            return Err(refused("remote group device has no enrolled signing key"));
        };
        if activated > generation || revoked_at.is_some() {
            return Err(refused(
                "remote group device key is revoked or not yet active",
            ));
        }
        if current_key_id == key_id {
            if key != signing_public_key {
                return Err(refused("conflicting remote group device key"));
            }
            if local {
                // An exact match permits use of the existing key. Only the local
                // device may refresh its activity or wake itself from dormancy.
                return Ok(());
            }
        } else {
            let reused: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat.device_keys WHERE user_did=$1 AND device_id=$2 AND key_id=$3)",
            ).bind(user_did).bind(device_id).bind(key_id).fetch_one(&mut **tx).await?;
            if generation == auth_generation || reused {
                return Err(refused(
                    "remote group device key conflicts or reactivates a superseded key",
                ));
            }
        }
    }
    sqlx::query(
        "INSERT INTO chat.principals(user_did,created_at) VALUES($1,$2) ON CONFLICT DO NOTHING",
    )
    .bind(user_did)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    let coarse_active_at = crate::chat_protocol::device_activity::coarse_activity_day(at);
    sqlx::query(
        "INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,device_origin,auth_generation,capabilities,last_active_at,dormant_at,created_at,updated_at) \
         VALUES($1,$2,'federated-group-device','active',NULL,'federated',$3,chat.protocol_capabilities(),$5,NULL,$4,$4) \
         ON CONFLICT(user_did,device_id) DO UPDATE SET \
           auth_generation=GREATEST(chat.devices.auth_generation,EXCLUDED.auth_generation), \
           last_active_at=GREATEST(chat.devices.last_active_at,EXCLUDED.last_active_at), \
           dormant_at=NULL, \
           updated_at=GREATEST(chat.devices.updated_at,EXCLUDED.updated_at) \
         WHERE chat.devices.status='active' AND chat.devices.device_origin='federated'",
    )
    .bind(user_did)
    .bind(device_id)
    .bind(auth_generation)
    .bind(at)
    .bind(coarse_active_at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat.device_keys(user_did,device_id,key_id,signing_public_key,enrollment_auth_generation,created_at) \
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(user_did,device_id,key_id) DO NOTHING",
    ).bind(user_did).bind(device_id).bind(key_id).bind(signing_public_key).bind(auth_generation).bind(at)
        .execute(&mut **tx).await?;
    Ok(())
}

/// Stage every device the remote members' homes vouch for. Only local routes
/// stage nothing; any remote route needs an open federation gate.
pub(crate) async fn stage_remote_group_participants(
    pool: &DbPool,
    routes: &BTreeMap<String, Option<String>>,
) -> Result<(), FederationError> {
    if !routes.values().any(Option::is_some) {
        return Ok(());
    }
    let devices = remote_devices(pool, routes).await?;
    let mut tx = pool.begin().await?;
    stage_devices(&mut tx, &devices, crate::sim_hooks::current_utc()).await?;
    Ok(tx.commit().await?)
}

/// Stage a home-exported recovery KeyPackage. A package that does not validate
/// for its device is `Forbidden`; this store failing is `Database`.
async fn stage_package(
    tx: &mut Transaction<'_, Postgres>,
    package: &GroupPackage,
    at: DateTime<Utc>,
) -> Result<([u8; 32], DateTime<Utc>), FederationError> {
    let refused = |error: &dyn std::fmt::Display| FederationError::Forbidden(error.to_string());
    let device = &package.device;
    let credential = crate::chat_protocol::validation::basic_credential_identity(
        &BareDid::parse(&device.user_did).map_err(|e| refused(&e))?,
        &CanonicalUuidV4::parse(&device.device_id.to_string()).map_err(|e| refused(&e))?,
    );
    let valid = crate::chat_protocol::wire::validate_key_package(
        &package.wrapper,
        crate::chat_protocol::wire::KeyPackageValidationPolicy {
            expected_basic_credential: &credential,
            expected_signature_key: &device.signing_public_key,
            now_unix_seconds: u64::try_from(at.timestamp()).map_err(|e| refused(&e))?,
            max_bytes: crate::chat_protocol::wire::MAX_KEY_PACKAGE_WIRE_BYTES,
        },
    )
    .map_err(|e| refused(&e))?;
    let not_before = DateTime::from_timestamp(valid.not_before() as i64, 0)
        .ok_or_else(|| refused(&"invalid package lifetime"))?;
    let not_after = DateTime::from_timestamp(valid.not_after() as i64, 0)
        .ok_or_else(|| refused(&"invalid package lifetime"))?;
    sqlx::query(
        "INSERT INTO chat.key_packages(key_package_ref,wrapper_bytes,wrapper_sha256,init_key,owner_did,owner_device_id,owner_key_id,owner_auth_generation,not_before,not_after,status,created_at,usage_scope) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'available',$11,'recovery') ON CONFLICT DO NOTHING",
    ).bind(valid.key_package_ref().as_slice()).bind(&package.wrapper).bind(Sha256::digest(&package.wrapper).as_slice())
        .bind(valid.init_key()).bind(&device.user_did).bind(device.device_id).bind(&device.key_id).bind(device.auth_generation)
        .bind(not_before).bind(not_after).bind(package.created_at.min(at))
        .execute(&mut **tx).await?;
    Ok((*valid.key_package_ref(), not_after))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackageRequest {
    conversation_id: Uuid,
    user_did: String,
    device_id: Uuid,
    key_id: String,
    recovery_request_id: Uuid,
    signed_request: Value,
}

async fn fetch_package(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let received_at = crate::sim_hooks::current_utc();
    let caller = match verify_s2s_caller(&state, &headers, PACKAGE_NSID, &body).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let request: PackageRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let route_resolver = state
        .chat_runtime
        .as_deref()
        .and_then(|rt| rt.resolver())
        .map(Arc::as_ref);
    match export_package(&state.pool, route_resolver, &caller, &request, received_at).await {
        Ok(package) => Json(json!({ "package": package })).into_response(),
        Err(failure) => failure.into_response(),
    }
}

async fn export_package(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    caller: &str,
    request: &PackageRequest,
    received_at: DateTime<Utc>,
) -> Result<GroupPackage, RelayFailure> {
    let device = devices_for_user_via(pool, route_resolver, &request.user_did)
        .await
        .map_err(RelayFailure::federation)?
        .into_iter()
        .find(|d| d.device_id == request.device_id && d.key_id == request.key_id)
        .ok_or_else(|| {
            RelayFailure::denied("requested package owner is not an active home device")
        })?;
    let signed = serde_json::to_vec(&request.signed_request).map_err(RelayFailure::denied)?;
    let mutation = crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
        &signed,
        &device.signing_public_key,
    )
    .map_err(RelayFailure::denied)?;
    let (recovery, prior, request_id) = match mutation.projection() {
        VerifiedMutationProjection::ParticipantAcceptance(acceptance) => {
            (false, acceptance.prior(), acceptance.recovery_request_id())
        }
        VerifiedMutationProjection::LeafRecoveryRequest(recovery)
            if matches!(recovery.recovery_kind(), "add" | "replace") =>
        {
            (true, recovery.prior(), recovery.recovery_request_id())
        }
        _ => {
            return Err(RelayFailure::denied(
                "package export requires a signed acceptance or recovery request",
            ))
        }
    };
    if mutation.actor_did().as_str() != request.user_did
        || mutation.actor_device_id().as_bytes() != request.device_id.as_bytes()
        || mutation.key_id().as_str() != request.key_id
        || mutation.auth_generation() != device.auth_generation as u64
        || request_id.as_bytes() != request.recovery_request_id.as_bytes()
        || prior.get("conversationId").and_then(|v| match v {
            crate::chat_protocol::transcript::CanonicalValueRef::Uuid(id) => Some(id.as_bytes()),
            _ => None,
        }) != Some(request.conversation_id.as_bytes())
    {
        return Err(RelayFailure::denied(
            "package export acceptance binding mismatch",
        ));
    }
    let now = crate::sim_hooks::current_utc();
    let mut tx = pool.begin().await.map_err(RelayFailure::storage)?;
    let binding = recovery.then_some(*mutation.request_digest());
    if recovery {
        // Serialize retries of this signed operation even when multiple packages are available.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("recovery-package:{}", request.recovery_request_id))
            .execute(&mut *tx)
            .await
            .map_err(RelayFailure::storage)?;
    }
    if let Some(digest) = binding {
        let existing: Option<(Vec<u8>, Uuid, String)> = sqlx::query_as(
            "SELECT transfer_request_sha256,conversation_id,sequencer_did FROM chat.group_key_package_exports
             WHERE recovery_request_id=$1 AND transfer_request_sha256 IS NOT NULL")
            .bind(request.recovery_request_id).fetch_optional(&mut *tx).await.map_err(RelayFailure::storage)?;
        if let Some((bound, conversation, sequencer)) = existing {
            if bound.as_slice() != digest
                || conversation != request.conversation_id
                || sequencer != caller
            {
                return Err(RelayFailure::denied(
                    "recovery request is already bound to another transfer",
                ));
            }
        } else {
            crate::chat_protocol::validation::validate_first_execution_signed_at(
                mutation.signed_at(),
                &TrustedRequestInstant::from_datetime(received_at)
                    .map_err(RelayFailure::storage)?,
            )
            .map_err(RelayFailure::denied)?;
        }
    }
    type RowTuple638 = (
        Vec<u8>,
        Vec<u8>,
        DateTime<Utc>,
        DateTime<Utc>,
        DateTime<Utc>,
    );
    let candidate: Option<RowTuple638> = sqlx::query_as(
        "SELECT kp.key_package_ref,kp.wrapper_bytes,kp.created_at,kp.not_before,kp.not_after FROM chat.key_packages kp \
          LEFT JOIN chat.group_key_package_exports e USING(key_package_ref) \
         WHERE kp.owner_did=$1 AND kp.owner_device_id=$2 AND kp.owner_key_id=$3 \
           AND kp.owner_auth_generation=$4 AND kp.usage_scope='recovery' AND kp.status='available' \
           AND kp.created_at <= $5 AND kp.not_before < $5 AND $5 < kp.not_after \
           AND (e.key_package_ref IS NULL OR (e.transfer_request_sha256 IS NULL AND e.expires_at <= $5) \
                OR (e.conversation_id=$6 AND e.recovery_request_id=$7 AND e.sequencer_did=$8 \
                    AND e.transfer_request_sha256 IS NOT DISTINCT FROM $9::bytea)) \
           AND NOT EXISTS(SELECT 1 FROM chat.group_key_package_exports claimed \
                WHERE claimed.recovery_request_id=$7 AND claimed.transfer_request_sha256 IS NOT NULL \
                  AND claimed.key_package_ref <> kp.key_package_ref) \
         ORDER BY (e.recovery_request_id=$7) DESC NULLS LAST,kp.created_at,kp.key_package_ref LIMIT 1 FOR UPDATE OF kp",
    ).bind(&device.user_did).bind(device.device_id).bind(&device.key_id).bind(device.auth_generation).bind(now)
        .bind(request.conversation_id).bind(request.recovery_request_id).bind(caller).bind(binding.as_ref().map(|d|d.as_slice()))
        .fetch_optional(&mut *tx).await.map_err(RelayFailure::storage)?;
    // The package query can wait for another allocator. Read and hold the
    // current route, membership and device authority after taking that lock.
    require_live_export_authority(&mut tx, caller, request, &device, recovery).await?;
    let Some((reference, wrapper, created_at, not_before, not_after)) = candidate else {
        return Err(RelayFailure::Protocol(
            ChatProtocolErrorCode::KeyPackageUnavailable,
        ));
    };
    let now = crate::sim_hooks::current_utc();
    if now <= not_before || now >= not_after || created_at > now {
        return Err(RelayFailure::Protocol(
            ChatProtocolErrorCode::KeyPackageUnavailable,
        ));
    }
    // This is a fresh statement after the KeyPackage lock. Its conflict predicate
    // also rechecks the winning lease after any concurrent UPSERT wait.
    let transfer_package_ref = if recovery {
        Some(
            reference
                .as_slice()
                .try_into()
                .map_err(RelayFailure::storage)?,
        )
    } else {
        None
    };
    if let Some(digest) = binding {
        claim_recovery_transfer(
            &mut tx,
            &reference,
            request.conversation_id,
            request.recovery_request_id,
            caller,
            &digest,
            not_after,
            now,
        )
        .await?;
    } else {
        let claimed = sqlx::query(CLAIM_GROUP_PACKAGE_EXPORT_SQL)
            .bind(reference)
            .bind(request.conversation_id)
            .bind(request.recovery_request_id)
            .bind(caller)
            .bind((now + chrono::Duration::minutes(5)).min(not_after))
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(RelayFailure::storage)?;
        if claimed.rows_affected() != 1 {
            return Err(RelayFailure::Protocol(
                ChatProtocolErrorCode::KeyPackageUnavailable,
            ));
        }
    }
    let granted_at = crate::sim_hooks::current_utc();
    if granted_at <= not_before || granted_at >= not_after || granted_at < created_at {
        return Err(RelayFailure::Protocol(
            ChatProtocolErrorCode::KeyPackageUnavailable,
        ));
    }
    tx.commit().await.map_err(RelayFailure::storage)?;
    Ok(GroupPackage {
        device,
        wrapper,
        created_at,
        transfer_request_sha256: binding,
        transfer_package_ref,
    })
}

async fn require_live_export_authority(
    tx: &mut Transaction<'_, Postgres>,
    caller: &str,
    request: &PackageRequest,
    device: &GroupDevice,
    recovery: bool,
) -> Result<(), RelayFailure> {
    let denied =
        || RelayFailure::denied("caller lacks current authority for this recovery package");
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices d JOIN chat.device_keys k USING(user_did,device_id)
          WHERE d.user_did=$1 AND d.device_id=$2 AND d.status='active' AND d.revoked_at IS NULL
            AND d.auth_generation=$3 AND k.key_id=$4 AND k.revoked_at IS NULL AND k.signing_public_key=$5
            AND k.enrollment_auth_generation<=d.auth_generation
            AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer
                WHERE newer.user_did=d.user_did AND newer.device_id=d.device_id
                  AND newer.enrollment_auth_generation>k.enrollment_auth_generation
                  AND newer.enrollment_auth_generation<=d.auth_generation)
          FOR SHARE OF d,k)")
        .bind(&device.user_did).bind(device.device_id).bind(device.auth_generation)
        .bind(&device.key_id).bind(&device.signing_public_key)
        .fetch_one(&mut **tx).await.map_err(RelayFailure::storage)?;
    if !active {
        return Err(denied());
    }
    let sync_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM federation_sync_state WHERE convo_id=$1::text FOR SHARE",
    )
    .bind(request.conversation_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(RelayFailure::storage)?;
    if sync_status.as_deref() == Some("quarantined") {
        return Err(denied());
    }
    let graph: Option<(String,bool,Option<String>,String)> = sqlx::query_as(
        "SELECT kind,is_remote,sequencer_ds,lifecycle FROM chat.conversations WHERE conversation_id=$1 FOR SHARE")
        .bind(request.conversation_id).fetch_optional(&mut **tx).await.map_err(RelayFailure::storage)?;
    if let Some((kind, remote, sequencer, lifecycle)) = &graph {
        if !matches!(kind.as_str(), "group" | "channel")
            || !remote
            || lifecycle != "active"
            || !sequencer
                .as_deref()
                .is_some_and(|did| crate::identity::dids_equivalent(did, caller))
        {
            return Err(denied());
        }
    } else if !recovery {
        // An ordinary invitation lease has a foreign key to the local group graph.
        return Err(denied());
    }
    let indexed: Option<(String, String)> = sqlx::query_as(
        "SELECT status,sequencer_did FROM chat.remote_group_memberships
          WHERE conversation_id=$1 AND user_did=$2 FOR SHARE",
    )
    .bind(request.conversation_id)
    .bind(&device.user_did)
    .fetch_optional(&mut **tx)
    .await
    .map_err(RelayFailure::storage)?;
    let qualifies = |status: &str| status == "active" || (!recovery && status == "pending");
    if let Some((status, sequencer)) = indexed {
        // The authenticated membership index can carry a newer reinvitation or
        // removal than a delayed graph, and is sufficient for standalone recovery.
        return if crate::identity::dids_equivalent(&sequencer, caller) && qualifies(&status) {
            Ok(())
        } else {
            Err(denied())
        };
    }
    if graph.is_some() {
        let status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM chat.participants WHERE conversation_id=$1 AND user_did=$2 AND current_membership FOR SHARE")
            .bind(request.conversation_id).bind(&device.user_did).fetch_optional(&mut **tx).await.map_err(RelayFailure::storage)?;
        return if status.as_deref().is_some_and(qualifies) {
            Ok(())
        } else {
            Err(denied())
        };
    }
    let openings: Vec<super::TransportOpeningParty> = sqlx::query_as(
        "SELECT coordinator_did,sender_did,sender_device_id,recipient_did,recipient_device_id,status
           FROM chat.direct_request_transport_inbox WHERE conversation_id=$1 ORDER BY delivery_id FOR SHARE")
        .bind(request.conversation_id).fetch_all(&mut **tx).await.map_err(RelayFailure::storage)?;
    match super::direct_sequence_target(&openings, &device.user_did, device.device_id) {
        Ok(Some((did, true))) if crate::identity::dids_equivalent(&did, caller) => Ok(()),
        _ => Err(denied()),
    }
}

/// Both services keep the same exact package assigned to this signed request for its
/// full MLS lifetime, including after a lost response or cancellation.
#[allow(clippy::too_many_arguments)]
async fn claim_recovery_transfer(
    tx: &mut Transaction<'_, Postgres>,
    reference: &[u8],
    conversation: Uuid,
    recovery: Uuid,
    sequencer: &str,
    digest: &[u8; 32],
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), RelayFailure> {
    let claimed = sqlx::query(
        "INSERT INTO chat.group_key_package_exports AS e \
         (key_package_ref,conversation_id,recovery_request_id,sequencer_did,expires_at,transfer_request_sha256) \
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(key_package_ref) DO UPDATE SET \
         conversation_id=$2,recovery_request_id=$3,sequencer_did=$4,expires_at=$5,transfer_request_sha256=$6 \
         WHERE (e.transfer_request_sha256 IS NULL AND e.expires_at <= $7) OR \
         (e.conversation_id=$2 AND e.recovery_request_id=$3 AND e.sequencer_did=$4 \
          AND e.expires_at=$5 AND e.transfer_request_sha256=$6)")
        .bind(reference).bind(conversation).bind(recovery).bind(sequencer).bind(not_after)
        .bind(digest.as_slice()).bind(now).execute(&mut **tx).await.map_err(RelayFailure::storage)?;
    if claimed.rows_affected() != 1 {
        return Err(RelayFailure::Protocol(
            ChatProtocolErrorCode::KeyPackageUnavailable,
        ));
    }
    Ok(())
}

/// Catch this home's mirror of `conversation_id` up to its sequencer's
/// verified prefix. This store (or its S2S signing configuration) failing is
/// `Storage`; a sequencer, resolver or member home that could not answer now,
/// or a prefix that moved while it was fetched, is `Unavailable`; a prefix or
/// route this mirror cannot admit is `Denied`.
pub(super) async fn bootstrap_home_group(
    pool: &DbPool,
    conversation_id: Uuid,
    sequencer: &str,
) -> Result<(), RelayFailure> {
    let resolver = resolver(pool);
    let destination = resolver
        .resolve_ds_destination(sequencer)
        .await
        .map_err(RelayFailure::federation)?;
    let auth = service_auth().map_err(RelayFailure::Storage)?;
    let outbound = super::super::outbound::OutboundClient::new(10, 15);
    let digest_token = auth
        .mint_token(sequencer, super::super::reconciliation::DIGEST_NSID)
        .map_err(RelayFailure::federation)?;
    let digest = super::super::reconciliation::query_remote_digest(
        &outbound,
        &destination,
        &digest_token,
        &conversation_id.to_string(),
    )
    .await
    .map_err(RelayFailure::outbound)?;
    let selector = super::super::bootstrap::RemotePrefixBootstrapSelector::new(
        conversation_id,
        sequencer.to_owned(),
        digest.sequencer_term,
    )
    .map_err(RelayFailure::bootstrap)?;
    let sign =
        |target: &str, method: &str| auth.mint_token(target, method).map_err(|e| e.to_string());
    let admission = super::super::bootstrap::fetch_remote_prefix_admission(
        pool, &resolver, &outbound, &sign, selector,
    )
    .await
    .map_err(RelayFailure::bootstrap)?;
    let devices = remote_devices(pool, admission.participant_routes())
        .await
        .map_err(RelayFailure::federation)?;
    let mut tx = pool.begin().await.map_err(RelayFailure::storage)?;
    use crate::chat_protocol::repository::close_terminal;
    close_terminal::lock_remote_close(&mut tx, conversation_id)
        .await
        .map_err(RelayFailure::storage)?;
    if close_terminal::has_retained_close(&mut tx, conversation_id)
        .await
        .map_err(RelayFailure::storage)?
    {
        return Err(RelayFailure::denied("group was closed"));
    }
    let earliest = admission
        .events()
        .first()
        .ok_or_else(|| RelayFailure::denied("empty group prefix"))?
        .received_at();
    stage_devices(&mut tx, &devices, earliest)
        .await
        .map_err(RelayFailure::federation)?;
    for event in admission.events() {
        let canonical = decode_canonical_signed_mutation(event.signed_request())
            .map_err(RelayFailure::denied)?;
        if canonical.kind()
            != crate::chat_protocol::transcript::SignedMutationKind::ParticipantAcceptance
        {
            continue;
        }
        let entry: Value =
            serde_json::from_slice(event.accepted_payload_bytes()).map_err(RelayFailure::denied)?;
        let wrapper = decode_bytes(
            entry
                .pointer("/recovery/reservation/keyPackage/bytes")
                .ok_or_else(|| RelayFailure::denied("acceptance has no package"))?,
        )
        .map_err(RelayFailure::Denied)?;
        let did = canonical.actor_did().as_str();
        let device_id = Uuid::from_bytes(*canonical.actor_device_id().as_bytes());
        let key_id = canonical.key_id().as_str();
        let key: Vec<u8> = sqlx::query_scalar("SELECT signing_public_key FROM chat.device_keys WHERE user_did=$1 AND device_id=$2 AND key_id=$3 AND revoked_at IS NULL")
            .bind(did).bind(device_id).bind(key_id).fetch_one(&mut *tx).await
            .map_err(|error| match error {
                // An acceptance by a device no member home vouched for.
                sqlx::Error::RowNotFound => RelayFailure::denied("acceptance device is not staged"),
                error => RelayFailure::storage(error),
            })?;
        stage_package(
            &mut tx,
            &GroupPackage {
                device: GroupDevice {
                    user_did: did.to_owned(),
                    device_id,
                    key_id: key_id.to_owned(),
                    auth_generation: canonical.auth_generation() as i64,
                    signing_public_key: key,
                },
                wrapper,
                created_at: event.received_at(),
                transfer_request_sha256: None,
                transfer_package_ref: None,
            },
            event.received_at(),
        )
        .await
        .map_err(RelayFailure::federation)?;
    }
    let outcome = crate::chat_protocol::repository::remote_prefix::apply_remote_clean_prefix(
        &mut tx, admission,
    )
    .await
    .map_err(RelayFailure::bootstrap)?;
    if matches!(
        outcome,
        super::super::bootstrap::RemotePrefixApplyOutcome::Quarantined { .. }
    ) {
        return Err(RelayFailure::denied("group prefix was quarantined"));
    }
    tx.commit().await.map_err(RelayFailure::storage)
}

fn decode_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let encoded = value
        .as_str()
        .or_else(|| value.get("$bytes").and_then(Value::as_str))
        .ok_or("invalid byte string")?;
    STANDARD
        .decode(encoded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .map_err(|e| e.to_string())
}

/// A failed S2S membership step, classified for the calling DS.
#[derive(Debug)]
pub(super) enum RelayFailure {
    /// The caller, signed request or peer answer lacks authority for this
    /// step; retrying cannot change that.
    Denied(String),
    /// The authoritative sequencer has no such conversation.
    #[allow(dead_code)]
    NotFound(String),
    /// A declared clean-chat protocol error the client must see.
    Protocol(ChatProtocolErrorCode),
    /// A dependency could not answer now; the caller may retry.
    Unavailable(String),
    /// This DS's own store (or configuration) failed; the caller may retry.
    Storage(String),
}

impl RelayFailure {
    fn denied(error: impl std::fmt::Display) -> Self {
        Self::Denied(error.to_string())
    }

    #[allow(dead_code)]
    fn not_found(error: impl std::fmt::Display) -> Self {
        Self::NotFound(error.to_string())
    }

    fn unavailable(error: impl std::fmt::Display) -> Self {
        Self::Unavailable(error.to_string())
    }

    fn storage(error: impl std::fmt::Display) -> Self {
        Self::Storage(error.to_string())
    }

    /// `Database` is matched before `is_retryable`, which also holds for it;
    /// any other failure of this DS (`status_code` 5xx: configuration,
    /// signer) is `Storage`; every remaining failure refuses the step.
    pub(super) fn federation(error: FederationError) -> Self {
        match error {
            FederationError::Database(error) => Self::storage(error),
            error if error.is_retryable() => Self::unavailable(error),
            error if error.status_code().is_server_error() => Self::storage(error),
            error => Self::denied(error),
        }
    }

    fn outbound(error: OutboundError) -> Self {
        if error.is_retryable() {
            Self::unavailable(error)
        } else {
            Self::denied(error)
        }
    }

    fn bootstrap(error: super::super::bootstrap::RemotePrefixBootstrapError) -> Self {
        use super::super::bootstrap::RemotePrefixBootstrapError as E;
        match error {
            E::Database | E::ServiceAuth => Self::storage(error),
            _ if error.is_retryable() => Self::unavailable(error),
            _ => Self::denied(error),
        }
    }

    pub(super) fn into_response(self) -> Response {
        match self {
            Self::Denied(error) => s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error),
            Self::NotFound(error) => s2s_err(StatusCode::NOT_FOUND, "ConversationNotFound", error),
            Self::Protocol(code) => s2s_err(StatusCode::BAD_REQUEST, code.as_str(), code.as_str()),
            Self::Unavailable(error) => {
                s2s_err(StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", error)
            }
            Self::Storage(error) => s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                error,
            ),
        }
    }
}

pub(crate) async fn try_relay_home_group_operation(
    pool: &DbPool,
    actor: &str,
    device: Uuid,
    endpoint: &str,
    body: &[u8],
) -> Result<Option<Value>, GroupRelayError> {
    let internal = |error: String| GroupRelayError::Internal(error);
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return Ok(None);
    };
    let signed = value.get("signedRequest").unwrap_or(&value);
    let conversation = signed
        .pointer("/body/prior/conversationId")
        .or_else(|| signed.pointer("/body/coordinates/conversationId"))
        .or_else(|| signed.get("conversationId"))
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok());
    let Some(conversation_id) = conversation else {
        return Ok(None);
    };
    // A quarantined mirror relays nothing: the local path answers with the
    // endpoint's declared conflict until reconciliation clears the quarantine.
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
           AND NOT EXISTS(SELECT 1 FROM federation_sync_state WHERE convo_id=$1::text AND status='quarantined')",
    ).bind(conversation_id).fetch_optional(pool).await.map_err(|e| internal(e.to_string()))?.flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let request = RelayGroupMutationRequest {
        conversation_id,
        endpoint: endpoint.to_owned(),
        actor_did: actor.to_owned(),
        actor_device_id: device,
        signed_request: signed.clone(),
        signed_request_bytes: None,
        delegation_token: None,
    };
    let payload = serde_json::to_value(request).map_err(|e| internal(e.to_string()))?;
    let (status, bytes) = call_home_response(
        pool,
        &sequencer,
        "blue.catbird.mlsDS.relayGroupMutation",
        &payload,
    )
    .await
    .map_err(GroupRelayError::from_local)?;
    if (200..300).contains(&status) {
        // An answered Welcome is no longer pending at the sequencer.
        if matches!(
            endpoint,
            "blue.catbird.chat.acknowledgeWelcome" | "blue.catbird.chat.rejectWelcome"
        ) {
            if let Some(welcome) = signed
                .pointer("/body/welcomeId")
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
            {
                // Best-effort: the next `getPendingWelcomes` read forgets
                // every marker its sequencer no longer holds pending, and the
                // committed disposition stays this request's answer.
                if let Err(error) =
                    super::forget_pending_welcomes(pool, conversation_id, actor, device, &[welcome])
                        .await
                {
                    tracing::warn!(conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), %error, "answered Welcome marker kept");
                }
            }
        }
        return serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| GroupRelayError::Unavailable(e.to_string()));
    }
    let failure = GroupRelayError::from_response(status, &bytes);
    // A definitive rejection rolled back the sequencer; free the exported package.
    if matches!(failure, GroupRelayError::Rejected(_))
        && endpoint == "blue.catbird.chat.acceptConversation"
    {
        if let Some(recovery_request_id) = signed
            .pointer("/body/recoveryRequestId")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok())
        {
            let _ = sqlx::query(
                "DELETE FROM chat.group_key_package_exports \
                  WHERE conversation_id = $1 AND recovery_request_id = $2 AND transfer_request_sha256 IS NULL",
            )
            .bind(conversation_id)
            .bind(recovery_request_id)
            .execute(pool)
            .await;
        }
    }
    Err(failure)
}

/// Relay a signed Welcome disposition and seal the sequencer's answer as the
/// response bytes when this remote group's home has no local delivery to settle.
/// A restored device can be absent from a clean mirror containing a sibling.
pub(crate) async fn try_relay_index_only_welcome(
    pool: &DbPool,
    actor: &str,
    device: Uuid,
    endpoint: ChatEndpoint,
    body: &[u8],
) -> Result<Option<Vec<u8>>, crate::handlers::chat::ChatFailure> {
    use crate::chat_protocol::repository::entry_read::{
        remote_group_standing, RemoteGroupStanding,
    };
    use crate::handlers::chat::ChatFailure;

    let Some(output) = try_relay_home_group_operation(pool, actor, device, endpoint.nsid(), body)
        .await
        .map_err(|error| error.into_failure(endpoint))?
    else {
        return Ok(None);
    };
    let Some((conversation, welcome)) =
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|value| {
                let signed = value.get("signedRequest").unwrap_or(&value);
                let id = |path| Uuid::parse_str(signed.pointer(path)?.as_str()?).ok();
                Some((
                    id("/body/coordinates/conversationId")?,
                    id("/body/welcomeId")?,
                ))
            })
    else {
        return Ok(None);
    };
    let mut conn = pool
        .acquire()
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
    match remote_group_standing(&mut conn, conversation, actor)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?
    {
        RemoteGroupStanding::IndexOnly => {}
        RemoteGroupStanding::CleanMember => {
            let mirrored: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat.welcome_deliveries d \
                 JOIN chat.welcome_bundles w USING(welcome_id) WHERE w.conversation_id=$1 \
                 AND d.welcome_id=$2 AND d.recipient_did=$3 AND d.recipient_device_id=$4)",
            )
            .bind(conversation)
            .bind(welcome)
            .bind(actor)
            .bind(device)
            .fetch_one(&mut *conn)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
            if mirrored {
                return Ok(None);
            }
        }
        _ => return Ok(None),
    }
    serde_json::to_vec(&output)
        .map(Some)
        .map_err(|_| ChatFailure::invariant(endpoint))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupStateRequest {
    conversation_id: Uuid,
    actor_did: String,
    actor_device_id: Uuid,
    #[serde(default)]
    deletions_after: Option<i64>,
}

/// Read a remote conversation's state from its sequencer for a local device: a
/// remote group's, or a C33 pair's whose sender this DS homes as the pair's
/// transport-only home, which holds no leaf authority for the peer's devices.
/// `None` when this DS holds neither for the conversation. A recorded
/// conversation decides its own route; the membership index serves only a
/// conversation with no record here.
pub(crate) async fn try_relay_group_state(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    try_relay_group_state_page(pool, actor_did, actor_device_id, conversation_id, None).await
}

pub(crate) async fn try_relay_group_state_page(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    deletions_after: Option<i64>,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations \
          WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id=$1 AND user_did=$2 AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1) \
         UNION ALL \
         SELECT i.coordinator_did FROM chat.direct_request_transport_inbox i \
           JOIN chat.direct_request_outbound_routes o \
             ON o.request_id = i.request_id AND o.actor_did = i.sender_did \
          WHERE i.conversation_id=$1 AND i.sender_did=$2 \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?
    .flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let mut payload = json!({
        "conversationId": conversation_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
    });
    if let Some(after) = deletions_after {
        payload["deletionsAfter"] = json!(after);
    }
    let (status, bytes) = call_home_response(pool, &sequencer, GROUP_STATE_NSID, &payload)
        .await
        .map_err(GroupRelayError::from_local)?;
    if (200..300).contains(&status) {
        return Ok(Some(bytes));
    }
    Err(GroupRelayError::from_response(status, &bytes))
}

/// The sequencer answers a home-relayed state read with its own read
/// authority; the home vouches only for its device.
async fn get_group_state(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_s2s_caller(&state, &headers, GROUP_STATE_NSID, &body).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let request: GroupStateRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    if request
        .deletions_after
        .is_some_and(|n| !(0..=9_007_199_254_740_991).contains(&n))
    {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid deletionsAfter",
        );
    }
    let actor_home_did = match crate::federation::canonical_relay::pinned_direct_home_ds(
        &state.pool,
        request.conversation_id,
        None,
        &request.actor_did,
    )
    .await
    {
        Ok(Some(pinned_home)) => pinned_home,
        Ok(None) => match resolver(&state.pool)
            .resolve_authoritative_ds(&request.actor_did)
            .await
        {
            Ok(home) => home.did,
            Err(e) => return RelayFailure::federation(e).into_response(),
        },
        Err(e) => return RelayFailure::federation(e).into_response(),
    };
    if !crate::identity::dids_equivalent(&actor_home_did, &caller) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not actor's home",
        );
    }
    let staged: bool = match sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
    )
    .bind(&request.actor_did)
    .bind(request.actor_device_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(staged) => staged,
        Err(e) => return RelayFailure::storage(e).into_response(),
    };
    if !staged {
        let routes = BTreeMap::from([(request.actor_did.clone(), Some(caller))]);
        if let Err(e) = stage_remote_group_participants(&state.pool, &routes).await {
            return RelayFailure::federation(e).into_response();
        }
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        "blue.catbird.chat.getConversationState",
    );
    crate::handlers::chat::execute_federated_conversation_state_read(
        &state.pool,
        principal,
        request.actor_device_id,
        request.conversation_id,
        request.deletions_after,
    )
    .await
    .unwrap_or_else(IntoResponse::into_response)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRatchetTreeRequest {
    conversation_id: Uuid,
    actor_did: String,
    actor_device_id: Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: String,
}

/// Relay `blue.catbird.chat.getRatchetTree` over S2S `D1` to the conversation's
/// remote sequencer when this DS is a non-sequencer member home.
pub(crate) async fn try_relay_group_ratchet_tree(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: &[u8; 32],
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations \
          WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id=$1 AND user_did=$2 AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1) \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?
    .flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let payload = json!({
        "conversationId": conversation_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "generation": generation,
        "epoch": epoch,
        "treeHash": crate::chat_protocol::repository::ratchet_tree::format_tree_hash_hex(tree_hash),
    });
    let (status, bytes) = call_home_response(pool, &sequencer, GROUP_RATCHET_TREE_NSID, &payload)
        .await
        .map_err(GroupRelayError::from_local)?;
    if (200..300).contains(&status) {
        return Ok(Some(bytes));
    }
    Err(GroupRelayError::from_response(status, &bytes))
}

async fn get_group_ratchet_tree(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_s2s_caller(&state, &headers, GROUP_RATCHET_TREE_NSID, &body).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let request: GroupRatchetTreeRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let Some(tree_hash) =
        crate::chat_protocol::repository::ratchet_tree::parse_tree_hash_param(&request.tree_hash)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid treeHash",
        );
    };
    let actor_home_did = match resolver(&state.pool)
        .resolve_authoritative_ds(&request.actor_did)
        .await
    {
        Ok(home) => home.did,
        Err(e) => return RelayFailure::federation(e).into_response(),
    };
    if !crate::identity::dids_equivalent(&actor_home_did, &caller) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not actor's home",
        );
    }
    let staged: bool = match sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
    )
    .bind(&request.actor_did)
    .bind(request.actor_device_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(staged) => staged,
        Err(e) => return RelayFailure::storage(e).into_response(),
    };
    if !staged {
        let routes = BTreeMap::from([(request.actor_did.clone(), Some(caller))]);
        if let Err(e) = stage_remote_group_participants(&state.pool, &routes).await {
            return RelayFailure::federation(e).into_response();
        }
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        "blue.catbird.chat.getRatchetTree",
    );
    crate::handlers::chat::execute_federated_ratchet_tree_read(
        &state.pool,
        principal,
        request.actor_device_id,
        request.conversation_id,
        request.generation,
        request.epoch,
        tree_hash,
    )
    .await
    .unwrap_or_else(IntoResponse::into_response)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRosterRequest {
    conversation_id: Uuid,
    actor_did: String,
    actor_device_id: Uuid,
    #[serde(default)]
    roster_version: Option<i64>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "default_group_roster_limit")]
    limit: i64,
}

fn default_group_roster_limit() -> i64 {
    crate::chat_protocol::repository::roster::MAX_ROSTER_PAGE_LIMIT
}

/// Relay `blue.catbird.chat.getConversationRoster` over S2S `D1` to the
/// conversation's remote sequencer.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_relay_group_roster(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    roster_version: Option<i64>,
    cursor: Option<&str>,
    limit: i64,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations \
          WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id=$1 AND user_did=$2 AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1) \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?
    .flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let mut payload = json!({
        "conversationId": conversation_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "limit": limit,
    });
    if let Some(version) = roster_version {
        payload["rosterVersion"] = json!(version);
    }
    if let Some(cursor) = cursor {
        payload["cursor"] = json!(cursor);
    }
    let (status, bytes) = call_home_response(pool, &sequencer, GROUP_ROSTER_NSID, &payload)
        .await
        .map_err(GroupRelayError::from_local)?;
    if (200..300).contains(&status) {
        return Ok(Some(bytes));
    }
    Err(GroupRelayError::from_response(status, &bytes))
}

async fn get_group_roster(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_s2s_caller(&state, &headers, GROUP_ROSTER_NSID, &body).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let request: GroupRosterRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let actor_home_did = match resolver(&state.pool)
        .resolve_authoritative_ds(&request.actor_did)
        .await
    {
        Ok(home) => home.did,
        Err(e) => return RelayFailure::federation(e).into_response(),
    };
    if !crate::identity::dids_equivalent(&actor_home_did, &caller) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not actor's home",
        );
    }
    let staged: bool = match sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
    )
    .bind(&request.actor_did)
    .bind(request.actor_device_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(staged) => staged,
        Err(e) => return RelayFailure::storage(e).into_response(),
    };
    if !staged {
        let routes = BTreeMap::from([(request.actor_did.clone(), Some(caller))]);
        if let Err(e) = stage_remote_group_participants(&state.pool, &routes).await {
            return RelayFailure::federation(e).into_response();
        }
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        "blue.catbird.chat.getConversationRoster",
    );
    crate::handlers::chat::execute_federated_conversation_roster_read(
        &state.pool,
        principal,
        request.actor_device_id,
        request.conversation_id,
        request.roster_version,
        request.cursor.as_deref(),
        request.limit,
    )
    .await
    .unwrap_or_else(IntoResponse::into_response)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupChannelArchiveTokenRequest {
    conversation_id: Uuid,
    generation: i64,
    actor_did: String,
    actor_device_id: Uuid,
    #[serde(default)]
    archive_indexer_did: Option<String>,
}

/// Relay `blue.catbird.chat.getChannelArchiveToken` over S2S `D1` to the
/// channel's canonical remote sequencer so the Archive Indexer trusts only
/// `sequencerDid` (`#mls-receipt-N`).
pub(crate) async fn try_relay_group_channel_archive_token(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    generation: i64,
    archive_indexer_did: Option<&str>,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations \
          WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id=$1 AND user_did=$2 AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1) \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?
    .flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let mut payload = json!({
        "conversationId": conversation_id,
        "generation": generation,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
    });
    if let Some(did) = archive_indexer_did {
        payload["archiveIndexerDid"] = json!(did);
    }
    let (status, bytes) =
        call_home_response(pool, &sequencer, GROUP_CHANNEL_ARCHIVE_TOKEN_NSID, &payload)
            .await
            .map_err(GroupRelayError::from_local)?;
    if (200..300).contains(&status) {
        return Ok(Some(bytes));
    }
    Err(GroupRelayError::from_response(status, &bytes))
}

async fn get_group_channel_archive_token(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller =
        match verify_s2s_caller(&state, &headers, GROUP_CHANNEL_ARCHIVE_TOKEN_NSID, &body).await {
            Ok(caller) => caller,
            Err(response) => return response,
        };
    let request: GroupChannelArchiveTokenRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let actor_home_did = match resolver(&state.pool)
        .resolve_authoritative_ds(&request.actor_did)
        .await
    {
        Ok(home) => home.did,
        Err(e) => return RelayFailure::federation(e).into_response(),
    };
    if !crate::identity::dids_equivalent(&actor_home_did, &caller) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not actor's home",
        );
    }
    let staged: bool = match sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
    )
    .bind(&request.actor_did)
    .bind(request.actor_device_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(staged) => staged,
        Err(e) => return RelayFailure::storage(e).into_response(),
    };
    if !staged {
        let routes = BTreeMap::from([(request.actor_did.clone(), Some(caller))]);
        if let Err(e) = stage_remote_group_participants(&state.pool, &routes).await {
            return RelayFailure::federation(e).into_response();
        }
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        "blue.catbird.chat.getChannelArchiveToken",
    );
    let signer = state.i13_receipt_signer().or_else(|| {
        state
            .chat_runtime
            .as_deref()
            .and_then(|rt| rt.i13_receipt_signer())
    });
    let default_indexer = state
        .chat_runtime
        .as_deref()
        .map(|rt| rt.archive_indexer_did())
        .unwrap_or("did:web:archive.catbird.blue");
    crate::handlers::chat::execute_federated_channel_archive_token_read(
        &state.pool,
        signer,
        default_indexer,
        principal,
        request.actor_device_id,
        request.conversation_id,
        request.generation,
        request.archive_indexer_did.as_deref(),
    )
    .await
    .unwrap_or_else(IntoResponse::into_response)
}

/// Read the pending Welcomes a remote group's sequencer holds for one local
/// device. `None` when this DS holds no remote group mirror for the
/// conversation.
pub(crate) async fn try_relay_group_pending_welcomes(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
) -> Result<Option<Vec<Value>>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations WHERE conversation_id=$1 AND kind IN ('group', 'channel') AND is_remote \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id=$1 AND user_did=$2 AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1) \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?
    .flatten();
    let Some(sequencer) = sequencer else {
        return Ok(None);
    };
    let payload = json!({
        "conversationId": conversation_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
    });
    let (status, bytes) = call_home_response(pool, &sequencer, GROUP_WELCOMES_NSID, &payload)
        .await
        .map_err(GroupRelayError::from_local)?;
    if !(200..300).contains(&status) {
        return Err(GroupRelayError::from_response(status, &bytes));
    }
    // A malformed answer is as definitive as an unknown 4xx.
    let malformed = || {
        GroupRelayError::Rejected(
            crate::chat_protocol::error::ChatProtocolErrorCode::InvalidRequest,
        )
    };
    let mut body: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    match body.get_mut("items").map(Value::take) {
        Some(Value::Array(items)) => Ok(Some(items)),
        _ => Err(malformed()),
    }
}

/// The sequencer answers a home-relayed pending-Welcome read for a device of
/// one of its group's remote participants, from its own Welcome deliveries.
async fn get_group_pending_welcomes(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match verify_s2s_caller(&state, &headers, GROUP_WELCOMES_NSID, &body).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let request: GroupStateRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let actor_home_did = match crate::federation::canonical_relay::pinned_direct_home_ds(
        &state.pool,
        request.conversation_id,
        None,
        &request.actor_did,
    )
    .await
    {
        Ok(Some(pinned_home)) => pinned_home,
        Ok(None) => match resolver(&state.pool)
            .resolve_authoritative_ds(&request.actor_did)
            .await
        {
            Ok(home) => home.did,
            Err(e) => return RelayFailure::federation(e).into_response(),
        },
        Err(e) => return RelayFailure::federation(e).into_response(),
    };
    if !crate::identity::dids_equivalent(&actor_home_did, &caller) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not actor's home",
        );
    }
    let read = async {
        let mut tx = state.pool.begin().await?;
        let participant: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.conversations c JOIN chat.participants p USING (conversation_id) \
              WHERE c.conversation_id = $1 AND c.kind IN ('group', 'channel') AND NOT c.is_remote \
                AND p.user_did = $2 AND p.ds_did = $3 AND p.current_membership \
                AND p.status IN ('pending', 'active'))",
        )
        .bind(request.conversation_id)
        .bind(&request.actor_did)
        .bind(&caller)
        .fetch_one(&mut *tx)
        .await?;
        let views = if participant {
            crate::chat_protocol::repository::inventory::pending_welcome_views_for_conversation(
                &mut tx,
                request.conversation_id,
                &request.actor_did,
                request.actor_device_id,
            )
            .await
            .map_err(|error| sqlx::Error::Protocol(format!("{error:?}")))?
        } else {
            Vec::new()
        };
        tx.rollback().await?;
        Ok::<_, sqlx::Error>((participant, views))
    }
    .await;
    match read {
        Ok((true, views)) => Json(json!({ "items": views })).into_response(),
        Ok((false, _)) => s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "actor is not a current participant homed at the caller",
        ),
        Err(error) => RelayFailure::storage(error).into_response(),
    }
}

pub(super) async fn relay_membership(
    state: &GroupRelayState,
    caller: &str,
    request: &RelayGroupMutationRequest,
) -> Response {
    relay_membership_inner(state, caller, request)
        .await
        .unwrap_or_else(RelayFailure::into_response)
}

async fn relay_membership_inner(
    state: &GroupRelayState,
    caller: &str,
    request: &RelayGroupMutationRequest,
) -> Result<Response, RelayFailure> {
    // This DS's authorization store failing, or a corrupt record of its own,
    // is internal; every other admission failure refuses the relayed step.
    let admission_failure = |error: auth::AuthRepositoryError| match error {
        auth::AuthRepositoryError::Database(_)
        | auth::AuthRepositoryError::CorruptIdempotencyRecord
        | auth::AuthRepositoryError::InvalidCompletion => RelayFailure::storage(error),
        error => RelayFailure::denied(error),
    };
    let resolver = resolver(&state.pool);
    let home = resolver
        .resolve_authoritative_ds(&request.actor_did)
        .await
        .map_err(RelayFailure::federation)?;
    if !crate::identity::dids_equivalent(&home.did, caller) {
        return Err(RelayFailure::denied("caller is not actor's home"));
    }
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.conversations c JOIN chat.participants p USING(conversation_id) \
          WHERE c.conversation_id=$1 AND c.kind IN ('group', 'channel') AND NOT c.is_remote \
            AND p.current_membership AND p.user_did=$2 AND p.ds_did=$3 AND p.status IN ('pending','active'))",
    ).bind(request.conversation_id).bind(&request.actor_did).bind(caller).fetch_one(&state.pool).await.map_err(RelayFailure::storage)?;
    if !allowed {
        return Err(RelayFailure::denied(
            "caller has no participant authority for this group",
        ));
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        &request.endpoint,
    );
    let bytes = serde_json::to_vec(&request.signed_request).map_err(RelayFailure::denied)?;
    let canonical = decode_canonical_signed_mutation(&bytes).map_err(RelayFailure::denied)?;
    if canonical.actor_did().as_str() != request.actor_did
        || canonical.actor_device_id().as_bytes() != request.actor_device_id.as_bytes()
    {
        return Err(RelayFailure::denied("relayed group actor binding mismatch"));
    }
    let actor_key_id = canonical.key_id().as_str().to_owned();
    let actor_auth_generation = canonical.auth_generation();
    let pre_replay = dpop::standard_service_auth_evidence(
        principal,
        &request.actor_device_id.to_string(),
        CanonicalHttpMethod::parse("POST").map_err(RelayFailure::storage)?,
        TrustedRequestInstant::capture().map_err(RelayFailure::storage)?,
        None,
    )
    .map_err(RelayFailure::denied)?;
    let admission = auth::authorize_signed_operation_only(&state.pool, pre_replay, canonical)
        .await
        .map_err(admission_failure)?;
    let completed = auth::preflight_completed_response(&state.pool, &admission)
        .await
        .map_err(admission_failure)?
        .is_some();
    let accept = request.endpoint == "blue.catbird.chat.acceptConversation";
    if accept && !completed {
        stage_home_package(
            state,
            caller,
            request,
            &actor_key_id,
            actor_auth_generation,
            None,
        )
        .await?;
    }
    if accept {
        let relationship = state
            .relationship_authority()
            .map_err(RelayFailure::Unavailable)?;
        Ok(crate::handlers::chat::execute_federated_group_acceptance(
            &state.pool,
            admission,
            relationship.as_ref(),
            state.i13_receipt_signer(),
        )
        .await
        .unwrap_or_else(IntoResponse::into_response))
    } else {
        let endpoint = match request.endpoint.as_str() {
            "blue.catbird.chat.acknowledgeWelcome" => ChatEndpoint::AcknowledgeWelcome,
            "blue.catbird.chat.rejectWelcome" => ChatEndpoint::RejectWelcome,
            _ => {
                return Err(RelayFailure::Protocol(
                    ChatProtocolErrorCode::InvalidRequest,
                ))
            }
        };
        let body = serde_json::to_vec(&json!({ "signedRequest": request.signed_request }))
            .map_err(RelayFailure::denied)?;
        Ok(crate::handlers::chat::execute_federated_group_welcome(
            &state.pool,
            admission,
            endpoint,
            &body,
        )
        .await
        .unwrap_or_else(IntoResponse::into_response))
    }
}

/// A newly approved device may have never contacted a conversation's sequencer.
/// Restore only independently authenticated directory state, without granting a group leaf.
pub(super) async fn prepare_first_group_recovery_device(
    state: &GroupRelayState,
    caller: &str,
    request: &RelayGroupMutationRequest,
    signed: &crate::chat_protocol::transcript::CanonicalSignedMutation,
    received_at: &TrustedRequestInstant,
) -> Result<(), RelayFailure> {
    use crate::chat_protocol::{
        transcript::verify_ed25519_strict, validation::validate_first_execution_signed_at,
    };
    use crate::federation::space_read_relay::{verify_live_recovered_enrollment, SpaceRelayError};

    // Known or retired devices and recorded operations must use normal admission/replay.
    let operation = Uuid::from_bytes(
        *signed
            .operation_id()
            .map_err(RelayFailure::denied)?
            .as_bytes(),
    );
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)
             OR EXISTS(SELECT 1 FROM chat.operation_claims WHERE operation_id=$3)",
    )
    .bind(&request.actor_did)
    .bind(request.actor_device_id)
    .bind(operation)
    .fetch_one(&state.pool)
    .await
    .map_err(RelayFailure::storage)?;
    if known {
        return Ok(());
    }
    let mut conn = state.pool.acquire().await.map_err(RelayFailure::storage)?;
    if !first_recovery_membership(&mut conn, state, caller, request).await? {
        // Other conversation kinds and actors keep their established admission path.
        return Ok(());
    }
    drop(conn);
    validate_first_execution_signed_at(signed.signed_at(), received_at)
        .map_err(RelayFailure::denied)?;
    let destination = resolver(&state.pool);
    let home_did = match crate::federation::canonical_relay::pinned_direct_home_ds(
        &state.pool,
        request.conversation_id,
        None,
        &request.actor_did,
    )
    .await
    .map_err(RelayFailure::federation)?
    {
        Some(pinned_home) => pinned_home,
        None => {
            destination
                .resolve_authoritative_ds(&request.actor_did)
                .await
                .map_err(RelayFailure::federation)?
                .did
        }
    };
    if !crate::identity::dids_equivalent(&home_did, caller)
        || crate::identity::dids_equivalent(caller, &state.self_did)
    {
        return Err(RelayFailure::denied(
            "caller is not the recovery device's authoritative home",
        ));
    }
    let routes = BTreeMap::from([(request.actor_did.clone(), Some(home_did))]);
    let device = remote_devices(&state.pool, &routes)
        .await
        .map_err(RelayFailure::federation)?
        .into_iter()
        .find(|device| {
            device.device_id == request.actor_device_id
                && device.key_id == signed.key_id().as_str()
                && u64::try_from(device.auth_generation).ok() == Some(signed.auth_generation())
        })
        .ok_or_else(|| {
            RelayFailure::denied("home directory does not match the signed recovery device")
        })?;
    let key: &[u8; 32] = device
        .signing_public_key
        .as_slice()
        .try_into()
        .map_err(RelayFailure::denied)?;
    verify_ed25519_strict(key, signed.transcript_bytes(), signed.signature())
        .map_err(RelayFailure::denied)?;
    verify_live_recovered_enrollment(
        &destination,
        &device.user_did,
        &device.device_id.to_string(),
        key,
    )
    .await
    .map_err(|error| match error {
        SpaceRelayError::UpstreamUnavailable(_) => RelayFailure::unavailable(error),
        _ => RelayFailure::denied(error),
    })?;

    let mut tx = state.pool.begin().await.map_err(RelayFailure::storage)?;
    // Never replace a device that was enrolled or retired while the home answered.
    // If another registration owns the slot, retry from current authorities.
    let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("{}#{}", device.user_did, device.device_id))
        .fetch_one(&mut *tx)
        .await
        .map_err(RelayFailure::storage)?;
    if !free {
        return Err(RelayFailure::unavailable(
            "recovery device registration is in progress",
        ));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
    )
    .bind(&device.user_did)
    .bind(device.device_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(RelayFailure::storage)?;
    if exists {
        return Ok(());
    }
    if !first_recovery_membership(&mut tx, state, caller, request).await? {
        return Err(RelayFailure::denied(
            "recovery membership is no longer current",
        ));
    }
    stage_devices(
        &mut tx,
        std::slice::from_ref(&device),
        crate::sim_hooks::current_utc(),
    )
    .await
    .map_err(RelayFailure::federation)?;
    tx.commit().await.map_err(RelayFailure::storage)
}

async fn first_recovery_membership(
    conn: &mut sqlx::PgConnection,
    state: &GroupRelayState,
    caller: &str,
    request: &RelayGroupMutationRequest,
) -> Result<bool, RelayFailure> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.conversations c JOIN chat.participants p USING(conversation_id)
          WHERE c.conversation_id=$1 AND c.kind IN ('group', 'channel') AND c.lifecycle='active' AND NOT c.is_remote
            AND (c.sequencer_ds IS NULL OR split_part(c.sequencer_ds,'#',1)=$4)
            AND p.user_did=$2 AND p.current_membership AND p.status='active'
            AND split_part(p.ds_did,'#',1)=$3 FOR SHARE OF c,p)",
    ).bind(request.conversation_id).bind(&request.actor_did).bind(crate::identity::canonical_did(caller))
       .bind(crate::identity::canonical_did(&state.self_did)).fetch_one(conn).await.map_err(RelayFailure::storage)
}

pub(super) async fn stage_home_package(
    state: &GroupRelayState,
    caller: &str,
    request: &RelayGroupMutationRequest,
    actor_key_id: &str,
    actor_auth_generation: u64,
    binding: Option<&[u8; 32]>,
) -> Result<(), RelayFailure> {
    let recovery = request
        .signed_request
        .pointer("/body/recoveryRequestId")
        .and_then(Value::as_str)
        .ok_or(RelayFailure::Protocol(
            ChatProtocolErrorCode::InvalidRequest,
        ))?;
    let payload = json!({ "conversationId": request.conversation_id, "userDid": request.actor_did,
            "deviceId": request.actor_device_id, "keyId": actor_key_id, "recoveryRequestId": recovery,
            "signedRequest": request.signed_request });
    let route_resolver = state
        .chat_runtime
        .as_deref()
        .and_then(|rt| rt.resolver())
        .map(Arc::as_ref);
    let (status, response) =
        call_home_response_via(&state.pool, route_resolver, caller, PACKAGE_NSID, &payload)
            .await
            .map_err(RelayFailure::federation)?;
    if !(200..300).contains(&status) {
        return Err(match GroupRelayError::from_response(status, &response) {
            GroupRelayError::Rejected(code) => RelayFailure::Protocol(code),
            GroupRelayError::RateLimited { .. } => {
                RelayFailure::Unavailable(format!("{PACKAGE_NSID}: HTTP 429 rate limited"))
            }
            GroupRelayError::Unavailable(reason) => {
                RelayFailure::Unavailable(format!("{PACKAGE_NSID}: {reason}"))
            }
            GroupRelayError::Internal(reason) => RelayFailure::Storage(reason),
        });
    }
    // The home answered success with no usable package: as definitive as
    // its refusal.
    let exported: Value = serde_json::from_slice(&response).map_err(RelayFailure::denied)?;
    let package: GroupPackage =
        serde_json::from_value(exported["package"].clone()).map_err(RelayFailure::denied)?;
    let authorized = match route_resolver {
        Some(r) => r.resolve_authorized_device_keys(&request.actor_did).await,
        None => {
            resolver(&state.pool)
                .resolve_authorized_device_keys(&request.actor_did)
                .await
        }
    }
    .map_err(RelayFailure::federation)?;
    if package.device.user_did != request.actor_did
        || package.device.device_id != request.actor_device_id
        || package.device.key_id != actor_key_id
        || package.device.auth_generation as u64 != actor_auth_generation
        || !authorized
            .iter()
            .any(|key| key == &package.device.signing_public_key)
    {
        return Err(RelayFailure::denied(
            "exported package owner is not authoritative",
        ));
    }
    if package.transfer_request_sha256.as_ref() != binding {
        return Err(RelayFailure::denied(
            "home did not bind this package to the signed request",
        ));
    }
    let mut tx = state.pool.begin().await.map_err(RelayFailure::storage)?;
    stage_devices(
        &mut tx,
        std::slice::from_ref(&package.device),
        crate::sim_hooks::current_utc(),
    )
    .await
    .map_err(RelayFailure::federation)?;
    let now = crate::sim_hooks::current_utc();
    let (reference, not_after) = stage_package(&mut tx, &package, now)
        .await
        .map_err(RelayFailure::federation)?;
    if let Some(digest) = binding {
        if package.transfer_package_ref != Some(reference) || package.created_at > now {
            return Err(RelayFailure::denied(
                "exported recovery package reference or creation time is invalid",
            ));
        }
        // An INSERT may have met a pre-existing KeyPackage or an init-key collision.
        // Only the exact authenticated recovery package can become this request's grant.
        let exact: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.key_packages kp
              WHERE kp.key_package_ref=$1 AND kp.wrapper_bytes=$2 AND kp.owner_did=$3
                AND kp.owner_device_id=$4 AND kp.owner_key_id=$5 AND kp.owner_auth_generation=$6
                AND kp.usage_scope='recovery' AND kp.not_before<$7 AND kp.created_at<=$7 AND $7<kp.not_after
                AND (kp.status='available' OR EXISTS(SELECT 1 FROM chat.group_key_package_exports e
                     WHERE e.key_package_ref=kp.key_package_ref AND e.conversation_id=$8
                       AND e.sequencer_did=$9 AND e.transfer_request_sha256=$10))
                FOR UPDATE OF kp)")
            .bind(reference.as_slice()).bind(&package.wrapper).bind(&request.actor_did)
            .bind(request.actor_device_id).bind(actor_key_id).bind(package.device.auth_generation)
            .bind(now).bind(request.conversation_id).bind(&state.self_did).bind(digest.as_slice())
            .fetch_one(&mut *tx).await.map_err(RelayFailure::storage)?;
        if !exact {
            return Err(RelayFailure::denied(
                "stored package does not match the authoritative transfer",
            ));
        }

        let recovery_id = Uuid::parse_str(recovery).map_err(RelayFailure::denied)?;
        claim_recovery_transfer(
            &mut tx,
            &reference,
            request.conversation_id,
            recovery_id,
            &state.self_did,
            digest,
            not_after,
            now,
        )
        .await?;
    }
    if binding.is_some() && crate::sim_hooks::current_utc() >= not_after {
        return Err(RelayFailure::Protocol(
            ChatProtocolErrorCode::KeyPackageUnavailable,
        ));
    }
    tx.commit().await.map_err(RelayFailure::storage)?;
    Ok(())
}

#[cfg(feature = "compat-servers")]
mod labyrinth_directory_compat {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct LabyrinthDirectoryRequest {
        endpoint: String,
        query: String,
        actor_did: String,
        actor_device_id: Uuid,
        sequencer_term: Option<i64>,
        read_header: String,
        read_signature: String,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct LabyrinthMemberDevicesResponse {
        endpoint: String,
        query: String,
        sequencer_did: String,
        sequencer_term: i64,
        actor_did: String,
        actor_device_id: Uuid,
        conversation_id: Uuid,
        subject_did: String,
        page: LabyrinthMemberDevicesPage,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct LabyrinthMemberDevicesPage {
        items: Vec<LabyrinthMemberDevice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct LabyrinthMemberDevice {
        key_id: String,
        signing_public_key: crate::labyrinth::wire::bytes::Bytes,
        joined_seq: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        removed_seq: Option<i64>,
    }

    async fn member_devices_sequencer(
        pool: &DbPool,
        conversation_id: Uuid,
        actor_did: &str,
    ) -> crate::labyrinth::error::LabyrinthResult<Option<(String, i64)>> {
        let route = sqlx::query_as(
            "SELECT sequencer, term FROM (\
             SELECT sequencer_ds AS sequencer, sequencer_term AS term, 0 AS priority \
               FROM chat.conversations \
              WHERE conversation_id=$1 AND is_remote \
             UNION ALL \
             SELECT i.coordinator_did, 0::bigint, 1 \
               FROM chat.direct_request_transport_inbox i \
               JOIN chat.direct_request_outbound_routes o \
                 ON o.request_id=i.request_id AND o.actor_did=i.sender_did \
              WHERE i.conversation_id=$1 AND i.sender_did=$2 \
             UNION ALL \
             SELECT i.coordinator_did, 0::bigint, 2 \
               FROM chat.direct_request_transport_inbox i \
              WHERE i.conversation_id=$1 AND i.recipient_did=$2 AND i.status='accepted'\
         ) routes ORDER BY priority LIMIT 1",
        )
        .bind(conversation_id)
        .bind(actor_did)
        .fetch_optional(pool)
        .await?;
        Ok(route)
    }

    fn member_devices_relay_denied(
        message: &'static str,
    ) -> crate::labyrinth::error::LabyrinthError {
        crate::labyrinth::error::LabyrinthError::forbidden("NotAuthorized", message)
    }

    pub(super) fn decode_member_devices_relay(
        bytes: &[u8],
        sequencer: &str,
        sequencer_term: i64,
        admission: &crate::labyrinth::auth::Admission,
        conversation_id: Uuid,
        subject_did: &str,
        query: &str,
    ) -> crate::labyrinth::error::LabyrinthResult<Vec<u8>> {
        let response: LabyrinthMemberDevicesResponse = serde_json::from_slice(bytes)
            .map_err(|_| member_devices_relay_denied("invalid member device relay response"))?;
        if response.endpoint != LABYRINTH_MEMBER_DEVICES_ENDPOINT
            || response.query != query
            || response.sequencer_did != sequencer
            || response.sequencer_term != sequencer_term
            || response.actor_did != admission.did
            || response.actor_device_id != admission.device_id
            || response.conversation_id != conversation_id
            || response.subject_did != subject_did
        {
            return Err(member_devices_relay_denied(
                "member device relay response binding mismatch",
            ));
        }
        if response.page.items.len() > crate::labyrinth::repo::MAX_PAGE as usize
            || response
                .page
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.len() > 64)
        {
            return Err(member_devices_relay_denied(
                "invalid member device relay page",
            ));
        }
        for item in &response.page.items {
            let safe_seq = |seq: i64| (0..=9_007_199_254_740_991).contains(&seq);
            let expected_key_id =
                crate::chat_protocol::validation::ed25519_key_id(&item.signing_public_key.0)
                    .map(|key| key.as_str().to_owned())
                    .map_err(|_| member_devices_relay_denied("invalid member device relay page"))?;
            if item.key_id.is_empty()
                || item.key_id.len() > 128
                || item.key_id != expected_key_id
                || !safe_seq(item.joined_seq)
                || item
                    .removed_seq
                    .is_some_and(|seq| !safe_seq(seq) || seq < item.joined_seq)
            {
                return Err(member_devices_relay_denied(
                    "invalid member device relay page",
                ));
            }
        }
        serde_json::to_vec(&response.page)
            .map_err(|_| crate::labyrinth::error::LabyrinthError::internal())
    }

    pub(crate) async fn try_relay_labyrinth_member_devices(
        pool: &DbPool,
        resolver: Option<&crate::federation::resolver::DsResolver>,
        admission: &crate::labyrinth::auth::Admission,
        conversation_id: Uuid,
        subject_did: &str,
        query: Option<&str>,
    ) -> crate::labyrinth::error::LabyrinthResult<Option<Vec<u8>>> {
        let Some((sequencer, sequencer_term)) =
            member_devices_sequencer(pool, conversation_id, &admission.did).await?
        else {
            return Ok(None);
        };
        let resolver =
            resolver.ok_or_else(crate::labyrinth::error::LabyrinthError::relay_unavailable)?;
        if crate::identity::dids_equivalent(&sequencer, resolver.self_did()) {
            return Ok(None);
        }
        crate::federation::peer_policy::ensure_federation_open()
            .map_err(labyrinth_relay_failure)?;
        crate::federation::peer_policy::enforce_outbound_peer_policy(pool, &sequencer)
            .await
            .map_err(labyrinth_relay_failure)?;
        crate::labyrinth::auth::begin_read(pool, admission.clone())
            .await?
            .finish_read()
            .await?;
        let proof = admission
            .read
            .as_ref()
            .ok_or_else(crate::labyrinth::error::LabyrinthError::internal)?;
        let query = crate::labyrinth::read_auth::canonical_query(query);
        let payload = json!({
            "endpoint": LABYRINTH_MEMBER_DEVICES_ENDPOINT,
            "query": query,
            "sequencerTerm": sequencer_term,
            "actorDid": admission.did,
            "actorDeviceId": admission.device_id,
            "readHeader": proof.header,
            "readSignature": proof.signature,
        });
        let (status, bytes) = call_home_response_via(
            pool,
            Some(resolver),
            &sequencer,
            LABYRINTH_DIRECTORY_NSID,
            &payload,
        )
        .await
        .map_err(labyrinth_relay_failure)?;
        if !(200..300).contains(&status) {
            return Err(labyrinth_peer_failure(status, &bytes));
        }
        let page = decode_member_devices_relay(
            &bytes,
            &sequencer,
            sequencer_term,
            admission,
            conversation_id,
            subject_did,
            &query,
        )?;
        match member_devices_sequencer(pool, conversation_id, &admission.did).await? {
            Some((current, term)) if current == sequencer && term == sequencer_term => {
                Ok(Some(page))
            }
            _ => Err(member_devices_relay_denied(
                "member device sequencer route changed during the read",
            )),
        }
    }

    pub(crate) async fn try_relay_labyrinth_directory(
        pool: &DbPool,
        resolver: Option<&crate::federation::resolver::DsResolver>,
        admission: &crate::labyrinth::auth::Admission,
        target_did: &str,
        endpoint: &str,
        query: Option<&str>,
    ) -> crate::labyrinth::error::LabyrinthResult<Option<Vec<u8>>> {
        let Some(resolver) = resolver else {
            return Ok(None);
        };
        // The caller's own directory is read here. The caller was admitted as a device
        // enrolled on this home, and its own directory writes (`publishEpochHead`,
        // `purgeMailbox`) are recorded here with no relay, so reading them back from
        // anywhere else could not return what it just wrote. Skipping the live
        // declaration lookup also matters for speed: it costs a round trip to the
        // account's PDS, and setting up a backup reads the owner's directory dozens
        // of times in a row. Another account's home is still resolved live.
        if crate::identity::dids_equivalent(target_did, &admission.did) {
            return Ok(None);
        }
        let target = resolver
            .resolve_authoritative_ds(target_did)
            .await
            .map_err(labyrinth_relay_failure)?;
        if crate::identity::dids_equivalent(&target.did, resolver.self_did()) {
            return Ok(None);
        }
        crate::federation::peer_policy::enforce_outbound_peer_policy(pool, &target.did)
            .await
            .map_err(labyrinth_relay_failure)?;
        // Recheck the home device, then release its connection and lock before S2S.
        crate::labyrinth::auth::begin_read(pool, admission.clone())
            .await?
            .finish_read()
            .await?;
        let proof = admission
            .read
            .as_ref()
            .ok_or_else(crate::labyrinth::error::LabyrinthError::internal)?;
        let payload = json!({
            "endpoint": endpoint,
            "query": crate::labyrinth::read_auth::canonical_query(query),
            "actorDid": admission.did,
            "actorDeviceId": admission.device_id,
            "readHeader": proof.header,
            "readSignature": proof.signature,
        });
        let (status, bytes) =
            call_home_response(pool, &target.did, LABYRINTH_DIRECTORY_NSID, &payload)
                .await
                .map_err(labyrinth_relay_failure)?;
        if (200..300).contains(&status) {
            return Ok(Some(bytes));
        }
        Err(labyrinth_peer_failure(status, &bytes))
    }

    /// A directory relay that failed on this side: this store or configuration
    /// failing is internal; a gate, home or resolver that could not answer now is
    /// `RelayUnavailable` with a retry; a target home this DS permanently cannot
    /// route to (resolution or peer-policy refusal) is `403 NotAuthorized`.
    pub(super) fn labyrinth_relay_failure(
        error: FederationError,
    ) -> crate::labyrinth::error::LabyrinthError {
        use crate::labyrinth::error::LabyrinthError;
        tracing::warn!(%error, "Labyrinth directory relay failed");
        match error {
            FederationError::Database(_) => LabyrinthError::internal(),
            error if error.is_retryable() => LabyrinthError::relay_unavailable(),
            error if error.status_code().is_server_error() => LabyrinthError::internal(),
            error => LabyrinthError::forbidden("NotAuthorized", error.to_string()),
        }
    }

    /// The target home's non-2xx answer. A 5xx or 429 decided nothing:
    /// `RelayUnavailable` with a retry. Any other answer is the home's refusal:
    /// its declared name and status, `400 InvalidRequest` for a name this relay
    /// does not forward.
    pub(super) fn labyrinth_peer_failure(
        status: u16,
        body: &[u8],
    ) -> crate::labyrinth::error::LabyrinthError {
        use crate::labyrinth::error::LabyrinthError;
        if status >= 500 || status == 429 {
            return LabyrinthError::relay_unavailable();
        }
        let error: Value = serde_json::from_slice(body).unwrap_or_default();
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("remote directory rejected the read");
        let name = match error.get("error").and_then(Value::as_str) {
            Some("EpochNotFound") => "EpochNotFound",
            Some("ConversationNotFound") => "ConversationNotFound",
            Some("InvalidSignature") => "InvalidSignature",
            Some("NotAuthorized") => "NotAuthorized",
            Some("DeviceRevoked") => "DeviceRevoked",
            _ => return LabyrinthError::invalid(message),
        };
        LabyrinthError::new(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            name,
            message,
        )
    }

    pub(super) async fn get_labyrinth_directory(
        State(state): State<GroupRelayState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let caller =
            match verify_s2s_caller(&state, &headers, LABYRINTH_DIRECTORY_NSID, &body).await {
                Ok(caller) => caller,
                Err(response) => return response,
            };
        let request: LabyrinthDirectoryRequest = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
        };
        if !matches!(
            request.endpoint.as_str(),
            "blue.catbird.partridge.getEpochHead"
                | "blue.catbird.partridge.getChatDeviceKeys"
                | LABYRINTH_MEMBER_DEVICES_ENDPOINT
        ) {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "unsupported directory endpoint",
            );
        }
        let result: Result<Option<(Uuid, String, i64)>, RelayFailure> = async {
            let resolver = resolver(&state.pool);
            if request.endpoint == LABYRINTH_MEMBER_DEVICES_ENDPOINT {
                if request.query
                    != crate::labyrinth::read_auth::canonical_query(Some(&request.query))
                {
                    return Err(RelayFailure::denied(
                        "member device directory query is not canonical",
                    ));
                }
                let mut conversation = None;
                let mut subject = None;
                for (key, value) in url::form_urlencoded::parse(request.query.as_bytes()) {
                    match key.as_ref() {
                        "threadId" if conversation.is_none() => {
                            conversation = Some(
                                crate::labyrinth::repo::parse_thread_id(&value)
                                    .map_err(RelayFailure::denied)?,
                            );
                        }
                        "did" if subject.is_none() => {
                            crate::labyrinth::wire::bytes::check_did("did", &value)
                                .map_err(RelayFailure::denied)?;
                            subject = Some(value.into_owned());
                        }
                        "threadId" | "did" => {
                            return Err(RelayFailure::denied(
                                "member device directory selector is duplicated",
                            ))
                        }
                        _ => {}
                    }
                }
                let conversation = conversation.ok_or_else(|| {
                    RelayFailure::denied("member device directory query has no conversation")
                })?;
                let subject = subject.ok_or_else(|| {
                    RelayFailure::denied("member device directory query has no target DID")
                })?;
                let route: Option<(bool, Option<String>, i64)> = sqlx::query_as(
                    "SELECT is_remote, sequencer_ds, sequencer_term FROM chat.conversations \
                  WHERE conversation_id=$1",
                )
                .bind(conversation)
                .fetch_optional(&state.pool)
                .await
                .map_err(RelayFailure::storage)?;
                let sequencer_term = match route {
                    None => {
                        return Err(RelayFailure::not_found(
                            "conversation is not present at this sequencer",
                        ))
                    }
                    Some((false, None, term)) if request.sequencer_term == Some(term) => term,
                    Some((false, None, _)) => {
                        return Err(RelayFailure::denied(
                            "member device directory sequencer term is stale",
                        ))
                    }
                    Some(_) => {
                        return Err(RelayFailure::denied(
                            "conversation is not authoritative at this sequencer",
                        ))
                    }
                };
                let participant_route_matches: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM chat.participants \
                  WHERE conversation_id=$1 AND user_did=$2 AND ds_did=$3 \
                    AND status IN ('active','left','removed'))",
                )
                .bind(conversation)
                .bind(&request.actor_did)
                .bind(&caller)
                .fetch_one(&state.pool)
                .await
                .map_err(RelayFailure::storage)?;
                if !participant_route_matches {
                    let historical_member: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM chat.member_devices \
                      WHERE conversation_id=$1 AND user_did=$2)",
                    )
                    .bind(conversation)
                    .bind(&request.actor_did)
                    .fetch_one(&state.pool)
                    .await
                    .map_err(RelayFailure::storage)?;
                    let actor_home_did =
                        match crate::federation::canonical_relay::pinned_direct_home_ds(
                            &state.pool,
                            conversation,
                            None,
                            &request.actor_did,
                        )
                        .await
                        .map_err(RelayFailure::federation)?
                        {
                            Some(pinned_home) => pinned_home,
                            None => {
                                resolver
                                    .resolve_authoritative_ds(&request.actor_did)
                                    .await
                                    .map_err(RelayFailure::federation)?
                                    .did
                            }
                        };
                    if !historical_member
                        || !crate::identity::dids_equivalent(&actor_home_did, &caller)
                    {
                        return Err(RelayFailure::denied(
                            "caller has no participant authority at this conversation sequencer",
                        ));
                    }
                }
                let staged: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
                )
                .bind(&request.actor_did)
                .bind(request.actor_device_id)
                .fetch_one(&state.pool)
                .await
                .map_err(RelayFailure::storage)?;
                if !staged {
                    let routes =
                        BTreeMap::from([(request.actor_did.clone(), Some(caller.clone()))]);
                    stage_remote_group_participants(&state.pool, &routes)
                        .await
                        .map_err(RelayFailure::federation)?;
                }
                return Ok(Some((conversation, subject, sequencer_term)));
            }

            let actor_home = resolver
                .resolve_authoritative_ds(&request.actor_did)
                .await
                .map_err(RelayFailure::federation)?;
            if !crate::identity::dids_equivalent(&actor_home.did, &caller) {
                return Err(RelayFailure::denied(
                    "directory caller is not the actor's home",
                ));
            }
            let target = url::form_urlencoded::parse(request.query.as_bytes())
                .find_map(|(key, value)| (key == "did").then(|| value.into_owned()))
                .ok_or_else(|| RelayFailure::denied("directory query has no target DID"))?;
            let target_home = resolver
                .resolve_authoritative_ds(&target)
                .await
                .map_err(RelayFailure::federation)?;
            if !crate::identity::dids_equivalent(&target_home.did, &state.self_did) {
                return Err(RelayFailure::denied(
                    "directory query is not at its authoritative home",
                ));
            }
            let routes = BTreeMap::from([(request.actor_did.clone(), Some(caller))]);
            stage_remote_group_participants(&state.pool, &routes)
                .await
                .map_err(RelayFailure::federation)?;
            Ok(None)
        }
        .await;
        let member_binding = match result {
            Ok(binding) => binding,
            Err(failure) => return failure.into_response(),
        };
        match crate::handlers::labyrinth::read_federated_directory(
            &state.pool,
            &request.endpoint,
            &request.query,
            &request.actor_did,
            request.actor_device_id,
            crate::labyrinth::read_auth::ReadProof {
                header: request.read_header,
                signature: request.read_signature,
            },
        )
        .await
        {
            Ok(bytes) => {
                let Some((conversation_id, subject_did, sequencer_term)) = member_binding else {
                    return (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        bytes,
                    )
                        .into_response();
                };
                let current_term: Option<i64> = match sqlx::query_scalar(
                    "SELECT sequencer_term FROM chat.conversations \
                  WHERE conversation_id=$1 AND NOT is_remote AND sequencer_ds IS NULL",
                )
                .bind(conversation_id)
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(term) => term,
                    Err(error) => return RelayFailure::storage(error).into_response(),
                };
                if current_term != Some(sequencer_term) {
                    return RelayFailure::denied(
                        "member device sequencer route changed during the read",
                    )
                    .into_response();
                }
                let page: LabyrinthMemberDevicesPage = match serde_json::from_slice(&bytes) {
                    Ok(page) => page,
                    Err(error) => {
                        tracing::error!(?error, "sequencer produced an invalid member device page");
                        return RelayFailure::storage(error).into_response();
                    }
                };
                Json(LabyrinthMemberDevicesResponse {
                    endpoint: request.endpoint,
                    query: request.query,
                    sequencer_did: state.self_did,
                    sequencer_term,
                    actor_did: request.actor_did,
                    actor_device_id: request.actor_device_id,
                    conversation_id,
                    subject_did,
                    page,
                })
                .into_response()
            }
            Err(error) => error.into_response(),
        }
    }
}

#[cfg(feature = "compat-servers")]
use labyrinth_directory_compat::get_labyrinth_directory;
#[cfg(all(test, feature = "compat-servers"))]
use labyrinth_directory_compat::{
    decode_member_devices_relay, labyrinth_peer_failure, labyrinth_relay_failure,
};
#[cfg(feature = "compat-servers")]
pub(crate) use labyrinth_directory_compat::{
    try_relay_labyrinth_directory, try_relay_labyrinth_member_devices,
};

#[cfg(all(test, feature = "compat-servers"))]
mod labyrinth_relay_tests {
    use super::*;
    use crate::federation::errors::ResolutionFailureKind;

    /// A resolver whose live-declaration hook counts every lookup and answers "this DS".
    fn counting_resolver(
        pool: &DbPool,
        lookups: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> super::super::super::resolver::DsResolver {
        const SELF_DS: &str = "did:web:home.ds.test";
        super::super::super::resolver::DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            SELF_DS.into(),
            "https://home.ds.test".into(),
            None,
            3600,
        )
        .with_user_did_resolver_hook(std::sync::Arc::new(move |_did| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(Ok(super::super::super::resolver::DsEndpoint {
                did: SELF_DS.into(),
                endpoint: "https://home.ds.test".into(),
                supported_cipher_suites: None,
                federation_capabilities: None,
            }))
        }))
    }

    /// A device reading its own account's directory is answered from this home with
    /// no live declaration lookup: that account's own directory writes are recorded
    /// here without one. Another account's directory is still resolved live.
    #[tokio::test]
    async fn a_callers_own_directory_is_read_locally_without_a_declaration_lookup() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
            .unwrap();
        let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resolver = counting_resolver(&pool, lookups.clone());
        let admission = crate::labyrinth::auth::Admission {
            did: "did:plc:ownerowneraaaaaaaaaaaaaa".into(),
            device_id: uuid::Uuid::new_v4(),
            caller_status: "active".into(),
            instant: chrono::Utc::now(),
            write: None,
            read: None,
        };
        let count = || lookups.load(std::sync::atomic::Ordering::SeqCst);

        let own = try_relay_labyrinth_directory(
            &pool,
            Some(&resolver),
            &admission,
            "did:plc:ownerowneraaaaaaaaaaaaaa",
            "blue.catbird.partridge.getEpochHead",
            Some("did=did%3Aplc%3Aownerowneraaaaaaaaaaaaaa"),
        )
        .await;
        assert!(matches!(own, Ok(None)), "own directory is served locally");
        assert_eq!(
            count(),
            0,
            "no live declaration lookup for the caller's own DID"
        );

        let peer = try_relay_labyrinth_directory(
            &pool,
            Some(&resolver),
            &admission,
            "did:plc:peerpeerpeeraaaaaaaaaaaa",
            "blue.catbird.partridge.getEpochHead",
            Some("did=did%3Aplc%3Apeerpeerpeeraaaaaaaaaaaa"),
        )
        .await;
        assert!(
            matches!(peer, Ok(None)),
            "the hook homes the peer on this DS"
        );
        assert_eq!(count(), 1, "another account's home is still resolved live");
    }

    /// The status, error name and `Retry-After` a Labyrinth client receives.
    fn wire(error: crate::labyrinth::error::LabyrinthError) -> (u16, &'static str, Option<String>) {
        let name = error.name();
        let response = error.into_response();
        let retry_after = response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (response.status().as_u16(), name, retry_after)
    }

    /// A directory read relayed to the target's home: what decided nothing is
    /// `503 RelayUnavailable` with `Retry-After: 5`, a refusal stays a 4xx, and
    /// this store failing is a 500.
    #[test]
    fn a_relayed_directory_read_is_retryable_only_while_the_home_cannot_answer() {
        let retry = (503, "RelayUnavailable", Some("5".to_owned()));
        let resolution = |kind| FederationError::ResolutionFailed {
            did: "did:web:home.example.com".into(),
            kind,
        };
        for error in [
            FederationError::DsUnreachable {
                endpoint: "home.example.com".into(),
                reason: "timed out".into(),
            },
            FederationError::FederationDisabled {
                reason: "gate closed".into(),
            },
            resolution(ResolutionFailureKind::DnsTimeout("home.example.com".into())),
        ] {
            assert_eq!(wire(labyrinth_relay_failure(error)), retry);
        }
        for status in [500, 502, 503, 429] {
            let body = br#"{"error":"NotAuthorized","message":"busy"}"#;
            assert_eq!(
                wire(labyrinth_peer_failure(status, body)),
                retry,
                "{status}"
            );
        }

        for error in [
            resolution(ResolutionFailureKind::DnsNxdomain(
                "home.example.com".into(),
            )),
            FederationError::AuthFailed {
                reason: "Peer DS is blocklisted".into(),
            },
        ] {
            assert_eq!(
                wire(labyrinth_relay_failure(error)),
                (403, "NotAuthorized", None)
            );
        }
        assert_eq!(
            wire(labyrinth_peer_failure(404, br#"{"error":"EpochNotFound"}"#)),
            (404, "EpochNotFound", None)
        );
        assert_eq!(
            wire(labyrinth_peer_failure(
                404,
                br#"{"error":"ConversationNotFound"}"#
            )),
            (404, "ConversationNotFound", None)
        );
        assert_eq!(
            wire(labyrinth_peer_failure(403, br#"{"error":"NotAuthorized"}"#)),
            (403, "NotAuthorized", None)
        );
        assert_eq!(
            wire(labyrinth_peer_failure(418, b"not json")),
            (400, "InvalidRequest", None)
        );
        assert_eq!(
            wire(labyrinth_relay_failure(FederationError::Database(
                sqlx::Error::PoolClosed
            ))),
            (500, "InternalServerError", None)
        );
    }
}

// `crate::common::http_acceptance` (its protocol-instance fence) is `test-support` only.
#[cfg(all(test, feature = "test-support"))]
mod reenrollment_tests {
    use super::*;
    use crate::chat_protocol::{
        repository::auth::{recheck_existing_business_authority_for_test, AuthRepositoryError},
        test_support::{seed_clean_slate_application_fixture, sign_mutation_json_for_test},
        transcript::decode_and_verify_control_entry,
        validation::ed25519_key_id,
    };
    use ed25519_dalek::SigningKey;

    async fn admit(
        pool: &DbPool,
        device: &GroupDevice,
        key: &SigningKey,
        generation: i64,
    ) -> Result<(), AuthRepositoryError> {
        // Admission alone: a revocation of an unknown device never reaches
        // business preparation here.
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceRevocationBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0000}",
            "actorDid": device.user_did, "actorDeviceId": device.device_id,
            "keyId": device.key_id, "authGeneration": generation,
            "targetDeviceId": Uuid::new_v4(), "targetAuthGeneration": 1,
            "idempotencyKey": Uuid::new_v4(),
            "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        });
        let signed = sign_mutation_json_for_test(&body, key).unwrap();
        let pre_replay = dpop::standard_service_auth_evidence(
            crate::auth::VerifiedServicePrincipal::for_federated_s2s(
                &device.user_did,
                "blue.catbird.chat.revokeDevice",
            ),
            &device.device_id.to_string(),
            CanonicalHttpMethod::parse("POST").unwrap(),
            TrustedRequestInstant::capture().unwrap(),
            None,
        )
        .unwrap();
        auth::authorize_signed_operation_only(
            pool,
            pre_replay,
            decode_canonical_signed_mutation(&serde_json::to_vec(&signed).unwrap()).unwrap(),
        )
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn remote_reenrollment_keeps_historical_proofs_and_rejects_stale_authority() {
        let db = crate::common::fresh_db::fresh_fully_migrated_db("chat_remote_reenroll_").await;
        let pool = db.connect(4).await;
        // Revocation application appends events under the server's protocol
        // instance, which startup seeds in production.
        crate::common::http_acceptance::ensure_fence(&pool).await;
        // This isolated fixture seeds historical group entries directly. Its
        // devices must have remote provenance from insertion, just as they
        // would if staged from their home directory.
        sqlx::query("ALTER TABLE chat.devices ALTER COLUMN device_origin SET DEFAULT 'federated'")
            .execute(&pool)
            .await
            .unwrap();
        let fixture =
            seed_clean_slate_application_fixture(&pool, false, "did:web:remote.example.com", None)
                .await
                .unwrap();
        sqlx::query("ALTER TABLE chat.devices ALTER COLUMN device_origin SET DEFAULT 'local'")
            .execute(&pool)
            .await
            .unwrap();
        // The historical remote sender uses standard service auth without DPoP.
        sqlx::query("UPDATE chat.devices SET dpop_jkt=NULL WHERE user_did=$1 AND device_id=$2")
            .bind(&fixture.sender_did)
            .bind(fixture.sender_device_id)
            .execute(&pool)
            .await
            .unwrap();
        let old_key = SigningKey::from_bytes(&fixture.sender_ed25519_seed);
        let old = GroupDevice {
            user_did: fixture.sender_did.clone(),
            device_id: fixture.sender_device_id,
            key_id: fixture.sender_key_id.clone(),
            auth_generation: 1,
            signing_public_key: old_key.verifying_key().to_bytes().to_vec(),
        };
        let history_sql = "SELECT e.entry_id,e.accepted_payload_bytes,k.signing_public_key \
            FROM chat.entries e JOIN chat.device_keys k \
              ON k.user_did=e.actor_did AND k.device_id=e.actor_device_id AND k.key_id=e.actor_key_id \
            WHERE e.conversation_id=$1 AND e.actor_did=$2 AND e.actor_device_id=$3 ORDER BY e.seq";
        let history: Vec<(Uuid, Vec<u8>, Vec<u8>)> = sqlx::query_as(history_sql)
            .bind(fixture.conversation_id)
            .bind(&old.user_did)
            .bind(old.device_id)
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(!history.is_empty());
        for (_, bytes, key) in &history {
            decode_and_verify_control_entry(bytes, key).unwrap();
        }
        let original: (Vec<u8>, i64, DateTime<Utc>) = sqlx::query_as(
            "SELECT signing_public_key,enrollment_auth_generation,created_at FROM chat.device_keys WHERE key_id=$1",
        ).bind(&old.key_id).fetch_one(&pool).await.unwrap();
        let next_key = SigningKey::from_bytes(&[0x79; 32]);
        let next = GroupDevice {
            key_id: ed25519_key_id(next_key.verifying_key().as_bytes())
                .unwrap()
                .as_str()
                .to_owned(),
            signing_public_key: next_key.verifying_key().to_bytes().to_vec(),
            auth_generation: 2,
            ..old.clone()
        };
        let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let mut tx = pool.begin().await.unwrap();
        stage_devices(&mut tx, std::slice::from_ref(&next), at)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let unchanged: (Vec<u8>, i64, DateTime<Utc>) = sqlx::query_as(
            "SELECT signing_public_key,enrollment_auth_generation,created_at FROM chat.device_keys WHERE key_id=$1",
        ).bind(&old.key_id).fetch_one(&pool).await.unwrap();
        assert_eq!(original, unchanged);
        let retained: Vec<(Uuid, Vec<u8>, Vec<u8>)> = sqlx::query_as(history_sql)
            .bind(fixture.conversation_id)
            .bind(&old.user_did)
            .bind(old.device_id)
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(history, retained);
        for (_, bytes, key) in &retained {
            decode_and_verify_control_entry(bytes, key).unwrap();
        }
        admit(&pool, &next, &next_key, 2).await.unwrap();
        assert!(matches!(
            admit(&pool, &next, &next_key, 1).await,
            Err(AuthRepositoryError::AuthenticationGenerationMismatch)
        ));
        assert!(admit(&pool, &old, &old_key, 1).await.is_err());
        assert!(admit(&pool, &old, &old_key, 2).await.is_err());
        for rejected in [
            old.clone(),
            GroupDevice {
                auth_generation: 3,
                ..old.clone()
            },
        ] {
            let mut tx = pool.begin().await.unwrap();
            assert!(stage_devices(&mut tx, &[rejected], at).await.is_err());
            // Rejection precedes mutable writes, even if a caller commits.
            tx.commit().await.unwrap();
        }
        let mut tx = pool.begin().await.unwrap();
        let guard = recheck_existing_business_authority_for_test(
            &mut tx,
            &next.user_did,
            next.device_id,
            at,
        )
        .await
        .unwrap();
        assert_eq!(guard.stored_key_id(), Some(next.key_id.as_str()));
        assert_eq!(guard.stored_auth_generation(), Some(2));
        tx.rollback().await.unwrap();
        for sql in [
            "UPDATE chat.device_keys SET enrollment_auth_generation=2 WHERE key_id=$1",
            "DELETE FROM chat.device_keys WHERE key_id=$1",
        ] {
            let mut tx = pool.begin().await.unwrap();
            let error = sqlx::query(sql)
                .bind(&old.key_id)
                .execute(&mut *tx)
                .await
                .unwrap_err();
            assert_eq!(
                error.as_database_error().unwrap().code().as_deref(),
                Some("23514")
            );
            tx.rollback().await.unwrap();
        }
        // A remote device publishes KeyPackages only at its home: the fixture's
        // local generation-1 recovery package cannot stay live here once the
        // device's authority moved to generation 2 (revocation's G6 fanout
        // requires every live package at the revoked generation).
        sqlx::query(
            "UPDATE chat.key_packages SET status='expired',terminal_at=not_after \
              WHERE owner_did=$1 AND owner_device_id=$2 AND owner_auth_generation<2 \
                AND status='available'",
        )
        .bind(&next.user_did)
        .bind(next.device_id)
        .execute(&pool)
        .await
        .unwrap();
        // Execute a real self-revocation through admission, G6 preparation,
        // savepoint application, receipt completion and the deferred DB guards.
        let revocation_id = Uuid::new_v4();
        let revoke = sign_mutation_json_for_test(
            &json!({
                "$type": "blue.catbird.chat.defs#deviceRevocationBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0000}",
                "actorDid": next.user_did, "actorDeviceId": next.device_id,
                "keyId": next.key_id, "authGeneration": 2,
                "targetDeviceId": next.device_id, "targetAuthGeneration": 2,
                "idempotencyKey": revocation_id,
                "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }),
            &next_key,
        )
        .unwrap();
        let evidence = dpop::standard_service_auth_evidence(
            crate::auth::VerifiedServicePrincipal::for_federated_s2s(
                &next.user_did,
                "blue.catbird.chat.revokeDevice",
            ),
            &next.device_id.to_string(),
            CanonicalHttpMethod::parse("POST").unwrap(),
            TrustedRequestInstant::capture().unwrap(),
            None,
        )
        .unwrap();
        let admission = auth::authorize_signed_operation_only(
            &pool,
            evidence,
            decode_canonical_signed_mutation(&serde_json::to_vec(&revoke).unwrap()).unwrap(),
        )
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let operation =
            crate::chat_protocol::repository::prelude::prepare_signed_operation(&mut tx, admission)
                .await
                .unwrap();
        use crate::chat_protocol::repository::revocation::{
            prepare_device_revocation, DeviceRevocationTransactionOutcome,
        };
        let DeviceRevocationTransactionOutcome::First(mut first) =
            prepare_device_revocation(&mut tx, operation).await.unwrap()
        else {
            panic!("a fresh revocation cannot be a replay")
        };
        let application = first.prepare_application(&mut tx).await.unwrap();
        let seal = application.apply().await.unwrap();
        let applied = first.finish(seal).unwrap();
        applied.complete(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
        let key_states: Vec<(String, Option<Uuid>)> = sqlx::query_as(
            "SELECT key_id,revocation_id FROM chat.device_keys WHERE user_did=$1 AND device_id=$2 ORDER BY enrollment_auth_generation",
        ).bind(&next.user_did).bind(next.device_id).fetch_all(&pool).await.unwrap();
        assert_eq!(
            key_states,
            vec![
                (old.key_id.clone(), None),
                (next.key_id.clone(), Some(revocation_id))
            ]
        );
        assert!(matches!(
            admit(&pool, &next, &next_key, 2).await,
            Err(AuthRepositoryError::DeviceRevoked)
        ));
        let mut tx = pool.begin().await.unwrap();
        let resurrection = GroupDevice {
            auth_generation: 3,
            ..next.clone()
        };
        assert!(stage_devices(&mut tx, &[resurrection], at).await.is_err());
        tx.commit().await.unwrap();
        let retained_after_revocation: Vec<(Uuid, Vec<u8>, Vec<u8>)> = sqlx::query_as(history_sql)
            .bind(fixture.conversation_id)
            .bind(&old.user_did)
            .bind(old.device_id)
            .fetch_all(&pool)
            .await
            .unwrap();
        // Device revocation may append a server entry, but every original
        // signed control and its immutable key remain byte-identical.
        for prior in &history {
            assert!(retained_after_revocation.contains(prior));
            decode_and_verify_control_entry(&prior.1, &prior.2).unwrap();
        }
        // A same-key 1→2 rebind retains the original immutable activation.
        let same_key = SigningKey::from_bytes(&[0x7a; 32]);
        let mut same = GroupDevice {
            user_did: "did:web:same-key.example.com".into(),
            device_id: Uuid::new_v4(),
            key_id: ed25519_key_id(same_key.verifying_key().as_bytes())
                .unwrap()
                .as_str()
                .to_owned(),
            signing_public_key: same_key.verifying_key().to_bytes().to_vec(),
            auth_generation: 1,
        };
        for generation in [1, 2, 7] {
            same.auth_generation = generation;
            let mut tx = pool.begin().await.unwrap();
            stage_devices(&mut tx, std::slice::from_ref(&same), at)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            admit(&pool, &same, &same_key, generation).await.unwrap();
        }
        let activations: Vec<i64> = sqlx::query_scalar(
            "SELECT enrollment_auth_generation FROM chat.device_keys WHERE user_did=$1 AND device_id=$2",
        ).bind(&same.user_did).bind(same.device_id).fetch_all(&pool).await.unwrap();
        assert_eq!(activations, vec![1]);
        assert!(matches!(
            admit(&pool, &same, &same_key, 2).await,
            Err(AuthRepositoryError::AuthenticationGenerationMismatch)
        ));
        pool.close().await;
    }

    #[tokio::test]
    async fn package_export_cannot_steal_a_lease_after_a_stale_candidate_snapshot() {
        let db = crate::common::fresh_db::fresh_fully_migrated_db("chat_remote_export_").await;
        let pool = db.connect(3).await;
        let fixture =
            seed_clean_slate_application_fixture(&pool, false, "did:web:remote.example.com", None)
                .await
                .unwrap();
        let reference: Vec<u8> = sqlx::query_scalar(
            "SELECT key_package_ref FROM chat.key_packages ORDER BY key_package_ref LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let now = Utc::now();
        let expires_at = now + chrono::Duration::minutes(5);
        let first_request = Uuid::new_v4();
        let other_request = Uuid::new_v4();
        let sequencer = "did:web:sequencer.example.com";
        let mut first = pool.begin().await.unwrap();
        sqlx::query(
            "SELECT key_package_ref FROM chat.key_packages WHERE key_package_ref=$1 FOR UPDATE",
        )
        .bind(&reference)
        .fetch_one(&mut *first)
        .await
        .unwrap();
        sqlx::query(CLAIM_GROUP_PACKAGE_EXPORT_SQL)
            .bind(&reference)
            .bind(fixture.conversation_id)
            .bind(first_request)
            .bind(sequencer)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *first)
            .await
            .unwrap();
        let mut second = pool.begin().await.unwrap();
        let stale: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.group_key_package_exports WHERE key_package_ref=$1)",
        )
        .bind(&reference)
        .fetch_one(&mut *second)
        .await
        .unwrap();
        assert!(
            !stale,
            "the competing candidate snapshot precedes the first export commit"
        );
        first.commit().await.unwrap();
        sqlx::query(
            "SELECT key_package_ref FROM chat.key_packages WHERE key_package_ref=$1 FOR UPDATE",
        )
        .bind(&reference)
        .fetch_one(&mut *second)
        .await
        .unwrap();
        let lost = sqlx::query(CLAIM_GROUP_PACKAGE_EXPORT_SQL)
            .bind(&reference)
            .bind(fixture.conversation_id)
            .bind(other_request)
            .bind(sequencer)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *second)
            .await
            .unwrap();
        assert_eq!(lost.rows_affected(), 0);
        let retry = sqlx::query(CLAIM_GROUP_PACKAGE_EXPORT_SQL)
            .bind(&reference)
            .bind(fixture.conversation_id)
            .bind(first_request)
            .bind(sequencer)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *second)
            .await
            .unwrap();
        assert_eq!(retry.rows_affected(), 1);
        let reclaimed = sqlx::query(CLAIM_GROUP_PACKAGE_EXPORT_SQL)
            .bind(&reference)
            .bind(fixture.conversation_id)
            .bind(other_request)
            .bind(sequencer)
            .bind(expires_at + chrono::Duration::minutes(6))
            .bind(expires_at + chrono::Duration::minutes(1))
            .execute(&mut *second)
            .await
            .unwrap();
        assert_eq!(reclaimed.rows_affected(), 1);
        second.commit().await.unwrap();
        pool.close().await;
    }
}

#[cfg(all(test, feature = "compat-servers"))]
#[path = "group_membership_c2_unit_tests.rs"]
mod c2_unit_tests;
