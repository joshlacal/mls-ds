use axum::{extract::Query, extract::State, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::json;
use tracing::warn;

use crate::{
    auth::{enforce_standard, AuthUser},
    federation::{peer_policy, FederationError},
    identity::canonical_did,
    storage::DbPool,
};

const LIST_NSID: &str = "blue.catbird.mlsDS.getFederationPeers";
const UPSERT_NSID: &str = "blue.catbird.mlsDS.upsertFederationPeer";
const DELETE_NSID: &str = "blue.catbird.mlsDS.deleteFederationPeer";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListPeersParams {
    pub status: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertPeerInput {
    pub ds_did: String,
    pub status: String,
    pub max_requests_per_minute: Option<u32>,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletePeerInput {
    pub ds_did: String,
}

pub async fn get_federation_peers(
    State(pool): State<DbPool>,
    auth_user: AuthUser,
    Query(params): Query<ListPeersParams>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    enforce_standard(&auth_user.claims, LIST_NSID).map_err(|_| StatusCode::UNAUTHORIZED)?;
    require_federation_admin(&auth_user)?;

    let status_filter = match params.status.as_deref() {
        Some(raw) => Some(
            raw.parse::<peer_policy::PeerStatus>()
                .map_err(|_| StatusCode::BAD_REQUEST)?,
        ),
        None => None,
    };
    let records =
        peer_policy::list_peer_policies(&pool, status_filter, params.limit.unwrap_or(100))
            .await
            .map_err(map_federation_error)?;

    Ok(Json(json!({
        "peers": records.into_iter().map(|record| {
            json!({
                "dsDid": record.ds_did,
                "status": record.status,
                "trustScore": record.trust_score,
                "maxRequestsPerMinute": record.max_requests_per_minute,
                "note": record.note,
                "invalidTokenCount": record.invalid_token_count,
                "rejectedRequestCount": record.rejected_request_count,
                "successfulRequestCount": record.successful_request_count,
                "lastSeenAt": record.last_seen_at,
                "createdAt": record.created_at,
                "updatedAt": record.updated_at,
            })
        }).collect::<Vec<_>>()
    })))
}

pub async fn upsert_federation_peer(
    State(pool): State<DbPool>,
    auth_user: AuthUser,
    Json(input): Json<UpsertPeerInput>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    enforce_standard(&auth_user.claims, UPSERT_NSID).map_err(|_| StatusCode::UNAUTHORIZED)?;
    require_federation_admin(&auth_user)?;

    let status = input
        .status
        .parse::<peer_policy::PeerStatus>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let record = peer_policy::upsert_peer_policy(
        &pool,
        auth_user.issuer_did(),
        &input.ds_did,
        status,
        input.max_requests_per_minute,
        input.note.as_deref(),
    )
    .await
    .map_err(map_federation_error)?;

    Ok(Json(json!({
        "updated": true,
        "peer": {
            "dsDid": record.ds_did,
            "status": record.status,
            "trustScore": record.trust_score,
            "maxRequestsPerMinute": record.max_requests_per_minute,
            "note": record.note,
            "invalidTokenCount": record.invalid_token_count,
            "rejectedRequestCount": record.rejected_request_count,
            "successfulRequestCount": record.successful_request_count,
            "lastSeenAt": record.last_seen_at,
            "createdAt": record.created_at,
            "updatedAt": record.updated_at,
        }
    })))
}

pub async fn delete_federation_peer(
    State(pool): State<DbPool>,
    auth_user: AuthUser,
    Json(input): Json<DeletePeerInput>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    enforce_standard(&auth_user.claims, DELETE_NSID).map_err(|_| StatusCode::UNAUTHORIZED)?;
    require_federation_admin(&auth_user)?;

    let deleted = peer_policy::delete_peer_policy(&pool, auth_user.issuer_did(), &input.ds_did)
        .await
        .map_err(map_federation_error)?;
    if !deleted {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok(Json(json!({
        "deleted": true,
        "dsDid": canonical_did(&input.ds_did),
    })))
}

fn parse_admin_dids() -> Vec<String> {
    std::env::var("FEDERATION_ADMIN_DIDS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(|entry| canonical_did(entry).to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

pub(crate) fn require_federation_admin(auth_user: &AuthUser) -> Result<(), StatusCode> {
    if auth_user.is_delegated_gateway() {
        warn!(
            issuer = %auth_user.issuer_did(),
            delegated_subject = %canonical_did(&auth_user.did),
            "Rejected delegated gateway credential on federation admin endpoint"
        );
        return Err(StatusCode::FORBIDDEN);
    }
    let allowed = parse_admin_dids();
    let requester = auth_user.issuer_did();
    if allowed.iter().any(|did| did == requester) {
        return Ok(());
    }
    warn!(
        requester = %requester,
        "Rejected federation admin request from non-admin DID"
    );
    Err(StatusCode::FORBIDDEN)
}

fn map_federation_error(error: FederationError) -> StatusCode {
    error.status_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AtProtoClaims;

    fn sample_claims(iss: &str, sub: Option<&str>) -> AtProtoClaims {
        AtProtoClaims {
            iss: iss.to_owned(),
            aud: "did:web:chat.catbird.blue".to_owned(),
            exp: 1_900_000_060,
            iat: Some(1_900_000_000),
            sub: sub.map(str::to_owned),
            lxm: Some(LIST_NSID.to_owned()),
            jti: Some("jti-1".to_owned()),
        }
    }

    #[test]
    fn require_federation_admin_rejects_delegated_gateway_subject_substitution() {
        let admin_did = "did:plc:admin0000000000000000000";
        let gateway_did = "did:web:api.catbird.blue";
        std::env::set_var("FEDERATION_ADMIN_DIDS", admin_did);

        // Delegated gateway credential substituting admin DID in `sub` (`AuthUser.did`) MUST fail.
        let delegated = AuthUser {
            did: admin_did.to_owned(),
            claims: sample_claims(gateway_did, Some(admin_did)),
        };
        assert_eq!(
            require_federation_admin(&delegated),
            Err(StatusCode::FORBIDDEN)
        );

        // Direct non-delegated admin credential (`iss == did`, no cross-subject `sub`) succeeds.
        let direct_admin = AuthUser {
            did: admin_did.to_owned(),
            claims: sample_claims(admin_did, None),
        };
        assert_eq!(require_federation_admin(&direct_admin), Ok(()));

        let direct_admin_self_sub = AuthUser {
            did: admin_did.to_owned(),
            claims: sample_claims(admin_did, Some(admin_did)),
        };
        assert_eq!(require_federation_admin(&direct_admin_self_sub), Ok(()));
    }
}
