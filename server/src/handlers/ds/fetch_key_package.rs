use axum::{extract::State, Json};
use base64::Engine;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use std::{future::Future, sync::Arc};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::{
    auth::AuthUser, crypto::redact_for_log, federation::FederationError, identity::canonical_did,
    storage::DbPool,
};

const NSID: &str = "blue.catbird.mlsDS.fetchKeyPackage";

struct PackageFetch<'a> {
    conversation_id: Uuid,
    recipient_did: &'a str,
    requester_ds: &'a str,
    local_ds: &'a str,
}

impl PackageFetch<'_> {
    /// Hold the routing row and the current memberships that authorize this
    /// fetch through commit. Read membership in a fresh statement after any
    /// concurrent sequencer transfer or conversation update releases the head.
    async fn lock_authority(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(), FederationError> {
        let (is_remote, sequencer_ds) = sqlx::query_as::<_, (bool, Option<String>)>(
            "SELECT is_remote, sequencer_ds FROM chat.conversations WHERE conversation_id=$1 FOR SHARE",
        )
        .bind(self.conversation_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| FederationError::ConversationNotFound { convo_id: self.conversation_id.to_string() })?;

        // A positive witness for each predicate is enough. The locks on these
        // participant rows conflict with removal and home reassignment.
        let (recipient_is_member, caller_is_member_ds) = sqlx::query_as::<_, (bool, bool)>(
            "SELECT EXISTS(SELECT 1 FROM chat.participants
                           WHERE conversation_id=$1 AND current_membership AND user_did=$2
                           FOR SHARE),
                    EXISTS(SELECT 1 FROM chat.participants
                           WHERE conversation_id=$1 AND current_membership AND COALESCE(ds_did,$3)=$4
                           FOR SHARE)",
        )
        .bind(self.conversation_id)
        .bind(self.recipient_did)
        .bind(self.local_ds)
        .bind(self.requester_ds)
        .fetch_one(&mut **tx)
        .await?;
        if !recipient_is_member {
            return Err(FederationError::RecipientNotFound {
                did: self.recipient_did.to_owned(),
            });
        }
        let sequencer = if is_remote {
            sequencer_ds.as_deref().unwrap_or(self.local_ds)
        } else {
            self.local_ds
        };
        if self.requester_ds != canonical_did(sequencer) && !caller_is_member_ds {
            return Err(FederationError::AuthFailed {
                reason: "requesting delivery service is not authorized for this conversation"
                    .to_string(),
            });
        }
        Ok(())
    }
}

async fn claim_current_authorized_key_package_with<Resolve, ResolveFuture>(
    pool: &DbPool,
    fetch: &PackageFetch<'_>,
    resolve_authoritative_keys: Resolve,
) -> Result<Option<(Vec<u8>, String)>, FederationError>
where
    Resolve: FnOnce() -> ResolveFuture,
    ResolveFuture: Future<Output = Result<Vec<Vec<u8>>, crate::federation::FederationError>>,
{
    let authoritative_keys = resolve_authoritative_keys().await.map_err(|error| {
        warn!(
            recipient = %redact_for_log(fetch.recipient_did),
            retryable = error.is_retryable(),
            reason = error.reason_code(),
            "Authoritative device resolution failed for federated KeyPackage fetch"
        );
        match error {
            // This DS's own store, or an authority that could not answer now,
            // decided nothing: its own 5xx keeps the requesting DS retrying.
            FederationError::Database(_) | FederationError::Storage(_) => error,
            error if error.is_retryable() => error,
            _ => FederationError::AuthFailed {
                reason: "recipient device authority is unavailable".to_string(),
            },
        }
    })?;
    if authoritative_keys.is_empty() {
        return Err(FederationError::AuthFailed {
            reason: "recipient has no authoritative MLS device".to_string(),
        });
    }

    let claim_failed = |_| FederationError::ConfigError {
        reason: "authorized KeyPackage claim failed".to_string(),
    };
    let mut tx = pool.begin().await.map_err(claim_failed)?;
    use crate::chat_protocol::repository::key_packages::{
        lock_federated_package_owner, reserve_for_locked_owner,
    };

    let owner = lock_federated_package_owner(&mut tx, fetch.recipient_did, &authoritative_keys)
        .await
        .map_err(claim_failed)?;
    fetch.lock_authority(&mut tx).await?;
    let reserved = reserve_for_locked_owner(
        &mut tx,
        &owner,
        fetch.requester_ds,
        crate::sim_hooks::current_utc(),
        crate::sim_hooks::current_utc,
    )
    .await
    .map_err(claim_failed)?;
    let Some((bytes, sha256)) = reserved else {
        return Ok(None);
    };
    tx.commit().await.map_err(claim_failed)?;
    Ok(Some((bytes, hex::encode(sha256))))
}

/// GET /xrpc/blue.catbird.mlsDS.fetchKeyPackage
///
/// Return and reserve a key package for a local user, requested by an authorized remote DS.
#[tracing::instrument(skip(pool, resolver, auth_user, query))]
pub async fn fetch_key_package(
    State(pool): State<DbPool>,
    State(resolver): State<Arc<crate::federation::DsResolver>>,
    auth_user: AuthUser,
    axum::extract::Query(query): axum::extract::Query<FetchKeyPackageParams>,
) -> Result<Json<serde_json::Value>, FederationError> {
    let security =
        super::deliver_message::enforce_ds_request_security(&pool, &auth_user, NSID, None).await?;
    let requester_ds = security.requester_ds.clone();

    let recipient_did = &query.recipient_did;
    let convo_id = &query.convo_id;
    let self_did = crate::identity::service_did_base();

    let result: Result<Json<serde_json::Value>, FederationError> = async {
        let convo_uuid =
            uuid::Uuid::parse_str(convo_id).map_err(|_| FederationError::ConversationNotFound {
                convo_id: convo_id.to_string(),
            })?;

        let fetch = PackageFetch {
            conversation_id: convo_uuid,
            recipient_did,
            requester_ds: &requester_ds,
            local_ds: &self_did,
        };
        // Reject unrelated peers before consulting the recipient's external
        // device authority. Release these locks for the network request.
        let mut preflight = pool.begin().await?;
        fetch.lock_authority(&mut preflight).await?;
        preflight.commit().await?;

        match claim_current_authorized_key_package_with(&pool, &fetch, || {
            resolver.resolve_authorized_device_keys(recipient_did)
        })
        .await?
        {
            Some((key_package_data, key_package_hash)) => {
                crate::metrics::record_key_package_claim("claimed");
                debug!(
                    recipient = %redact_for_log(recipient_did),
                    key_package_hash = %redact_for_log(&key_package_hash),
                    requester = %redact_for_log(&requester_ds),
                    convo = %redact_for_log(convo_id),
                    "Key package reserved for federation"
                );

                let encoded = base64::engine::general_purpose::STANDARD.encode(&key_package_data);

                Ok(Json(json!({
                    "keyPackage": encoded,
                    "keyPackageHash": key_package_hash
                })))
            }
            None => {
                crate::metrics::record_key_package_claim("no_match");
                crate::metrics::record_key_package_exhaustion();
                warn!(
                    recipient = %redact_for_log(recipient_did),
                    "No available key packages for federation request"
                );
                Err(FederationError::NoKeyPackagesAvailable {
                    did: recipient_did.clone(),
                })
            }
        }
    }
    .await;

    super::deliver_message::record_ds_outcome(&pool, &requester_ds, &result).await;
    result
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchKeyPackageParams {
    pub recipient_did: String,
    pub convo_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_fetch(recipient_did: &str) -> PackageFetch<'_> {
        PackageFetch {
            conversation_id: Uuid::new_v4(),
            recipient_did,
            requester_ds: "did:web:requester.example.com",
            local_ds: "did:web:local.example.com",
        }
    }

    #[tokio::test]
    async fn federated_key_package_authority_is_rechecked_after_resolution_and_locked_to_commit() {
        let db = crate::common::fresh_db::fresh_fully_migrated_db("chat_kpfetch_").await;
        let pool = db.connect(4).await;
        use crate::chat_protocol::test_support::{
            seed_clean_slate_application_fixture,
            seed_clean_slate_remove_zero_leaf_member_for_test,
            seed_clean_slate_zero_leaf_member_at_home,
        };
        let local_ds = "did:web:local.example.com";
        let peer_ds = "did:web:requester.example.com";
        let peer_member = "did:web:reservation-member.routing.example.com";
        let conversation = seed_clean_slate_application_fixture(&pool, false, local_ds, None)
            .await
            .expect("published group");
        seed_clean_slate_zero_leaf_member_at_home(
            &pool,
            conversation.conversation_id,
            &conversation.sender_did,
            peer_member,
            Some(peer_ds),
        )
        .await
        .expect("add a member at the requesting peer");
        let fetch = PackageFetch {
            conversation_id: conversation.conversation_id,
            recipient_did: &conversation.recipient_did,
            requester_ds: peer_ds,
            local_ds,
        };
        let mut preflight = pool.begin().await.unwrap();
        fetch
            .lock_authority(&mut preflight)
            .await
            .expect("current peer is eligible");
        // Each authorization witness must remain locked until commit, including
        // the recipient row when its home differs from the requesting peer.
        for participant in [peer_member, conversation.recipient_did.as_str()] {
            let error = sqlx::query("SELECT participant_period_id FROM chat.participants WHERE conversation_id=$1 AND user_did=$2 AND current_membership FOR UPDATE NOWAIT")
                .bind(fetch.conversation_id).bind(participant).fetch_one(&pool).await.unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("55P03")
            );
        }
        let error = sqlx::query("SELECT conversation_id FROM chat.conversations WHERE conversation_id=$1 FOR UPDATE NOWAIT")
            .bind(fetch.conversation_id).fetch_one(&pool).await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55P03")
        );
        preflight.commit().await.unwrap();

        let result = claim_current_authorized_key_package_with(&pool, &fetch, || async {
            seed_clean_slate_remove_zero_leaf_member_for_test(
                &pool,
                fetch.conversation_id,
                &conversation.sender_did,
                peer_member,
            )
            .await
            .expect("remove the peer member before reservation");
            Ok(vec![ed25519_dalek::SigningKey::from_bytes(
                &conversation.recipient_ed25519_seed,
            )
            .verifying_key()
            .to_bytes()
            .to_vec()])
        })
        .await;
        assert!(matches!(result, Err(FederationError::AuthFailed { .. })));
    }

    #[tokio::test]
    async fn incomplete_authority_returns_auth_failed_without_touching_pool() {
        let pool = DbPool::connect_lazy("postgres://127.0.0.1:5432/unused").expect("lazy pool");
        let result = claim_current_authorized_key_package_with(
            &pool,
            &test_fetch("did:plc:w2incomplete"),
            || async {
                Err(FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: crate::federation::ResolutionFailureKind::InvalidPayload(
                        "pagination incomplete".to_string(),
                    ),
                })
            },
        )
        .await;
        assert!(matches!(result, Err(FederationError::AuthFailed { .. })));
    }

    #[tokio::test]
    async fn empty_authority_returns_auth_failed_without_touching_pool() {
        let pool = DbPool::connect_lazy("postgres://127.0.0.1:5432/unused").expect("lazy pool");
        let result = claim_current_authorized_key_package_with(
            &pool,
            &test_fetch("did:plc:w2empty"),
            || async { Ok(Vec::new()) },
        )
        .await;
        assert!(matches!(result, Err(FederationError::AuthFailed { .. })));
    }

    /// A device authority that could not answer now, or this DS's own store,
    /// decided nothing: the requesting DS gets this DS's retryable 5xx (its
    /// own status: 502 for an authority page that answered 5xx, 503 for a
    /// 503 relayed as such, 500 for the store), never the definitive 401, and
    /// nothing is claimed.
    #[tokio::test]
    async fn an_authority_that_cannot_answer_now_is_a_retryable_5xx() {
        use axum::http::StatusCode;
        let pool = DbPool::connect_lazy("postgres://127.0.0.1:5432/unused").expect("lazy pool");
        for (error, status) in [
            (
                FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: crate::federation::ResolutionFailureKind::HttpStatus {
                        status: 503,
                        message: "PDS device-record page returned status 503".to_string(),
                    },
                },
                StatusCode::BAD_GATEWAY,
            ),
            (
                FederationError::RemoteError {
                    status: 503,
                    body: String::new(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                FederationError::Database(sqlx::Error::PoolTimedOut),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let failed = claim_current_authorized_key_package_with(
                &pool,
                &test_fetch("did:plc:w2transient"),
                move || async move { Err(error) },
            )
            .await
            .expect_err("nothing is claimed");
            assert_eq!(failed.status_code(), status, "{failed}");
        }
    }
}
