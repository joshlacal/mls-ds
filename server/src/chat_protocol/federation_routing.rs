// Clean-chat federation routing intent and participant DS resolution.
//
// This module resolves participant routing intent after signed operation admission
// but strictly BEFORE opening business database transactions or taking row locks.
// Resolved intent carries immutable routing classifications into the persistence
// plan and rechecks exact manifest bindings under lock.
//
// Routing convention:
// - Local DS: participant `ds_did` is NULL (`None`).
// - Remote DS: participant `ds_did` is the canonical base DID string (`Some(ds_did)`).
// - Remote conversation: `is_remote` is true, `sequencer_ds` is non-NULL.
// - Local conversation: `is_remote` is false, `sequencer_ds` is NULL (`None`), `sequencer_term` is 0.

use sqlx::PgPool;
use std::collections::BTreeMap;
use thiserror::Error;

use crate::federation::peer_policy;
use crate::federation::resolver::DsResolver;

#[derive(Debug, Error)]
pub enum FederationRoutingError {
    #[error("participant DS resolution failed for DID '{did}': {source}")]
    ResolutionFailed {
        did: String,
        source: crate::federation::FederationError,
    },

    /// Outbound peer policy refused the participant's DS (`AuthFailed`), or
    /// this DS's policy store failed (`Database`).
    #[error("participant DS '{ds_did}' for DID '{did}' is not trusted: {source}")]
    UntrustedPeer {
        did: String,
        ds_did: String,
        source: crate::federation::FederationError,
    },

    #[error(
        "routing drift detected under lock: expected participants {expected:?}, got {actual:?}"
    )]
    DriftDetected {
        expected: Vec<String>,
        actual: Vec<String>,
    },
}

/// Immutable conversation routing intent prepared prior to transaction start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationRoutingIntent {
    pub is_remote: bool,
    pub sequencer_ds: Option<String>,
    pub sequencer_term: i64,
    /// Mapping: participant bare DID -> Option<canonical remote DS DID> (None = local DS / NULL).
    pub participant_routes: BTreeMap<String, Option<String>>,
}

impl ConversationRoutingIntent {
    pub fn local_creation(participant_routes: BTreeMap<String, Option<String>>) -> Self {
        Self {
            is_remote: false,
            sequencer_ds: None,
            sequencer_term: 0,
            participant_routes,
        }
    }

    /// Recheck that the manifest participant set under lock strictly matches the pre-resolved intent.
    pub fn recheck_manifest_dids(
        &self,
        manifest_dids: &[String],
    ) -> Result<(), FederationRoutingError> {
        let manifest_set: BTreeMap<String, ()> =
            manifest_dids.iter().map(|d| (d.clone(), ())).collect();
        let intent_set: BTreeMap<String, ()> = self
            .participant_routes
            .keys()
            .map(|d| (d.clone(), ()))
            .collect();

        if manifest_set.len() != intent_set.len() || manifest_set != intent_set {
            return Err(FederationRoutingError::DriftDetected {
                expected: intent_set.into_keys().collect(),
                actual: manifest_set.into_keys().collect(),
            });
        }
        Ok(())
    }
}

/// Immutable participant routing intent for transition additions (e.g. policy addMembers).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ParticipantRoutingIntent {
    /// Mapping: participant bare DID -> Option<canonical remote DS DID> (None = local DS / NULL).
    pub participant_routes: BTreeMap<String, Option<String>>,
}

impl ParticipantRoutingIntent {
    pub fn new(participant_routes: BTreeMap<String, Option<String>>) -> Self {
        Self { participant_routes }
    }

    /// Recheck that the added participant set under lock strictly matches the pre-resolved intent.
    pub fn recheck_added_dids(&self, added_dids: &[String]) -> Result<(), FederationRoutingError> {
        let added_set: BTreeMap<String, ()> = added_dids.iter().map(|d| (d.clone(), ())).collect();
        let intent_set: BTreeMap<String, ()> = self
            .participant_routes
            .keys()
            .map(|d| (d.clone(), ()))
            .collect();

        if added_set.len() != intent_set.len() || added_set != intent_set {
            return Err(FederationRoutingError::DriftDetected {
                expected: intent_set.into_keys().collect(),
                actual: added_set.into_keys().collect(),
            });
        }
        Ok(())
    }
}

/// Trust/freshness profile for participant route resolution.
pub(super) enum RoutingResolution {
    Cached,
    Authoritative,
}

/// How a closed federation gate classifies one participant, from this home's
/// durable state only (no outbound resolution).
#[derive(Debug, PartialEq, Eq)]
enum ClosedGateParticipant {
    /// A `did_ds_mappings` row (fresh or expired) names another DS.
    KnownRemote,
    /// A non-revoked, active device this home enrolled for the account
    /// (federated shadow rows excluded). Routed local without resolution.
    LocallyRegistered,
    /// No local device, but an unexpired mapping to this DS: may still be
    /// authoritatively refreshed as before.
    FreshSelfMapping,
    /// Nothing here says the participant lives on this DS.
    Unknown,
}

/// `did` has a device this home enrolled and has not revoked. The predicate is
/// the one enrollment, device approval and dormancy use for "local device"
/// (`repository/auth.rs` `enrollment_requires_pending_hold`,
/// `labyrinth/repo/directory.rs`, `expiry_sweep.rs`): `chat.devices` also
/// holds `federated-group-device` shadow rows for remote members, which never
/// count. `pending_approval` devices do not count either.
async fn has_active_local_device(pool: &PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM chat.devices \
              WHERE user_did = $1 AND status = 'active' AND revoked_at IS NULL \
                AND NOT (dpop_jkt IS NULL AND device_name = 'federated-group-device') \
         )",
    )
    .bind(crate::identity::canonical_did(did))
    .fetch_one(pool)
    .await
}

async fn classify_closed_gate_participant(
    pool: &PgPool,
    resolver: &DsResolver,
    did: &str,
) -> Result<ClosedGateParticipant, crate::federation::FederationError> {
    // Any mapping to another DS, however stale, is remote knowledge. It wins
    // over a local device so a closed gate never reroutes a known-remote
    // participant to this home.
    let mapped: Option<String> =
        sqlx::query_scalar("SELECT ds_did FROM did_ds_mappings WHERE actor_did = $1")
            .bind(crate::identity::canonical_did(did))
            .fetch_optional(pool)
            .await?;
    if matches!(&mapped, Some(ds_did) if !resolver.is_self(ds_did)) {
        return Ok(ClosedGateParticipant::KnownRemote);
    }
    if has_active_local_device(pool, did).await? {
        return Ok(ClosedGateParticipant::LocallyRegistered);
    }
    let cached = resolver.get_cached(did).await?;
    if matches!(cached, Some(endpoint) if resolver.is_self(&endpoint.did)) {
        return Ok(ClosedGateParticipant::FreshSelfMapping);
    }
    Ok(ClosedGateParticipant::Unknown)
}

async fn resolve_participant_routing_with<'a, I>(
    pool: &PgPool,
    resolver: Option<&DsResolver>,
    dids: I,
    resolution: RoutingResolution,
) -> Result<BTreeMap<String, Option<String>>, FederationRoutingError>
where
    I: IntoIterator<Item = &'a String> + Clone,
{
    // The gate is read once per resolution and injected so the closed-gate
    // rules are testable without the process-global mode override.
    let gate = match resolution {
        RoutingResolution::Authoritative => peer_policy::ensure_federation_open(),
        RoutingResolution::Cached => Ok(()),
    };
    resolve_participant_routing_gated(pool, resolver, dids, resolution, gate).await
}

pub(super) async fn resolve_participant_routing_gated<'a, I>(
    pool: &PgPool,
    resolver: Option<&DsResolver>,
    dids: I,
    resolution: RoutingResolution,
    gate: Result<(), crate::federation::FederationError>,
) -> Result<BTreeMap<String, Option<String>>, FederationRoutingError>
where
    I: IntoIterator<Item = &'a String> + Clone,
{
    let mut routes = BTreeMap::new();
    let Some(resolver) = resolver else {
        for did in dids {
            routes.insert(did.clone(), None);
        }
        return Ok(routes);
    };

    let self_did = resolver.self_did();
    // A closed federation gate must reject a known-remote (or not-yet-known)
    // participant before live declaration resolution can leave this home.
    // A participant this home has enrolled a device for is local by durable
    // state and routes local with no lookup (expired mapping TTLs cannot
    // strand them). Fresh self mappings may still be authoritatively refreshed.
    // A participant nothing here places on this DS cannot become routable by
    // retrying while the gate stays closed, so that refusal is not retryable.
    let mut locally_registered = std::collections::BTreeSet::new();
    if matches!(resolution, RoutingResolution::Authoritative) {
        if let Err(gate_error) = gate {
            for did in dids.clone() {
                let class = classify_closed_gate_participant(pool, resolver, did)
                    .await
                    .map_err(|source| FederationRoutingError::ResolutionFailed {
                        did: did.clone(),
                        source,
                    })?;
                match class {
                    ClosedGateParticipant::LocallyRegistered => {
                        locally_registered.insert(did.clone());
                    }
                    ClosedGateParticipant::FreshSelfMapping => {}
                    ClosedGateParticipant::KnownRemote => {
                        return Err(FederationRoutingError::ResolutionFailed {
                            did: did.clone(),
                            source: gate_error,
                        });
                    }
                    ClosedGateParticipant::Unknown => {
                        return Err(FederationRoutingError::ResolutionFailed {
                            did: did.clone(),
                            source: crate::federation::FederationError::ResolutionFailed {
                                did: did.clone(),
                                kind: crate::federation::ResolutionFailureKind::Permanent(
                                    "federation is closed and the participant has no \
                                     device registered on this DS"
                                        .to_string(),
                                ),
                            },
                        });
                    }
                }
            }
        }
    }

    for did in dids {
        if locally_registered.contains(did) {
            routes.insert(did.clone(), None);
            continue;
        }
        let resolved = match resolution {
            RoutingResolution::Cached => resolver.resolve(did).await,
            RoutingResolution::Authoritative => resolver.resolve_authoritative_ds(did).await,
        };
        let endpoint = resolved.map_err(|source| FederationRoutingError::ResolutionFailed {
            did: did.clone(),
            source,
        })?;

        if endpoint.did == self_did {
            routes.insert(did.clone(), None);
        } else {
            peer_policy::enforce_outbound_peer_policy(pool, &endpoint.did)
                .await
                .map_err(|source| FederationRoutingError::UntrustedPeer {
                    did: did.clone(),
                    ds_did: endpoint.did.clone(),
                    source,
                })?;
            routes.insert(did.clone(), Some(endpoint.did));
        }
    }
    Ok(routes)
}

/// Resolve participant DIDs for non-authorizing delivery routing and enforce
/// outbound peer policy. Authorization, persistence, and confidentiality
/// decisions MUST use [`resolve_participant_routing_authoritative`].
///
/// This MUST be called outside/before any business transaction.
pub async fn resolve_participant_routing<'a, I>(
    pool: &PgPool,
    resolver: Option<&DsResolver>,
    dids: I,
) -> Result<BTreeMap<String, Option<String>>, FederationRoutingError>
where
    I: IntoIterator<Item = &'a String> + Clone,
{
    resolve_participant_routing_with(pool, resolver, dids, RoutingResolution::Cached).await
}

/// Resolve participant homes only from their live authoritative declarations.
///
/// Authorization, membership persistence, and confidential fan-out MUST use
/// this path rather than cached or degraded routing.
pub async fn resolve_participant_routing_authoritative<'a, I>(
    pool: &PgPool,
    resolver: Option<&DsResolver>,
    dids: I,
) -> Result<BTreeMap<String, Option<String>>, FederationRoutingError>
where
    I: IntoIterator<Item = &'a String> + Clone,
{
    resolve_participant_routing_with(pool, resolver, dids, RoutingResolution::Authoritative).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_routing_drift_detection_under_lock() {
        let user1 = "did:plc:user1".to_string();
        let user2 = "did:plc:user2".to_string();
        let user3 = "did:plc:user3".to_string();

        let mut participant_routes = BTreeMap::new();
        participant_routes.insert(user1.clone(), None);
        participant_routes.insert(user2.clone(), Some("did:web:remote.ds".to_string()));

        let intent = ConversationRoutingIntent::local_creation(participant_routes);

        // Matching manifest -> Ok
        assert!(intent
            .recheck_manifest_dids(&[user1.clone(), user2.clone()])
            .is_ok());

        // Extra participant in manifest -> DriftDetected
        assert!(matches!(
            intent.recheck_manifest_dids(&[user1.clone(), user2.clone(), user3.clone()]),
            Err(FederationRoutingError::DriftDetected { .. })
        ));

        // Missing participant in manifest -> DriftDetected
        assert!(matches!(
            intent.recheck_manifest_dids(&[user1.clone()]),
            Err(FederationRoutingError::DriftDetected { .. })
        ));
    }
}
