//! Post-commit Space revocation (`notifyCredentialsRevoked`), Space deletion (`notifySpaceUpdate#spaceDeleted`),
//! and `notifyRepoUpdate` / `removeWriter` syncer fan-out (`M-F04`).
//!
//! CRITICAL INVARIANT (`M-F04`): Every HTTP delivery function in this module runs strictly AFTER the outer
//! PostgreSQL transaction commits so webhook HTTP calls never hold open row locks or transactions.

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use serde_json::{json, Value};
use uuid::Uuid;

use super::SpaceHostRuntime;
use crate::push_gateway::ssrf::{
    build_pinned_http_client, validate_https_url_async, ValidatedGatewayTarget,
};

const SPACE_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_WEBHOOK_CLIENT_POOL_CAPACITY: u64 = 256;
const DEFAULT_WEBHOOK_CLIENT_POOL_TTL_SECS: u64 = 300;

fn webhook_client_pool_max_capacity() -> u64 {
    std::env::var("SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_WEBHOOK_CLIENT_POOL_CAPACITY)
}

fn webhook_client_pool_ttl() -> Duration {
    let secs = std::env::var("SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_WEBHOOK_CLIENT_POOL_TTL_SECS);
    Duration::from_secs(secs)
}

type PinnedWebhookClientKey = (String, Vec<SocketAddr>, Duration);

struct PinnedWebhookClientCache {
    cache: moka::future::Cache<PinnedWebhookClientKey, reqwest::Client>,
    #[cfg(test)]
    builds_by_host: dashmap::DashMap<String, u64>,
}

impl PinnedWebhookClientCache {
    fn new(max_capacity: u64, ttl: Duration) -> Self {
        Self {
            cache: moka::future::Cache::builder()
                .eviction_policy(moka::policy::EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
            #[cfg(test)]
            builds_by_host: dashmap::DashMap::new(),
        }
    }

    async fn get_or_build(
        &self,
        validated: &ValidatedGatewayTarget,
        timeout: Duration,
    ) -> Result<reqwest::Client, String> {
        let mut sorted_addrs = validated.pinned_addrs.clone();
        sorted_addrs.sort_unstable();
        let key = (validated.host.clone(), sorted_addrs, timeout);
        let target = validated.clone();
        self.cache
            .try_get_with(key, async move {
                #[cfg(test)]
                {
                    *self.builds_by_host.entry(target.host.clone()).or_default() += 1;
                }
                build_pinned_http_client(&target, timeout).map_err(|e| e.to_string())
            })
            .await
            .map_err(|err| err.to_string())
    }
}

static SPACE_WEBHOOK_CLIENT_POOL: LazyLock<PinnedWebhookClientCache> = LazyLock::new(|| {
    PinnedWebhookClientCache::new(
        webhook_client_pool_max_capacity(),
        webhook_client_pool_ttl(),
    )
});

#[cfg(test)]
fn pinned_webhook_client_pool_build_count(host: &str) -> u64 {
    SPACE_WEBHOOK_CLIENT_POOL
        .builds_by_host
        .get(host)
        .map_or(0, |count| *count)
}

fn fanout_concurrency(runtime: &SpaceHostRuntime) -> usize {
    if crate::sim_hooks::is_deterministic_clock_active() {
        1
    } else {
        runtime.limits().webhook_max_concurrency.max(1)
    }
}

pub(crate) fn allow_loopback_space_endpoint(url: &str) -> bool {
    cfg!(any(test, feature = "test-support"))
        && (url.starts_with("http://127.0.0.1:") || url.starts_with("http://[::1]:"))
}

async fn get_or_build_pinned_space_webhook_client(
    validated: &ValidatedGatewayTarget,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    SPACE_WEBHOOK_CLIENT_POOL
        .get_or_build(validated, timeout)
        .await
}

pub(crate) async fn build_space_webhook_client(
    full_url: &str,
    is_test_override: bool,
) -> Result<(String, reqwest::Client), String> {
    if is_test_override || allow_loopback_space_endpoint(full_url) {
        static TEST_OVERRIDE_CLIENT: std::sync::OnceLock<reqwest::Client> =
            std::sync::OnceLock::new();
        let client = TEST_OVERRIDE_CLIENT
            .get_or_init(|| {
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(SPACE_WEBHOOK_TIMEOUT)
                    .build()
                    .expect("build test space notice HTTP client")
            })
            .clone();
        return Ok((full_url.to_string(), client));
    }
    let validated = validate_https_url_async(full_url, None, false)
        .await
        .map_err(|e| format!("Space notice SSRF check failed: {e}"))?;
    let client =
        get_or_build_pinned_space_webhook_client(&validated, SPACE_WEBHOOK_TIMEOUT).await?;
    Ok((validated.effective_url, client))
}

async fn post_pds_space_notice(
    runtime: &SpaceHostRuntime,
    target_did_or_ref: &str,
    nsid: &str,
    body: &Value,
) -> Result<(), String> {
    let (_, ep, is_override) = runtime
        .resolve_did_entry(target_did_or_ref, false)
        .await
        .map_err(|e| e.to_string())?;
    let endpoint_base = ep.trim_end_matches('/');
    if endpoint_base.is_empty() {
        return Ok(());
    }

    let full_url = format!("{endpoint_base}/xrpc/{nsid}");
    let _permit = runtime
        .webhook_outbound_semaphore()
        .acquire()
        .await
        .map_err(|_| "webhook outbound semaphore closed".to_string())?;
    let (effective_url, http_client) = build_space_webhook_client(&full_url, is_override).await?;

    let aud = if target_did_or_ref.contains('#') {
        target_did_or_ref.to_string()
    } else {
        format!("{target_did_or_ref}#atproto_pds")
    };
    let jwt = runtime.mint_service_jwt(&aud, nsid)?;
    let resp = crate::sim_hooks::send_reqwest(
        http_client
            .post(&effective_url)
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(body),
    )
    .await?;

    if !resp.status().is_success() {
        return Err(format!(
            "Space notice {nsid} returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

/// Deliver an unauthenticated `com.atproto.space.notifySpaceUpdate` webhook carrying the
/// subscriber's registration `token` in the JSON body (`atproto#5187` Nov-12).
pub(crate) async fn post_syncer_space_update(
    runtime: &SpaceHostRuntime,
    endpoint_url: &str,
    space_uri: &str,
    token: &str,
    update: Value,
) -> Result<(), String> {
    let endpoint_base = endpoint_url.trim_end_matches('/');
    if endpoint_base.is_empty() {
        return Ok(());
    }
    let full_url = format!("{endpoint_base}/xrpc/com.atproto.space.notifySpaceUpdate");
    let is_override = allow_loopback_space_endpoint(&full_url);
    let _permit = runtime
        .webhook_outbound_semaphore()
        .acquire()
        .await
        .map_err(|_| "webhook outbound semaphore closed".to_string())?;
    let (effective_url, http_client) = build_space_webhook_client(&full_url, is_override).await?;

    let payload = json!({
        "space": space_uri,
        "token": token,
        "update": update,
    });
    let resp = crate::sim_hooks::send_reqwest(
        http_client
            .post(&effective_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&payload),
    )
    .await?;

    if !resp.status().is_success() {
        return Err(format!(
            "notifySpaceUpdate returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

async fn fan_out_revoked_jtis_to_writers(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    revoked_jtis: &[String],
    writer_dids: &[String],
) -> usize {
    if revoked_jtis.is_empty() || writer_dids.is_empty() {
        return 0;
    }
    let concurrency = fanout_concurrency(runtime);
    let tasks: Vec<(Arc<Value>, String)> = revoked_jtis
        .chunks(100)
        .flat_map(|chunk| {
            let payload = Arc::new(json!({
                "space": space_uri,
                "credentials": chunk,
            }));
            writer_dids
                .iter()
                .map(move |writer_did| (Arc::clone(&payload), writer_did.clone()))
        })
        .collect();

    stream::iter(tasks)
        .map(|(payload, writer_did)| async move {
            post_pds_space_notice(
                runtime,
                &writer_did,
                "com.atproto.space.notifyCredentialsRevoked",
                &payload,
            )
            .await
            .is_ok()
        })
        .buffer_unordered(concurrency)
        .filter(|ok| futures::future::ready(*ok))
        .count()
        .await
}

/// Fan out pre-revoked Space credential `jti`s to all writers' PDSes for `space_uri`.
pub(crate) async fn fan_out_revoked_jtis_for_space(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    revoked_jtis: &[String],
) -> Result<usize, String> {
    if revoked_jtis.is_empty() {
        return Ok(0);
    }
    let writer_dids: Vec<String> = sqlx::query_scalar(
        "SELECT writer_did FROM chat.conversation_space_writers WHERE space_uri = $1 ORDER BY writer_did ASC",
    )
    .bind(space_uri)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    Ok(fan_out_revoked_jtis_to_writers(runtime, space_uri, revoked_jtis, &writer_dids).await)
}

/// Revoke all active Space credential `jti`s for `target_did` in `(conversation_id, generation)`
/// and fan out `com.atproto.space.notifyCredentialsRevoked` to ALL writers' PDSes.
pub async fn revoke_member_space_credentials_and_fan_out(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
    target_did: &str,
) -> Result<usize, String> {
    revoke_and_notify(runtime, conversation_id, generation, target_did, false).await
}

/// Notify writers about exactly the credentials invalidated by a committed grant loss.
pub(crate) async fn notify_withdrawn_space_credentials(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
    target_did: &str,
) -> Result<usize, String> {
    revoke_and_notify(runtime, conversation_id, generation, target_did, true).await
}

/// Batch-notify writers about credentials invalidated by committed grant losses across
/// multiple target DIDs in `(conversation_id, generation)` using a single SQL update.
pub(crate) async fn notify_withdrawn_space_credentials_batch(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
    target_dids: &[String],
) -> Result<usize, String> {
    if target_dids.is_empty() {
        return Ok(0);
    }
    let space_uri: Option<String> = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = $2",
    )
    .bind(conversation_id)
    .bind(generation)
    .fetch_optional(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let Some(space_uri) = space_uri else {
        return Ok(0);
    };

    let now = crate::sim_hooks::current_utc();
    let mut revoked_jtis: Vec<String> = sqlx::query_scalar(
        "UPDATE chat.space_credential_jtis \
            SET revoked_at = $3 \
          WHERE space_uri = $1 \
            AND writer_did = ANY($2) \
            AND revoked_at IS NULL \
            AND grant_withdrawn \
            AND expires_at > $3 \
      RETURNING jti",
    )
    .bind(&space_uri)
    .bind(target_dids)
    .bind(now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;
    revoked_jtis.sort_unstable();

    if revoked_jtis.is_empty() {
        return Ok(0);
    }

    fan_out_revoked_jtis_for_space(runtime, &space_uri, &revoked_jtis).await
}

async fn revoke_and_notify(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
    target_did: &str,
    withdrawn_only: bool,
) -> Result<usize, String> {
    let space_uri: Option<String> = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = $2",
    )
    .bind(conversation_id)
    .bind(generation)
    .fetch_optional(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let Some(space_uri) = space_uri else {
        return Ok(0);
    };

    let now = crate::sim_hooks::current_utc();
    let mut revoked_jtis: Vec<String> = sqlx::query_scalar(
        "UPDATE chat.space_credential_jtis \
            SET revoked_at = $3 \
          WHERE space_uri = $1 \
            AND writer_did = $2 \
            AND revoked_at IS NULL AND (NOT $4 OR grant_withdrawn) \
            AND expires_at > $3 \
      RETURNING jti",
    )
    .bind(&space_uri)
    .bind(target_did)
    .bind(now)
    .bind(withdrawn_only)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;
    // `UPDATE .. RETURNING` has no row-order guarantee. Keep the wire payload
    // stable so retries and deterministic simulator replays send identical bytes.
    revoked_jtis.sort_unstable();

    if revoked_jtis.is_empty() {
        return Ok(0);
    }

    // Fan out to EVERY writer's PDS in this Space (so cached credentials are evicted across every writer repo host).
    let writer_dids: Vec<String> = sqlx::query_scalar(
        "SELECT writer_did FROM chat.conversation_space_writers WHERE space_uri = $1 ORDER BY writer_did ASC",
    )
    .bind(&space_uri)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    Ok(fan_out_revoked_jtis_to_writers(runtime, &space_uri, &revoked_jtis, &writer_dids).await)
}

/// Revoke all active Space credentials across every active conversation where `target_did` participates
/// (used post-commit after `revokeDevice`).
pub async fn revoke_user_space_credentials_across_conversations(
    runtime: &SpaceHostRuntime,
    target_did: &str,
) -> Result<usize, String> {
    let now = crate::sim_hooks::current_utc();
    let pairs: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT cs.conversation_id, cs.generation \
           FROM chat.conversation_spaces cs \
           JOIN chat.space_credential_jtis j ON j.space_uri = cs.space_uri \
          WHERE j.writer_did = $1 \
            AND j.revoked_at IS NULL \
            AND j.expires_at > $2 \
          GROUP BY cs.conversation_id, cs.generation",
    )
    .bind(target_did)
    .bind(now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let concurrency = fanout_concurrency(runtime);
    stream::iter(pairs)
        .map(|(conversation_id, generation)| {
            let target_did = target_did.to_owned();
            async move {
                revoke_member_space_credentials_and_fan_out(
                    runtime,
                    conversation_id,
                    generation,
                    &target_did,
                )
                .await
            }
        })
        .buffer_unordered(concurrency)
        .try_fold(0_usize, |acc, n| async move { Ok(acc + n) })
        .await
}

/// Revoke active Space credentials and fan out `notifyCredentialsRevoked` for any writer in
/// `(conversation_id, generation)` whose `chat.participants` membership is no longer active (`M-F04`).
pub async fn revoke_inactive_space_credentials_for_conversation(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
) -> Result<usize, String> {
    let now = crate::sim_hooks::current_utc();
    let inactive_writers: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT j.writer_did \
           FROM chat.conversation_spaces cs \
           JOIN chat.space_credential_jtis j ON j.space_uri = cs.space_uri \
          WHERE cs.conversation_id = $1 \
            AND cs.generation = $2 \
            AND j.revoked_at IS NULL \
            AND j.expires_at > $3 \
            AND j.grant_withdrawn \
          ORDER BY j.writer_did ASC",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let concurrency = fanout_concurrency(runtime);
    stream::iter(inactive_writers)
        .map(|writer_did| async move {
            notify_withdrawn_space_credentials(runtime, conversation_id, generation, &writer_did)
                .await
        })
        .buffer_unordered(concurrency)
        .try_fold(0_usize, |acc, n| async move { Ok(acc + n) })
        .await
}

#[derive(Debug, Clone)]
pub struct PreparedSpaceDeletedFanout {
    pub space_uri: String,
    pub subscribers: Vec<(String, String)>,
    pub revoked_jtis: Vec<String>,
    pub writer_dids: Vec<String>,
}

/// Capture Space deletion notification targets inside the caller's transaction
/// before `chat.wipe_closed_conversation_operational_rows` deletes the rows.
pub async fn prepare_space_deleted_fanout_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    generation: i64,
) -> Result<Option<PreparedSpaceDeletedFanout>, String> {
    let now = crate::sim_hooks::current_utc();
    let space_uri: Option<String> = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces \
          WHERE conversation_id = $1 AND generation = $2",
    )
    .bind(conversation_id)
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    let Some(space_uri) = space_uri else {
        return Ok(None);
    };
    // Closing the conversation can end its participant periods in this same
    // transaction. The withdrawal marker records earlier committed removals;
    // snapshot the entitled pre-close audience before wiping the grants.
    let subscribers: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT sub.endpoint_url, sub.token
           FROM chat.conversation_space_subscribers sub
           JOIN chat.space_credential_jtis j ON j.jti = sub.credential_jti
            AND j.writer_did = sub.grantee_did AND j.space_uri = sub.space_uri
          WHERE sub.space_uri = $1 AND sub.confirmed AND sub.expires_at > $2
            AND NOT j.grant_withdrawn AND j.revoked_at IS NULL AND j.expires_at > $2
          ORDER BY sub.endpoint_url, sub.token",
    )
    .bind(&space_uri)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut revoked_jtis: Vec<String> = sqlx::query_scalar(
        "SELECT jti FROM chat.space_credential_jtis \
          WHERE space_uri = $1 AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(&space_uri)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    revoked_jtis.sort_unstable();
    let writer_dids: BTreeSet<String> = sqlx::query_scalar(
        "SELECT writer_did FROM chat.conversation_space_writers WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?
    .into_iter()
    .collect();
    Ok(Some(PreparedSpaceDeletedFanout {
        space_uri,
        subscribers,
        revoked_jtis,
        writer_dids: writer_dids.into_iter().collect(),
    }))
}

pub async fn deliver_prepared_space_deleted(
    runtime: &SpaceHostRuntime,
    prepared: PreparedSpaceDeletedFanout,
) -> Result<usize, String> {
    let concurrency = fanout_concurrency(runtime);
    let deleted_update = json!({
        "$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted",
    });
    let PreparedSpaceDeletedFanout {
        space_uri,
        subscribers,
        revoked_jtis,
        writer_dids,
    } = prepared;
    let sub_space_uri = space_uri.clone();
    let subscribers_fut = stream::iter(subscribers)
        .map(|(endpoint_url, token)| {
            let update = deleted_update.clone();
            let space_uri = sub_space_uri.clone();
            async move {
                post_syncer_space_update(runtime, &endpoint_url, &space_uri, &token, update)
                    .await
                    .is_ok()
            }
        })
        .buffer_unordered(concurrency)
        .filter(|ok| futures::future::ready(*ok))
        .count();

    let writers_fut =
        fan_out_revoked_jtis_to_writers(runtime, &space_uri, &revoked_jtis, &writer_dids);

    let (sub_delivered, writer_delivered) = if crate::sim_hooks::is_deterministic_clock_active() {
        let s = subscribers_fut.await;
        let w = writers_fut.await;
        (s, w)
    } else {
        tokio::join!(subscribers_fut, writers_fut)
    };
    Ok(sub_delivered + writer_delivered)
}

/// Mark a conversation generation's Space deleted, revoke unexpired credentials, and fan out
/// `com.atproto.space.notifySpaceUpdate#spaceDeleted` to confirmed subscribers plus
/// `com.atproto.space.notifyCredentialsRevoked` to writers' PDSes (`atproto#5187`).
pub async fn fan_out_space_deleted_for_conversation(
    runtime: &SpaceHostRuntime,
    conversation_id: Uuid,
    generation: i64,
) -> Result<usize, String> {
    let now = crate::sim_hooks::current_utc();
    let mut tx = runtime.pool().begin().await.map_err(|e| e.to_string())?;
    let space_uri: Option<String> = sqlx::query_scalar(
        "UPDATE chat.conversation_spaces SET deleted_at = COALESCE(deleted_at, $3)
         WHERE conversation_id = $1 AND generation = $2 RETURNING space_uri",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let Some(space_uri) = space_uri else {
        return Ok(0);
    };
    let prepared = prepare_space_deleted_fanout_in_tx(&mut tx, conversation_id, generation).await?;
    sqlx::query(
        "UPDATE chat.space_credential_jtis SET revoked_at = $2
         WHERE space_uri = $1 AND revoked_at IS NULL AND expires_at > $2",
    )
    .bind(&space_uri)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    match prepared {
        Some(notice) => deliver_prepared_space_deleted(runtime, notice).await,
        None => Ok(0),
    }
}

pub(crate) async fn fan_out_space_update_to_subscribers(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    space_rev: &str,
    active_update: Value,
) -> Result<usize, String> {
    let now = crate::sim_hooks::current_utc();
    let active_subscribers: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT endpoint_url, token FROM chat.authorized_space_subscribers
         WHERE space_uri = $1 AND expires_at > $2 ORDER BY endpoint_url, token",
    )
    .bind(space_uri)
    .bind(now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let expired_subscribers: Vec<(String, String)> = sqlx::query_as(
        "WITH expired AS (
            UPDATE chat.conversation_space_subscribers s
               SET notified_expired = TRUE, updated_at = $2
              FROM chat.authorized_space_subscribers a
             WHERE a.space_uri = $1 AND a.expires_at <= $2 AND NOT s.notified_expired
               AND (s.space_uri, s.endpoint_url, s.token, s.grantee_did) =
                   (a.space_uri, a.endpoint_url, a.token, a.grantee_did)
             RETURNING s.endpoint_url, s.token)
         SELECT DISTINCT e.endpoint_url, e.token FROM expired e
         WHERE NOT EXISTS (
             SELECT 1 FROM chat.authorized_space_subscribers active
             WHERE active.space_uri = $1 AND active.expires_at > $2
               AND (active.endpoint_url, active.token) = (e.endpoint_url, e.token))
         ORDER BY e.endpoint_url, e.token",
    )
    .bind(space_uri)
    .bind(now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    if active_subscribers.is_empty() && expired_subscribers.is_empty() {
        return Ok(0);
    }

    // Batched authorization check across all target (endpoint_url, token) pairs in one
    // PostgreSQL query instead of N per-subscriber queries.
    let total_targets = active_subscribers.len() + expired_subscribers.len();
    let mut target_endpoints: Vec<&str> = Vec::with_capacity(total_targets);
    let mut target_tokens: Vec<&str> = Vec::with_capacity(total_targets);
    for (endpoint, token) in active_subscribers.iter().chain(expired_subscribers.iter()) {
        target_endpoints.push(endpoint.as_str());
        target_tokens.push(token.as_str());
    }

    let check_now = crate::sim_hooks::current_utc();
    let auth_rows: Vec<(String, String, Option<bool>)> = sqlx::query_as(
        "SELECT t.endpoint_url, t.token, (max(a.expires_at) > $4) AS is_active \
           FROM unnest($2::text[], $3::text[]) AS t(endpoint_url, token) \
           JOIN chat.authorized_space_subscribers a \
             ON a.space_uri = $1 \
            AND a.endpoint_url = t.endpoint_url \
            AND a.token = t.token \
          GROUP BY t.endpoint_url, t.token",
    )
    .bind(space_uri)
    .bind(&target_endpoints)
    .bind(&target_tokens)
    .bind(check_now)
    .fetch_all(runtime.pool())
    .await
    .map_err(|e| e.to_string())?;

    let mut auth_status: HashMap<(String, String), bool> = HashMap::with_capacity(auth_rows.len());
    for (endpoint, token, is_active) in auth_rows {
        if let Some(active) = is_active {
            auth_status.insert((endpoint, token), active);
        }
    }

    let expired_update = json!({
        "$type": "com.atproto.space.notifySpaceUpdate#registrationExpired",
        "spaceRev": space_rev,
    });

    let mut deliveries: Vec<(String, String, Value)> = Vec::with_capacity(total_targets);
    for (endpoint, token) in active_subscribers {
        if auth_status.get(&(endpoint.clone(), token.clone())).copied() == Some(true) {
            deliveries.push((endpoint, token, active_update.clone()));
        }
    }
    for (endpoint, token) in expired_subscribers {
        if auth_status.get(&(endpoint.clone(), token.clone())).copied() == Some(false) {
            deliveries.push((endpoint, token, expired_update.clone()));
        }
    }

    let concurrency = fanout_concurrency(runtime);
    let delivered = stream::iter(deliveries)
        .map(|(endpoint, token, update)| {
            let space_uri = space_uri.to_owned();
            async move {
                post_syncer_space_update(runtime, &endpoint, &space_uri, &token, update)
                    .await
                    .is_ok()
            }
        })
        .buffer_unordered(concurrency)
        .filter(|ok| futures::future::ready(*ok))
        .count()
        .await;

    Ok(delivered)
}

pub(crate) async fn fan_out_repo_write_to_subscribers(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    writer_did: &str,
    repo_rev: &str,
    space_rev: &str,
    prev_space_rev: Option<&str>,
    data_cid: &[u8; 32],
) -> Result<usize, String> {
    let mut update = json!({
        "$type": "com.atproto.space.defs#repoWrite",
        "repo": writer_did,
        "repoRev": repo_rev,
        "data": { "$bytes": STANDARD.encode(data_cid) },
        "spaceRev": space_rev,
    });
    if let Some(prev) = prev_space_rev {
        update["prevSpaceRev"] = json!(prev);
    }
    fan_out_space_update_to_subscribers(runtime, space_uri, space_rev, update).await
}

pub(crate) async fn fan_out_repo_removed_to_subscribers(
    runtime: &SpaceHostRuntime,
    space_uri: &str,
    writer_did: &str,
    space_rev: &str,
    prev_space_rev: Option<&str>,
) -> Result<usize, String> {
    let mut update = json!({
        "$type": "com.atproto.space.defs#repoRemoved",
        "repo": writer_did,
        "spaceRev": space_rev,
    });
    if let Some(prev) = prev_space_rev {
        update["prevSpaceRev"] = json!(prev);
    }
    fan_out_space_update_to_subscribers(runtime, space_uri, space_rev, update).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pinned_space_webhook_client_ignores_env_proxies() {
        let host = "space-webhook-proxy-test.example";
        crate::push_gateway::ssrf::test_support::assert_pinned_client_ignores_env_proxies(
            host,
            |target_addr| {
                let effective_url =
                    format!("https://{host}/xrpc/com.atproto.space.notifySpaceUpdate");
                let validated = ValidatedGatewayTarget {
                    url: url::Url::parse(&effective_url).unwrap(),
                    host: host.to_string(),
                    pinned_addrs: vec![target_addr],
                    effective_url,
                    is_test_override: false,
                };
                futures::executor::block_on(get_or_build_pinned_space_webhook_client(
                    &validated,
                    SPACE_WEBHOOK_TIMEOUT,
                ))
                .expect("build pinned space webhook client")
            },
        )
        .await;
    }

    #[tokio::test]
    async fn pinned_space_webhook_client_pool_reuses_and_keys_by_addrs_and_timeout() {
        let host = "space-webhook-pool-reuse.example";
        let effective_url = format!("https://{host}/xrpc/com.atproto.space.notifySpaceUpdate");
        let addr_a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let addr_b: SocketAddr = "93.184.216.35:443".parse().unwrap();

        let target_ab = ValidatedGatewayTarget {
            url: url::Url::parse(&effective_url).unwrap(),
            host: host.to_string(),
            pinned_addrs: vec![addr_a, addr_b],
            effective_url: effective_url.clone(),
            is_test_override: false,
        };
        let target_ba = ValidatedGatewayTarget {
            url: url::Url::parse(&effective_url).unwrap(),
            host: host.to_string(),
            pinned_addrs: vec![addr_b, addr_a],
            effective_url: effective_url.clone(),
            is_test_override: false,
        };
        let target_a_only = ValidatedGatewayTarget {
            url: url::Url::parse(&effective_url).unwrap(),
            host: host.to_string(),
            pinned_addrs: vec![addr_a],
            effective_url,
            is_test_override: false,
        };

        let before = pinned_webhook_client_pool_build_count(host);
        let _c1 = get_or_build_pinned_space_webhook_client(&target_ab, SPACE_WEBHOOK_TIMEOUT)
            .await
            .expect("first pooled client");
        assert_eq!(pinned_webhook_client_pool_build_count(host), before + 1);

        // Same host, same addrs (even in reversed order), same timeout -> cache hit!
        let _c2 = get_or_build_pinned_space_webhook_client(&target_ba, SPACE_WEBHOOK_TIMEOUT)
            .await
            .expect("second pooled client");
        assert_eq!(pinned_webhook_client_pool_build_count(host), before + 1);

        // Different pinned addrs -> cache miss!
        let _c3 = get_or_build_pinned_space_webhook_client(&target_a_only, SPACE_WEBHOOK_TIMEOUT)
            .await
            .expect("third pooled client");
        assert_eq!(pinned_webhook_client_pool_build_count(host), before + 2);

        // Different timeout -> cache miss!
        let _c4 = get_or_build_pinned_space_webhook_client(&target_ab, Duration::from_secs(5))
            .await
            .expect("fourth pooled client");
        assert_eq!(pinned_webhook_client_pool_build_count(host), before + 3);
    }

    #[tokio::test]
    async fn pinned_space_webhook_client_disables_http_redirects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect test listener");
        let addr = listener.local_addr().expect("listener addr");

        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let url = format!("http://{addr}/xrpc/com.atproto.space.notifySpaceUpdate");
        let (effective_url, client) = build_space_webhook_client(&url, true)
            .await
            .expect("build loopback webhook client");
        let resp = client.post(&effective_url).send().await.expect("send POST");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FOUND,
            "webhook client must not follow 302 redirects"
        );
        server.abort();
    }

    #[tokio::test]
    async fn webhook_client_pool_env_overrides_and_bounds() {
        struct RestoreEnvVars(Vec<(&'static str, Option<String>)>);
        impl Drop for RestoreEnvVars {
            fn drop(&mut self) {
                for (key, prev) in &self.0 {
                    match prev {
                        Some(val) => std::env::set_var(key, val),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        let _env_guard = crate::auth::federation_fixture_tests::TEST_ENV_LOCK
            .lock()
            .await;
        let _restore = RestoreEnvVars(vec![
            (
                "SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY",
                std::env::var("SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY").ok(),
            ),
            (
                "SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS",
                std::env::var("SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS").ok(),
            ),
        ]);

        // Unset -> existing 256 / 300s defaults.
        std::env::remove_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY");
        std::env::remove_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS");
        assert_eq!(
            webhook_client_pool_max_capacity(),
            DEFAULT_WEBHOOK_CLIENT_POOL_CAPACITY
        );
        assert_eq!(webhook_client_pool_max_capacity(), 256);
        assert_eq!(
            webhook_client_pool_ttl(),
            Duration::from_secs(DEFAULT_WEBHOOK_CLIENT_POOL_TTL_SECS)
        );
        assert_eq!(webhook_client_pool_ttl(), Duration::from_secs(300));

        // Valid positive overrides (including whitespace).
        std::env::set_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY", " 64 ");
        std::env::set_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS", " 45 ");
        assert_eq!(webhook_client_pool_max_capacity(), 64);
        assert_eq!(webhook_client_pool_ttl(), Duration::from_secs(45));

        // Zero or invalid values fall back to defaults.
        for bad in ["0", "-10", "not-a-number", ""] {
            std::env::set_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_CAPACITY", bad);
            std::env::set_var("SPACE_HOST_WEBHOOK_CLIENT_POOL_TTL_SECS", bad);
            assert_eq!(
                webhook_client_pool_max_capacity(),
                256,
                "invalid capacity override {bad:?} must fall back to 256"
            );
            assert_eq!(
                webhook_client_pool_ttl(),
                Duration::from_secs(300),
                "invalid TTL override {bad:?} must fall back to 300s"
            );
        }

        // Verify a bounded webhook cache honors capacity (LRU) and TTL eviction with per-host build counters.
        let make_target = |host: &str, ip: &str| {
            let effective_url = format!("https://{host}/xrpc/com.atproto.space.notifySpaceUpdate");
            ValidatedGatewayTarget {
                url: url::Url::parse(&effective_url).unwrap(),
                host: host.to_string(),
                pinned_addrs: vec![ip.parse().unwrap()],
                effective_url,
                is_test_override: false,
            }
        };

        let bounded = PinnedWebhookClientCache::new(2, Duration::from_secs(300));
        let t1 = make_target("webhook-cap-1.example", "93.184.216.41:443");
        let t2 = make_target("webhook-cap-2.example", "93.184.216.42:443");
        let t3 = make_target("webhook-cap-3.example", "93.184.216.43:443");

        let _ = bounded
            .get_or_build(&t1, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        let _ = bounded
            .get_or_build(&t2, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        bounded.cache.run_pending_tasks().await;
        // Touch t1 and flush moka maintenance so t2 becomes least-recently-used.
        let _ = bounded
            .get_or_build(&t1, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        bounded.cache.run_pending_tasks().await;
        let _ = bounded
            .get_or_build(&t3, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        bounded.cache.run_pending_tasks().await;
        assert_eq!(bounded.cache.entry_count(), 2);

        // t2 was evicted, so fetching it again rebuilds and increments its per-host counter.
        let _ = bounded
            .get_or_build(&t2, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(
            bounded
                .builds_by_host
                .get("webhook-cap-2.example")
                .map_or(0, |c| *c),
            2
        );

        let short_ttl = PinnedWebhookClientCache::new(8, Duration::from_millis(40));
        let ttl_target = make_target("webhook-ttl.example", "93.184.216.44:443");
        let _ = short_ttl
            .get_or_build(&ttl_target, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(
            short_ttl
                .builds_by_host
                .get("webhook-ttl.example")
                .map_or(0, |c| *c),
            1
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        short_ttl.cache.run_pending_tasks().await;
        let _ = short_ttl
            .get_or_build(&ttl_target, SPACE_WEBHOOK_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(
            short_ttl
                .builds_by_host
                .get("webhook-ttl.example")
                .map_or(0, |c| *c),
            2
        );
    }

    #[tokio::test]
    async fn pinned_space_webhook_client_pool_is_isolated_from_shared_pool() {
        let shared_pool = crate::push_gateway::ssrf::shared_pinned_http_client_pool();

        // 1. Webhook build must not populate or touch the shared 512-client pool.
        let host_a = "space-webhook-isolation-a.example";
        let url_a = format!("https://{host_a}/xrpc/com.atproto.space.notifySpaceUpdate");
        let target_a = ValidatedGatewayTarget {
            url: url::Url::parse(&url_a).unwrap(),
            host: host_a.to_string(),
            pinned_addrs: vec!["93.184.216.51:443".parse().unwrap()],
            effective_url: url_a,
            is_test_override: false,
        };

        let webhook_before_a = pinned_webhook_client_pool_build_count(host_a);
        let shared_before_a = shared_pool.build_count_for_host(host_a);

        let _ = get_or_build_pinned_space_webhook_client(&target_a, SPACE_WEBHOOK_TIMEOUT)
            .await
            .expect("webhook client build");
        assert_eq!(
            pinned_webhook_client_pool_build_count(host_a),
            webhook_before_a + 1
        );
        assert_eq!(
            shared_pool.build_count_for_host(host_a),
            shared_before_a,
            "webhook client pool must stay isolated from shared_pinned_http_client_pool"
        );

        let _ = shared_pool
            .get_or_build_for_target(&target_a, Some(SPACE_WEBHOOK_TIMEOUT), None)
            .await
            .expect("shared pool client build");
        assert_eq!(
            shared_pool.build_count_for_host(host_a),
            shared_before_a + 1,
            "shared pool must not hit entries from the separate webhook client pool"
        );
        assert_eq!(
            pinned_webhook_client_pool_build_count(host_a),
            webhook_before_a + 1
        );

        // 2. Shared pool build must not satisfy or increment the separate webhook client pool.
        let host_b = "space-webhook-isolation-b.example";
        let url_b = format!("https://{host_b}/xrpc/com.atproto.space.notifySpaceUpdate");
        let target_b = ValidatedGatewayTarget {
            url: url::Url::parse(&url_b).unwrap(),
            host: host_b.to_string(),
            pinned_addrs: vec!["93.184.216.52:443".parse().unwrap()],
            effective_url: url_b,
            is_test_override: false,
        };

        let webhook_before_b = pinned_webhook_client_pool_build_count(host_b);
        let shared_before_b = shared_pool.build_count_for_host(host_b);

        let _ = shared_pool
            .get_or_build_for_target(&target_b, Some(SPACE_WEBHOOK_TIMEOUT), None)
            .await
            .expect("shared pool client build");
        assert_eq!(
            shared_pool.build_count_for_host(host_b),
            shared_before_b + 1
        );
        assert_eq!(
            pinned_webhook_client_pool_build_count(host_b),
            webhook_before_b
        );

        let _ = get_or_build_pinned_space_webhook_client(&target_b, SPACE_WEBHOOK_TIMEOUT)
            .await
            .expect("webhook client build after shared pool");
        assert_eq!(
            pinned_webhook_client_pool_build_count(host_b),
            webhook_before_b + 1,
            "webhook pool must build independently even when shared pool already has the same target"
        );
        assert_eq!(
            shared_pool.build_count_for_host(host_b),
            shared_before_b + 1
        );
    }
}
