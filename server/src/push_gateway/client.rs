//! Outbound `blue.catbird.push.deliver` Push Gateway client (`D2`, `I12`).
//!
//! Enforces:
//! - `INLINE_CIPHERTEXT_MAX_BYTES = 2200` (`I12`): `ciphertext` is embedded iff `len <= 2200` bytes;
//!   larger frames omit `ciphertext` so iOS NSE / Android FCM wakes fetch via `getEntries`.
//! - Zero display strings (`senderHandle`, `title`, `body`, `conversationTitle`) ever leave `mls-ds`.
//! - Home-`mls-ds`-only privacy (`D2`): `mls-ds` ONLY wakes devices whose `user_did` is homed on
//!   this `mls-ds` (never remote federated participants).
//! - After committing an entry it sequenced, `mls-ds` wakes that entry's local recipient
//!   devices that registered a gateway, except the producing device; remote members are
//!   woken by their own home after `deliverGroupEntry`.
//! - DNS-pinned HTTPS client per target host (zero redirects) and `#atproto` ES256 DID-JWT auth
//!   (`lxm = "blue.catbird.push.deliver"`).
//! - Immediate `chat.push_gateway_bindings` pruning when the Push Gateway returns `410 Gone` (`PushTokenGone`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::blue_catbird::push::deliver::{Input as Deliver, WakePayload, WakePayloadWakeKind};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use moka::sync::Cache;
use p256::ecdsa::{signature::Signer, Signature, SigningKey as P256SigningKey};
use petrel_core::Bytes;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::FromRow;
use uuid::Uuid;

use super::ssrf::{
    pinned_http_client_builder, validate_push_gateway_url, PushGatewaySsrfError,
    ValidatedGatewayTarget,
};
use crate::storage::DbPool;

/// Why a wake dispatch stopped, by what a retry could change.
#[derive(Debug, thiserror::Error)]
pub enum PushDispatchError {
    /// This DS's own database failed; nothing was decided.
    #[error("push dispatch storage failed: {0}")]
    Database(#[from] sqlx::Error),
    /// A gateway, its DNS, or this DS's HTTP client could not answer now
    /// (connect, timeout, 5xx, 429).
    #[error("push gateway unavailable: {0}")]
    Unavailable(String),
    /// A permanent answer: the binding's gateway URL is invalid or unsafe,
    /// the gateway refused the wake (another non-success status), or the
    /// wake could not be encoded.
    #[error("push gateway refused: {0}")]
    Rejected(String),
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Covers database reads, DNS, transport, and binding cleanup for one recipient.
pub(crate) const PUSH_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);

async fn resolve_gateway_target(url: String) -> Result<ValidatedGatewayTarget, PushDispatchError> {
    #[cfg(feature = "sim")]
    let sim = crate::sim_hooks::active_sim_ds();
    let answer = tokio::task::spawn_blocking(move || {
        #[cfg(feature = "sim")]
        if let Some(sim) = sim {
            return crate::sim_hooks::with_sim_ds(sim, || validate_push_gateway_url(&url));
        }
        validate_push_gateway_url(&url)
    })
    .await
    .map_err(|_| PushDispatchError::Unavailable("gateway DNS worker stopped".into()))?;
    answer.map_err(|error| match error {
        PushGatewaySsrfError::DnsResolutionFailed(_) => {
            PushDispatchError::Unavailable(format!("push gateway DNS: {error}"))
        }
        error => PushDispatchError::Rejected(format!("push gateway SSRF check: {error}")),
    })
}

/// Maximum MLS `PrivateMessage` ciphertext size (`2,200` bytes) eligible for inline embedding (`I12`).
pub const INLINE_CIPHERTEXT_MAX_BYTES: usize = 2_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushWakeKind {
    ApplicationMessage,
    ControlTransition,
    DirectRequest,
    Welcome,
    GroupJoinFulfillmentNeeded,
    GroupJoinRequestPending,
    /// A new device enrolled for the account and waits for approval. The wake's
    /// `conversationId` carries the new device's id, not a conversation.
    DeviceAdded,
}

impl PushWakeKind {
    fn to_generated(self) -> WakePayloadWakeKind {
        match self {
            Self::ApplicationMessage => WakePayloadWakeKind::ApplicationMessage,
            Self::ControlTransition => WakePayloadWakeKind::ControlTransition,
            Self::DirectRequest => WakePayloadWakeKind::DirectRequest,
            Self::Welcome => WakePayloadWakeKind::Welcome,
            Self::GroupJoinFulfillmentNeeded => WakePayloadWakeKind::GroupJoinFulfillmentNeeded,
            Self::GroupJoinRequestPending => WakePayloadWakeKind::GroupJoinRequestPending,
            Self::DeviceAdded => WakePayloadWakeKind::DeviceAdded,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PushWakeDispatch {
    pub wake_kind: PushWakeKind,
    pub conversation_id: Uuid,
    pub generation: i64,
    pub seq: i64,
    pub epoch: i64,
    pub ciphertext: Option<Vec<u8>>,
}

impl PushWakeDispatch {
    fn payload(&self) -> WakePayload {
        WakePayload {
            wake_kind: self.wake_kind.to_generated(),
            conversation_id: self.conversation_id.to_string().into(),
            generation: self.generation,
            seq: self.seq,
            epoch: self.epoch,
            ciphertext: self
                .ciphertext
                .as_ref()
                .filter(|bytes| bytes.len() <= INLINE_CIPHERTEXT_MAX_BYTES)
                .cloned()
                .map(Bytes),
            extra_data: None,
        }
    }
}

/// Maximum number of distinct `(host, pinned_addrs)` HTTP clients cached per `PushGatewayClient`.
const PINNED_CLIENT_CACHE_MAX_ENTRIES: u64 = 128;
/// Evict idle DNS-pinned HTTP clients so stale IP pins do not linger indefinitely.
const PINNED_CLIENT_CACHE_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

type PinnedClientKey = (String, Vec<SocketAddr>);

fn canonical_pinned_addrs(pinned_addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut addrs = pinned_addrs.to_vec();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

fn build_cached_pinned_http_client(
    host: &str,
    pinned_addrs: &[SocketAddr],
) -> Result<Arc<reqwest::Client>, reqwest::Error> {
    pinned_http_client_builder(host, pinned_addrs, Duration::from_secs(10))
        .build()
        .map(Arc::new)
}

#[derive(Debug, Clone)]
pub struct PushGatewayClient {
    service_did: String,
    signing_key: P256SigningKey,
    pinned_clients: Cache<PinnedClientKey, Arc<reqwest::Client>>,
}

#[derive(Debug, FromRow)]
struct LocalGatewayBindingRow {
    user_did: String,
    device_id: Uuid,
    gateway_url: String,
    app_id: String,
    push_key: String,
}

impl PushGatewayClient {
    pub fn new_es256(service_did: String, signing_key: P256SigningKey) -> Self {
        Self {
            service_did: crate::identity::canonical_did(&service_did).to_string(),
            signing_key,
            pinned_clients: Cache::builder()
                .max_capacity(PINNED_CLIENT_CACHE_MAX_ENTRIES)
                .time_to_idle(PINNED_CLIENT_CACHE_IDLE_TTL)
                .build(),
        }
    }

    fn pinned_http_client(
        &self,
        host: &str,
        pinned_addrs: &[SocketAddr],
    ) -> Result<Arc<reqwest::Client>, PushDispatchError> {
        let canonical_addrs = canonical_pinned_addrs(pinned_addrs);
        let key = (host.to_owned(), canonical_addrs.clone());
        self.pinned_clients
            .try_get_with(key, || {
                build_cached_pinned_http_client(host, &canonical_addrs)
            })
            .map_err(|e| PushDispatchError::Unavailable(e.to_string()))
    }

    pub fn from_pem(service_did: String, signing_key_pem: &str) -> Result<Self, String> {
        use p256::pkcs8::DecodePrivateKey as _;
        let key = P256SigningKey::from_pkcs8_pem(signing_key_pem)
            .map_err(|e| format!("invalid ES256 PKCS#8 key for PushGatewayClient: {e}"))?;
        Ok(Self::new_es256(service_did, key))
    }

    fn mint_deliver_jwt(
        &self,
        gateway_origin_or_aud: &str,
        canonical_gateway_url: &str,
        body_sha256: &str,
    ) -> Result<String, String> {
        let now = crate::sim_hooks::current_utc().timestamp();
        let jti = crate::sim_hooks::mint_outbound_jti_uuid_v4(
            b"push.deliver_jwt",
            &[canonical_gateway_url.as_bytes(), body_sha256.as_bytes()],
        );
        let header = URL_SAFE_NO_PAD
            .encode(br##"{"alg":"ES256","typ":"atproto-push-wake+jwt","kid":"#atproto"}"##);
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "iss": self.service_did,
                "aud": gateway_origin_or_aud,
                "lxm": "blue.catbird.push.deliver",
                "htm": "POST",
                "htu": canonical_gateway_url,
                "body_sha256": body_sha256,
                "iat": now,
                "exp": now + 60,
                "jti": jti.to_string(),
            }))
            .map_err(|e| e.to_string())?,
        );
        let signing_input = format!("{header}.{claims}");
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let norm = sig.normalize_s().unwrap_or(sig);
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(norm.to_bytes())
        ))
    }

    /// Dispatch push wakes strictly for recipient `(user_did, device_id)` pairs homed on THIS `mls-ds` (`D2`).
    /// Prunes any binding that returns `410 Gone` (`PushTokenGone`).
    pub async fn dispatch_for_local_recipients(
        &self,
        pool: &DbPool,
        candidates: &[(String, Uuid)],
        wake: PushWakeDispatch,
    ) -> Result<usize, PushDispatchError> {
        use futures::{stream, StreamExt};
        let mut pending = candidates.to_vec();
        let mut delivered = 0;
        let mut permanent_failures = 0;
        let mut refusal = None;
        let mut exhausted = None;
        // Live chat wakes are best effort. Complete each round across all remaining
        // devices before retrying. The direct-request outbox owns its own retry deadline.
        const BACKOFF: [Duration; 3] = [
            Duration::ZERO,
            Duration::from_millis(250),
            Duration::from_secs(1),
        ];
        let wake = &wake;
        for (round, delay) in BACKOFF.into_iter().enumerate() {
            if pending.is_empty() {
                break;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let mut attempts = stream::iter(std::mem::take(&mut pending))
                .map(|(did, device)| async move {
                    let result = self
                        .dispatch_for_local_recipient(pool, &did, device, wake)
                        .await;
                    ((did, device), result)
                })
                .buffer_unordered(8);
            while let Some((target, result)) = attempts.next().await {
                match result {
                    Ok(count) => delivered += count,
                    Err(error @ PushDispatchError::Rejected(_)) => {
                        permanent_failures += 1;
                        refusal = Some(error);
                    }
                    Err(error) => {
                        pending.push(target);
                        if round + 1 == BACKOFF.len() {
                            exhausted = Some(error);
                        }
                    }
                }
            }
        }
        if let Some(error) = exhausted.or(refusal) {
            tracing::warn!(
                delivered,
                permanent_failures,
                transient_failures = pending.len(),
                "Push wake delivery ended with unsuccessful recipients"
            );
            return Err(error);
        }
        Ok(delivered)
    }

    /// Make one attempt, checking the current device, binding, and home even on retries.
    pub(crate) async fn dispatch_for_local_recipient(
        &self,
        pool: &DbPool,
        user_did: &str,
        device_id: Uuid,
        wake: &PushWakeDispatch,
    ) -> Result<usize, PushDispatchError> {
        tokio::time::timeout(
            PUSH_ATTEMPT_TIMEOUT,
            self.send_if_bound(pool, user_did, device_id, wake),
        )
        .await
        .map_err(|_| PushDispatchError::Unavailable("recipient attempt timed out".into()))?
    }

    async fn send_if_bound(
        &self,
        pool: &DbPool,
        user_did: &str,
        device_id: Uuid,
        wake: &PushWakeDispatch,
    ) -> Result<usize, PushDispatchError> {
        // D2 home-DS-only check: if `public.did_ds_mappings` explicitly maps `user_did` to a
        // different DS DID, this DS is NOT the user's home DS and MUST NOT send push wakes!
        let mapped_ds: Option<String> = sqlx::query_scalar(
            "SELECT ds_did FROM public.did_ds_mappings WHERE actor_did = $1 AND expires_at > $2",
        )
        .bind(user_did)
        .bind(crate::sim_hooks::current_utc())
        .fetch_optional(pool)
        .await?;

        if let Some(ds_did) = mapped_ds {
            if crate::identity::canonical_did(&ds_did) != self.service_did {
                return Ok(0);
            }
        }

        let binding: Option<LocalGatewayBindingRow> = sqlx::query_as(
            "SELECT b.user_did, b.device_id, b.gateway_url, b.app_id, b.push_key \
               FROM chat.push_gateway_bindings b \
               JOIN chat.devices d ON d.user_did = b.user_did AND d.device_id = b.device_id \
              WHERE b.user_did = $1 AND b.device_id = $2 AND d.status = 'active'",
        )
        .bind(user_did)
        .bind(device_id)
        .fetch_optional(pool)
        .await?;

        let Some(binding) = binding else {
            return Ok(0);
        };

        // ponytail: the SSRF resolver reports every DNS failure alike, so
        // a gone host retries with a temporary one, bounded by the wake's
        // own expiry; type its DNS kinds if that ever matters.
        let validated = resolve_gateway_target(binding.gateway_url.clone()).await?;

        let http_client = if validated.is_test_override || validated.pinned_addrs.is_empty() {
            static UNPINNED_PUSH_GATEWAY_CLIENT: std::sync::OnceLock<reqwest::Client> =
                std::sync::OnceLock::new();
            UNPINNED_PUSH_GATEWAY_CLIENT
                .get_or_init(|| {
                    reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(10))
                        .build()
                        .expect("build unpinned push gateway HTTP client")
                })
                .clone()
        } else {
            self.pinned_http_client(&validated.host, &validated.pinned_addrs)?
                .as_ref()
                .clone()
        };

        let req_body = Deliver {
            app_id: binding.app_id.clone().into(),
            push_key: binding.push_key.clone().into(),
            payload: wake.payload(),
        };
        let body_bytes = catbird_server::atproto_conv::wire_json_bytes(&req_body)
            .map_err(|e| PushDispatchError::Rejected(e.to_string()))?;
        let body_sha256 = hex_lower(&Sha256::digest(&body_bytes));

        let aud_did = format!("did:web:{}", validated.host);
        let jwt = self
            .mint_deliver_jwt(&aud_did, &binding.gateway_url, &body_sha256)
            .map_err(PushDispatchError::Rejected)?;

        let resp = crate::sim_hooks::send_reqwest(
            http_client
                .post(&validated.effective_url)
                .header(reqwest::header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes),
        )
        .await
        .map_err(|e| PushDispatchError::Unavailable(format!("push gateway POST failed: {e}")))?;

        let status = resp.status();
        if status == reqwest::StatusCode::GONE {
            sqlx::query(
                "DELETE FROM chat.push_gateway_bindings WHERE user_did = $1 AND device_id = $2 AND push_key = $3 AND gateway_url = $4 AND app_id = $5",
            )
            .bind(&binding.user_did)
            .bind(binding.device_id)
            .bind(&binding.push_key)
            .bind(&binding.gateway_url)
            .bind(&binding.app_id)
            .execute(pool)
            .await?;
        } else if status.is_success() {
            return Ok(1);
        } else if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(PushDispatchError::Unavailable(format!(
                "push gateway returned status {}",
                status.as_u16()
            )));
        } else {
            return Err(PushDispatchError::Rejected(format!(
                "push gateway returned unexpected status {}",
                status.as_u16()
            )));
        }
        Ok(0)
    }
}

/// Active-member threshold above which a channel defaults to `mentions` push
/// level instead of `all` (Spec §6.6 item 6).
pub const CHANNEL_DEFAULT_MENTIONS_MEMBER_THRESHOLD: i64 = 50;

/// Active-leaf threshold above which a channel emits content-free push wakes
/// (`ciphertext: None`, Spec §6.6 item 6).
pub const CHANNEL_CONTENT_FREE_WAKE_LEAF_THRESHOLD: i64 = 100;

/// Per-(device, conversation) channel push subscription preference (`7A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelPushLevel {
    All,
    Mentions,
    Muted,
}

impl ChannelPushLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mentions => "mentions",
            Self::Muted => "muted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "all" => Some(Self::All),
            "mentions" => Some(Self::Mentions),
            "muted" => Some(Self::Muted),
            _ => None,
        }
    }
}

/// Default push level for a channel with `active_member_count` active members:
/// `mentions` when `active_member_count > 50`, else `all`.
pub fn default_channel_push_level(active_member_count: i64) -> ChannelPushLevel {
    if active_member_count > CHANNEL_DEFAULT_MENTIONS_MEMBER_THRESHOLD {
        ChannelPushLevel::Mentions
    } else {
        ChannelPushLevel::All
    }
}

/// Under zero-mention-hint invariant `7A`, the DS cannot distinguish mentions
/// server-side, so only `all` emits background push wakes; `mentions` and
/// `muted` skip server push wakes (clients filter locally when foreground/synced).
pub fn should_emit_channel_wake(level: ChannelPushLevel) -> bool {
    matches!(level, ChannelPushLevel::All)
}

/// Strip inline MLS ciphertext for channels exceeding 100 active leaves so
/// large channels emit content-free wakes (`ciphertext: None`). Direct and
/// group conversations retain their existing behavior unchanged.
pub fn channel_wake_ciphertext(
    conversation_kind: &str,
    active_leaf_count: i64,
    raw_ciphertext: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    if conversation_kind == "channel"
        && active_leaf_count > CHANNEL_CONTENT_FREE_WAKE_LEAF_THRESHOLD
    {
        None
    } else {
        raw_ciphertext
    }
}

/// Local devices to wake for one entry this DS has just sequenced (`D2`, `I12`).
pub struct PreparedLocalWake {
    pub candidates: Vec<(String, Uuid)>,
    pub wake: PushWakeDispatch,
}

impl PreparedLocalWake {
    pub fn candidates(&self) -> &[(String, Uuid)] {
        &self.candidates
    }

    pub async fn dispatch(
        self,
        pool: &DbPool,
        client: &PushGatewayClient,
    ) -> Result<usize, PushDispatchError> {
        client
            .dispatch_for_local_recipients(pool, &self.candidates, self.wake)
            .await
    }
}

/// Capture an accepted entry's exact local wake audience inside its sequencing
/// transaction. Remote members are woken by their own home after
/// `deliverGroupEntry`; the producing device is never woken.
pub async fn prepare_local_entry_wake(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry_or_response: &serde_json::Value,
) -> Result<Option<PreparedLocalWake>, sqlx::Error> {
    use serde_json::Value;
    let entry = entry_or_response
        .pointer("/result/entry")
        .or_else(|| entry_or_response.get("entry"))
        .unwrap_or(entry_or_response);
    let conversation_id = entry
        .get("conversationId")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok());
    let (Some(conversation_id), Some(seq)) =
        (conversation_id, entry.get("seq").and_then(Value::as_i64))
    else {
        return Ok(None);
    };
    let Some((conversation_kind, current_generation)) = sqlx::query_as::<_, (String, i64)>(
        "SELECT kind, current_generation FROM chat.conversations \
          WHERE conversation_id = $1 AND NOT is_remote",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(None);
    };
    let body = entry.pointer("/signedRequest/body");
    let field = |name: &str| body.and_then(|body| body.get(name));
    let is_application = entry.get("$type").and_then(Value::as_str)
        == Some("blue.catbird.chat.defs#applicationEntry")
        || field("$type").and_then(Value::as_str)
            == Some("blue.catbird.chat.defs#applicationSendBody");
    let is_invite_redemption = entry.get("$type").and_then(Value::as_str)
        == Some("blue.catbird.chat.defs#inviteLinkRedemptionEntry")
        || field("$type").and_then(Value::as_str)
            == Some("blue.catbird.chat.defs#inviteLinkRedemptionBody");
    let generation = entry
        .get("generation")
        .or_else(|| entry.pointer("/next/generation"))
        .or_else(|| body.and_then(|body| body.pointer("/prior/generation")))
        .and_then(Value::as_i64)
        .unwrap_or(current_generation);
    let entry_sender: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT actor_did, actor_device_id \
           FROM chat.entries \
          WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(conversation_id)
    .bind(seq)
    .fetch_optional(&mut **tx)
    .await?;
    let json_actor_did = field("actorDid")
        .or_else(|| entry.get("actorDid"))
        .or_else(|| entry.get("senderDid"))
        .and_then(Value::as_str);
    let json_actor_device = field("actorDeviceId")
        .or_else(|| entry.get("actorDeviceId"))
        .or_else(|| entry.get("senderDeviceId"))
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok());
    let sender_did: Option<&str> = entry_sender
        .as_ref()
        .map(|(d, _)| d.as_str())
        .or(json_actor_did);
    let sender_device_id: Option<Uuid> = entry_sender
        .as_ref()
        .map(|(_, dev)| *dev)
        .or(json_actor_device);

    let mut active_leaf_count: i64 = 0;
    let mut candidates: Vec<(String, Uuid)> = if conversation_kind == "channel" {
        let active_member_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM chat.participants \
              WHERE conversation_id = $1 AND current_membership AND status = 'active'",
        )
        .bind(conversation_id)
        .fetch_one(&mut **tx)
        .await?;
        active_leaf_count = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM chat.member_devices \
              WHERE conversation_id = $1 AND generation = $2 AND active",
        )
        .bind(conversation_id)
        .bind(generation)
        .fetch_one(&mut **tx)
        .await?;
        let default_level = default_channel_push_level(active_member_count).as_str();
        let has_push_subs: bool =
            sqlx::query_scalar("SELECT to_regclass('chat.channel_push_subscriptions') IS NOT NULL")
                .fetch_one(&mut **tx)
                .await?;
        if has_push_subs {
            sqlx::query_as(
                "SELECT DISTINCT ai.recipient_did, ai.recipient_device_id \
                   FROM chat.application_intervals ai \
                   JOIN chat.participants p \
                     ON p.conversation_id = ai.conversation_id \
                    AND p.user_did = ai.recipient_did \
                    AND p.current_membership \
                   JOIN chat.push_gateway_bindings b \
                     ON b.user_did = ai.recipient_did AND b.device_id = ai.recipient_device_id \
                   LEFT JOIN chat.channel_push_subscriptions sub \
                     ON sub.user_did = ai.recipient_did \
                    AND sub.device_id = ai.recipient_device_id \
                    AND sub.conversation_id = ai.conversation_id \
                  WHERE ai.conversation_id = $1 AND ai.generation = $2 AND ai.start_seq <= $3 \
                    AND (ai.terminal_seq IS NULL OR $3 <= ai.terminal_seq) AND p.ds_did IS NULL \
                    AND COALESCE(sub.level, $6) = 'all' \
                    AND NOT ($4::text IS NOT NULL AND $5::uuid IS NOT NULL \
                             AND ai.recipient_did = $4 AND ai.recipient_device_id = $5) \
                  ORDER BY 1, 2",
            )
            .bind(conversation_id)
            .bind(generation)
            .bind(seq)
            .bind(sender_did)
            .bind(sender_device_id)
            .bind(default_level)
            .fetch_all(&mut **tx)
            .await?
        } else if should_emit_channel_wake(default_channel_push_level(active_member_count)) {
            sqlx::query_as(
                "SELECT DISTINCT ai.recipient_did, ai.recipient_device_id \
                   FROM chat.application_intervals ai \
                   JOIN chat.participants p \
                     ON p.conversation_id = ai.conversation_id \
                    AND p.user_did = ai.recipient_did \
                    AND p.current_membership \
                   JOIN chat.push_gateway_bindings b \
                     ON b.user_did = ai.recipient_did AND b.device_id = ai.recipient_device_id \
                  WHERE ai.conversation_id = $1 AND ai.generation = $2 AND ai.start_seq <= $3 \
                    AND (ai.terminal_seq IS NULL OR $3 <= ai.terminal_seq) AND p.ds_did IS NULL \
                    AND NOT ($4::text IS NOT NULL AND $5::uuid IS NOT NULL \
                             AND ai.recipient_did = $4 AND ai.recipient_device_id = $5) \
                  ORDER BY 1, 2",
            )
            .bind(conversation_id)
            .bind(generation)
            .bind(seq)
            .bind(sender_did)
            .bind(sender_device_id)
            .fetch_all(&mut **tx)
            .await?
        } else {
            Vec::new()
        }
    } else if is_application {
        sqlx::query_as(
            "SELECT DISTINCT ai.recipient_did, ai.recipient_device_id \
               FROM chat.application_intervals ai \
               JOIN chat.participants p \
                 ON p.conversation_id = ai.conversation_id AND p.user_did = ai.recipient_did \
               JOIN chat.push_gateway_bindings b \
                 ON b.user_did = ai.recipient_did AND b.device_id = ai.recipient_device_id \
              WHERE ai.conversation_id = $1 AND ai.generation = $2 AND ai.start_seq <= $3 \
                AND (ai.terminal_seq IS NULL OR $3 <= ai.terminal_seq) AND p.ds_did IS NULL \
                AND NOT ($4::text IS NOT NULL AND $5::uuid IS NOT NULL \
                         AND ai.recipient_did = $4 AND ai.recipient_device_id = $5) \
              ORDER BY 1, 2",
        )
        .bind(conversation_id)
        .bind(generation)
        .bind(seq)
        .bind(sender_did)
        .bind(sender_device_id)
        .fetch_all(&mut **tx)
        .await?
    } else {
        sqlx::query_as(
            "SELECT DISTINCT er.user_did, er.device_id \
               FROM chat.entry_recipients er \
               JOIN chat.participants p \
                 ON p.conversation_id = er.conversation_id AND p.user_did = er.user_did \
               JOIN chat.push_gateway_bindings b \
                 ON b.user_did = er.user_did AND b.device_id = er.device_id \
              WHERE er.conversation_id = $1 AND er.seq = $2 AND p.ds_did IS NULL \
                AND NOT ($3::text IS NOT NULL AND $4::uuid IS NOT NULL \
                         AND er.user_did = $3 AND er.device_id = $4) \
              ORDER BY 1, 2",
        )
        .bind(conversation_id)
        .bind(seq)
        .bind(sender_did)
        .bind(sender_device_id)
        .fetch_all(&mut **tx)
        .await?
    };
    candidates.retain(|(did, device)| {
        Some(did.as_str()) != sender_did || Some(*device) != sender_device_id
    });
    if candidates.is_empty() {
        return Ok(None);
    }
    let raw_ciphertext = if is_application {
        field("applicationMessage")
            .and_then(|message| message.get("bytes"))
            .and_then(|bytes| {
                bytes
                    .as_str()
                    .or_else(|| bytes.get("$bytes").and_then(Value::as_str))
            })
            .and_then(|encoded| {
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
                    .ok()
            })
    } else {
        None
    };
    let ciphertext = channel_wake_ciphertext(&conversation_kind, active_leaf_count, raw_ciphertext);
    Ok(Some(PreparedLocalWake {
        candidates,
        wake: PushWakeDispatch {
            wake_kind: if is_application {
                PushWakeKind::ApplicationMessage
            } else if is_invite_redemption {
                PushWakeKind::GroupJoinFulfillmentNeeded
            } else {
                PushWakeKind::ControlTransition
            },
            conversation_id,
            generation,
            seq,
            epoch: entry
                .pointer("/next/epoch")
                .or_else(|| body.and_then(|body| body.pointer("/prior/epoch")))
                .and_then(Value::as_i64)
                .unwrap_or(0),
            ciphertext,
        },
    }))
}

/// Capture local active leaf devices (excluding `exclude_did`, e.g., the redeemer)
/// to receive a `group_join_fulfillment_needed` wake (`PI-SEALED-WAKE-V2`, Spec §5.6).
pub async fn prepare_group_join_fulfillment_wake(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    generation: i64,
    seq: i64,
    epoch: i64,
    exclude_did: &str,
) -> Result<Option<PreparedLocalWake>, sqlx::Error> {
    if seq < 1 {
        return Ok(None);
    }
    let candidates: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT md.user_did, md.device_id \
           FROM chat.member_devices md \
           JOIN chat.participants p \
             ON p.conversation_id = md.conversation_id \
            AND p.user_did = md.user_did \
            AND p.current_membership \
           JOIN chat.push_gateway_bindings b \
             ON b.user_did = md.user_did AND b.device_id = md.device_id \
          WHERE md.conversation_id = $1 \
            AND md.generation = $2 \
            AND md.active \
            AND p.ds_did IS NULL \
            AND md.user_did <> $3 \
          ORDER BY 1, 2",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(exclude_did)
    .fetch_all(&mut **tx)
    .await?;
    if candidates.is_empty() {
        return Ok(None);
    }
    Ok(Some(PreparedLocalWake {
        candidates,
        wake: PushWakeDispatch {
            wake_kind: PushWakeKind::GroupJoinFulfillmentNeeded,
            conversation_id,
            generation,
            seq,
            epoch,
            ciphertext: None,
        },
    }))
}

/// Capture local active admin devices to receive a `group_join_request_pending`
/// wake on an off-coordinate `approvalRequired` knock (`PI-SEALED-WAKE-V2`, Spec §5.6).
/// `seq` MUST be the conversation's current head seq (`next_entry_seq - 1 >= 1`).
pub async fn prepare_group_join_request_pending_wake(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    generation: i64,
    seq: i64,
    epoch: i64,
) -> Result<Option<PreparedLocalWake>, sqlx::Error> {
    if seq < 1 {
        return Ok(None);
    }
    let candidates: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT d.user_did, d.device_id \
           FROM chat.participants p \
           JOIN chat.devices d \
             ON d.user_did = p.user_did \
           JOIN chat.push_gateway_bindings b \
             ON b.user_did = d.user_did AND b.device_id = d.device_id \
          WHERE p.conversation_id = $1 \
            AND p.current_membership \
            AND p.status = 'active' \
            AND p.role = 'admin' \
            AND p.ds_did IS NULL \
            AND d.status = 'active' \
            AND d.revoked_at IS NULL \
          ORDER BY 1, 2",
    )
    .bind(conversation_id)
    .fetch_all(&mut **tx)
    .await?;
    if candidates.is_empty() {
        return Ok(None);
    }
    Ok(Some(PreparedLocalWake {
        candidates,
        wake: PushWakeDispatch {
            wake_kind: PushWakeKind::GroupJoinRequestPending,
            conversation_id,
            generation,
            seq,
            epoch,
            ciphertext: None,
        },
    }))
}

/// Capture, inside the enrollment transaction, the account's other active
/// devices that can be woken, so they can alert their owner that `device_id`
/// enrolled and is waiting out the deny window. The new device is never woken.
/// The wake reuses the conversation wake shape: `conversationId` is the new
/// device's id, with generation `0`, seq `1` and epoch `0`.
pub async fn prepare_device_added_wake(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_did: &str,
    device_id: Uuid,
) -> Result<Option<PreparedLocalWake>, sqlx::Error> {
    let candidates: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT d.user_did, d.device_id \
           FROM chat.devices d \
           JOIN chat.push_gateway_bindings b \
             ON b.user_did = d.user_did AND b.device_id = d.device_id \
          WHERE d.user_did = $1 \
            AND d.device_id <> $2 \
            AND d.status = 'active' \
            AND d.revoked_at IS NULL \
          ORDER BY 1, 2",
    )
    .bind(user_did)
    .bind(device_id)
    .fetch_all(&mut **tx)
    .await?;
    if candidates.is_empty() {
        return Ok(None);
    }
    Ok(Some(PreparedLocalWake {
        candidates,
        wake: PushWakeDispatch {
            wake_kind: PushWakeKind::DeviceAdded,
            conversation_id: device_id,
            generation: 0,
            seq: 1,
            epoch: 0,
            ciphertext: None,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_deliver_jwt_binds_htm_htu_and_exact_http_body_sha256() {
        let mut key_bytes = [0u8; 32];
        key_bytes[31] = 7;
        let signing_key = P256SigningKey::from_bytes((&key_bytes).into()).expect("valid P-256 key");
        let client = PushGatewayClient::new_es256(
            "did:web:chat.catbird.blue#atproto_mls".to_string(),
            signing_key,
        );

        let gateway_url = "https://api.catbird.blue/xrpc/blue.catbird.push.deliver";
        let req_body: Deliver = Deliver {
            app_id: "blue.catbird.ios".into(),
            push_key: "pk_test_1234567890abcdef".into(),
            payload: WakePayload {
                wake_kind: WakePayloadWakeKind::ApplicationMessage,
                conversation_id: Uuid::nil().to_string().into(),
                generation: 1,
                seq: 42,
                epoch: 3,
                ciphertext: Some(Bytes(<[u8]>::to_vec(b"mls-private-message"))),
                extra_data: None,
            },
        };
        let body_bytes =
            catbird_server::atproto_conv::wire_json_bytes(&req_body).expect("serialize Deliver");
        let expected_sha = hex_lower(&Sha256::digest(&body_bytes));

        let jwt = client
            .mint_deliver_jwt("did:web:api.catbird.blue", gateway_url, &expected_sha)
            .expect("mint_deliver_jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("b64url header"))
                .expect("json header");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "atproto-push-wake+jwt");
        assert_eq!(header["kid"], "#atproto");

        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("b64url claims"))
                .expect("json claims");
        assert_eq!(claims["iss"], "did:web:chat.catbird.blue");
        assert_eq!(claims["aud"], "did:web:api.catbird.blue");
        assert_eq!(claims["lxm"], "blue.catbird.push.deliver");
        assert_eq!(claims["htm"], "POST");
        assert_eq!(claims["htu"], gateway_url);
        assert_eq!(claims["body_sha256"], expected_sha);
    }

    #[test]
    fn pinned_http_client_reuses_client_for_same_pin_and_misses_on_dns_change() {
        let mut key_bytes = [0u8; 32];
        key_bytes[31] = 9;
        let signing_key = P256SigningKey::from_bytes((&key_bytes).into()).expect("valid P-256 key");
        let client = PushGatewayClient::new_es256(
            "did:web:chat.catbird.blue#atproto_mls".to_string(),
            signing_key,
        );

        let ip_a: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let ip_b: SocketAddr = "198.51.100.11:443".parse().unwrap();
        let ip_c: SocketAddr = "198.51.100.12:443".parse().unwrap();

        let first = client
            .pinned_http_client("push.catbird.blue", &[ip_a, ip_b])
            .expect("build initial pinned client");
        let second = client
            .pinned_http_client("push.catbird.blue", &[ip_b, ip_a])
            .expect("reuse pinned client regardless of DNS round-robin order");
        assert!(
            Arc::ptr_eq(&first, &second),
            "repeated pinned dispatches for the same host and IP set must reuse the pooled client"
        );

        let cloned_gateway_client = client.clone();
        let via_clone = cloned_gateway_client
            .pinned_http_client("push.catbird.blue", &[ip_a, ip_b])
            .expect("cloned PushGatewayClient shares pinned client cache");
        assert!(Arc::ptr_eq(&first, &via_clone));

        let rotated = client
            .pinned_http_client("push.catbird.blue", &[ip_a, ip_c])
            .expect("build new client when DNS IP changes");
        assert!(
            !Arc::ptr_eq(&first, &rotated),
            "a DNS IP change must miss the pinned client cache"
        );

        let other_host = client
            .pinned_http_client("push-alt.catbird.blue", &[ip_a, ip_b])
            .expect("build distinct client for another host");
        assert!(
            !Arc::ptr_eq(&first, &other_host),
            "a different host with the same IP must not share a pinned client"
        );
    }

    #[tokio::test]
    async fn pinned_push_gateway_client_ignores_env_proxies() {
        let mut key_bytes = [0u8; 32];
        key_bytes[31] = 11;
        let signing_key = P256SigningKey::from_bytes((&key_bytes).into()).expect("valid P-256 key");
        let gateway_client = PushGatewayClient::new_es256(
            "did:web:chat.catbird.blue#atproto_mls".to_string(),
            signing_key,
        );
        let host = "push-gateway-proxy-test.example";
        crate::push_gateway::ssrf::test_support::assert_pinned_client_ignores_env_proxies(
            host,
            |target_addr| {
                gateway_client
                    .pinned_http_client(host, &[target_addr])
                    .expect("build pinned push gateway client")
                    .as_ref()
                    .clone()
            },
        )
        .await;
    }

    #[test]
    fn channel_push_level_defaults_and_content_free_threshold() {
        assert_eq!(ChannelPushLevel::parse("all"), Some(ChannelPushLevel::All));
        assert_eq!(
            ChannelPushLevel::parse("mentions"),
            Some(ChannelPushLevel::Mentions)
        );
        assert_eq!(
            ChannelPushLevel::parse("muted"),
            Some(ChannelPushLevel::Muted)
        );
        assert_eq!(ChannelPushLevel::parse("invalid"), None);

        assert_eq!(default_channel_push_level(0), ChannelPushLevel::All);
        assert_eq!(default_channel_push_level(50), ChannelPushLevel::All);
        assert_eq!(default_channel_push_level(51), ChannelPushLevel::Mentions);

        assert!(should_emit_channel_wake(ChannelPushLevel::All));
        assert!(!should_emit_channel_wake(ChannelPushLevel::Mentions));
        assert!(!should_emit_channel_wake(ChannelPushLevel::Muted));

        assert!(channel_wake_ciphertext("channel", 100, Some(vec![1, 2])).is_some());
        assert!(channel_wake_ciphertext("channel", 101, Some(vec![1, 2])).is_none());
        assert!(channel_wake_ciphertext("group", 500, Some(vec![1, 2])).is_some());
        assert!(channel_wake_ciphertext("direct", 500, Some(vec![1, 2])).is_some());
    }
}
