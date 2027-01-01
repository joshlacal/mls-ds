//! Axum HTTP router and handlers for `archive-indexer`:
//! - `GET  /health`
//! - `POST /xrpc/blue.catbird.partridge.putChannelArchiveBatch`
//! - `GET  /xrpc/blue.catbird.partridge.getChannelArchivePage`
//! - `POST /xrpc/blue.catbird.partridge.purgeChannelArchive`

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use petrel_catbird::generated::blue::catbird::partridge::{
    defs::{SealedMessage, SpaceBatchRedaction},
    get_channel_archive_page::{ChannelArchiveEntry, ChannelEraLinkView, Output as GetPageOutput},
    put_channel_archive_batch::{Input as PutBatchInput, Output as PutBatchOutput},
};
use petrel_core::{Bytes as PetrelBytes, Datetime, Did, ToValue};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    config::{validate_bare_did, Config, MAX_ITEM_JSON_BYTES},
    crypto::{
        compute_batch_sha256, decode_atproto_bytes_value, parse_canonical_uuid_v4,
        verify_account_deleted_entry, verify_archive_bearer_token,
        verify_author_redaction_signature, verify_ed25519_strict, verify_item_i13_prefilter,
        verify_writer_key_id, writer_batch_signing_bytes, VerifiedArchiveToken,
    },
    error::IndexerError,
    keys::SequencerKeyResolver,
    store::{
        ArchiveStore, MessageAuthorInfo, NewArchiveItem, NewEraLink, PageQuery, PutBatchParams,
        VerifiedRedactionOp,
    },
};

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_PAGE_LIMIT: i64 = 100;
const DEFAULT_PAGE_LIMIT: i64 = 50;
const RATE_LIMIT_WINDOW_SECS: i64 = 60;
const RATE_LIMIT_MAX_BUCKETS: usize = 32_768;
const PURGE_BODY_LIMIT_BYTES: usize = 128 * 1024;

#[derive(Default)]
struct WriteRateLimiter {
    windows: HashMap<(String, String), (i64, u32)>,
}

impl WriteRateLimiter {
    fn check(
        &mut self,
        conversation_id: &str,
        writer_did: &str,
        now_secs: i64,
        max_per_min: u32,
    ) -> Result<(), IndexerError> {
        if self.windows.len() >= RATE_LIMIT_MAX_BUCKETS {
            self.windows
                .retain(|_, (start, _)| now_secs.saturating_sub(*start) < RATE_LIMIT_WINDOW_SECS);
        }
        let key = (conversation_id.to_owned(), writer_did.to_owned());
        let entry = self.windows.entry(key).or_insert((now_secs, 0));
        if now_secs.saturating_sub(entry.0) >= RATE_LIMIT_WINDOW_SECS {
            *entry = (now_secs, 1);
            return Ok(());
        }
        if entry.1 >= max_per_min {
            let remaining =
                (RATE_LIMIT_WINDOW_SECS - now_secs.saturating_sub(entry.0)).max(1) as u64;
            return Err(IndexerError::RateLimited {
                retry_after_secs: remaining,
            });
        }
        entry.1 += 1;
        Ok(())
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: ArchiveStore,
    pub keys: Arc<dyn SequencerKeyResolver>,
    rate_limiter: Arc<Mutex<WriteRateLimiter>>,
}

impl AppState {
    pub fn new(config: Config, store: ArchiveStore, keys: Arc<dyn SequencerKeyResolver>) -> Self {
        Self {
            config: Arc::new(config),
            store,
            keys,
            rate_limiter: Arc::new(Mutex::new(WriteRateLimiter::default())),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let max_batch_bytes = state.config.max_batch_bytes;
    Router::new()
        .route("/health", get(handle_health))
        .route(
            "/xrpc/blue.catbird.partridge.putChannelArchiveBatch",
            post(handle_put_batch).layer(DefaultBodyLimit::max(max_batch_bytes)),
        )
        .route(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage",
            get(handle_get_page),
        )
        .route(
            "/xrpc/blue.catbird.partridge.purgeChannelArchive",
            post(handle_purge).layer(DefaultBodyLimit::max(PURGE_BODY_LIMIT_BYTES)),
        )
        .with_state(state)
}

async fn handle_health(State(state): State<AppState>) -> Response {
    match state.store.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "service": "catbird-archive-indexer",
                "serviceDid": state.config.service_did,
                "version": env!("CARGO_PKG_VERSION"),
            })),
        )
            .into_response(),
        Err(err) => err.into_response(),
    }
}

async fn handle_put_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match put_batch_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn put_batch_inner(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, IndexerError> {
    if body.is_empty() || body.len() > state.config.max_batch_bytes {
        return Err(IndexerError::InvalidRequest(
            "batch payload size out of bounds".into(),
        ));
    }
    let input: PutBatchInput = petrel_core::from_json_strict(body).map_err(|e| {
        IndexerError::InvalidRequest(format!("invalid putChannelArchiveBatch JSON: {e}"))
    })?;

    let conversation_id = parse_canonical_uuid_v4(&input.conversation_id)?;
    let writer_device_id = parse_canonical_uuid_v4(&input.writer_device_id)?;
    if !(0..=MAX_SAFE_INTEGER).contains(&input.generation)
        || !(0..=MAX_SAFE_INTEGER).contains(&input.era_id)
        || !(0..=MAX_SAFE_INTEGER).contains(&input.epoch)
        || !(1..=MAX_SAFE_INTEGER).contains(&input.first_seq)
    {
        return Err(IndexerError::InvalidRequest(
            "coordinate integer out of range".into(),
        ));
    }
    if input.items.is_empty() || input.items.len() > 256 {
        return Err(IndexerError::InvalidRequest(
            "items length must be 1..=256".into(),
        ));
    }

    let now = Utc::now();
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = verify_archive_bearer_token(
        auth_header,
        &state.config,
        state.keys.as_ref(),
        conversation_id,
        input.generation,
        now.timestamp(),
    )
    .await?;

    // Bind JWT `did` and `deviceId` strictly to `writerDid` and `writerDeviceId`.
    if token.member_did != input.writer_did.as_str() || token.actor_device_id != writer_device_id {
        return Err(IndexerError::NotAuthorized(
            "token did/deviceId does not match batch writerDid/writerDeviceId".into(),
        ));
    }

    // Per-writer rate limiting before expensive cryptographic checks on items.
    {
        let mut limiter = state.rate_limiter.lock().unwrap_or_else(|e| e.into_inner());
        limiter.check(
            &input.conversation_id,
            input.writer_did.as_str(),
            now.timestamp(),
            state.config.max_writes_per_minute_per_writer,
        )?;
    }

    // Verify writerKeyId thumbprint, batchSha256, and strict Ed25519 writerSignature.
    let writer_pk = verify_writer_key_id(
        input.writer_transport_pubkey.0.as_slice(),
        &input.writer_key_id,
    )?;
    let declared_batch_sha: [u8; 32] = input
        .batch_sha256
        .0
        .as_slice()
        .try_into()
        .map_err(|_| IndexerError::InvalidRequest("batchSha256 must be 32 bytes".into()))?;
    let writer_sig: [u8; 64] = input
        .writer_signature
        .0
        .as_slice()
        .try_into()
        .map_err(|_| IndexerError::InvalidSignature("writerSignature must be 64 bytes".into()))?;

    let computed_sha = compute_batch_sha256(&input.items, input.era_link.as_ref());
    if computed_sha != declared_batch_sha {
        return Err(IndexerError::BatchHashMismatch);
    }

    let is_witness = input.is_witness.unwrap_or(false);
    let sig_transcript = writer_batch_signing_bytes(
        &input.conversation_id,
        input.generation,
        input.era_id,
        input.epoch,
        input.first_seq,
        input.writer_did.as_str(),
        &input.writer_device_id,
        is_witness,
        &declared_batch_sha,
    );
    verify_ed25519_strict(&writer_pk, &sig_transcript, &writer_sig)?;

    // Validate optional eraLink.
    let new_era_link = match &input.era_link {
        Some(link) => {
            if link.era_id < 1
                || link.opening_epoch < 1
                || !(16..=4096).contains(&link.ciphertext.0.as_slice().len())
            {
                return Err(IndexerError::InvalidRequest(
                    "invalid eraLink fields".into(),
                ));
            }
            // A batch carries the link of its own era, opened no later than the batch's epoch.
            if link.era_id != input.era_id || link.opening_epoch > input.epoch {
                return Err(IndexerError::InvalidRequest(
                    "eraLink does not belong to the batch era".into(),
                ));
            }
            Some(NewEraLink {
                era_id: link.era_id,
                opening_epoch: link.opening_epoch,
                ciphertext: link.ciphertext.0.as_slice().to_vec(),
            })
        }
        None => None,
    };

    // Pre-filter every item's I13 receipt + verify firstSeq and distinct seqs.
    let mut seen_seqs = BTreeSet::new();
    let mut min_seq = i64::MAX;
    let mut verified_items = Vec::with_capacity(input.items.len());
    for item in &input.items {
        let (seq, author_did, original_author_pk) = verify_item_i13_prefilter(
            item,
            &input.conversation_id,
            input.generation,
            input.epoch,
            input.writer_did.as_str(),
            &writer_pk,
            is_witness,
            &token,
            state.keys.as_ref(),
        )
        .await?;
        if !seen_seqs.insert(seq) {
            return Err(IndexerError::InvalidRequest(
                "duplicate seq inside putChannelArchiveBatch".into(),
            ));
        }
        if seq < min_seq {
            min_seq = seq;
        }
        let item_json = wire_json_bytes(item)
            .map_err(|e| IndexerError::Internal(format!("serialize item: {e}")))?;
        if item_json.len() > MAX_ITEM_JSON_BYTES {
            return Err(IndexerError::InvalidRequest(
                "archive item is too large".into(),
            ));
        }
        verified_items.push(NewArchiveItem {
            seq,
            message_id: item.message_id.clone(),
            author_did,
            sender_transport_pubkey: original_author_pk,
            item_json,
        });
    }
    if min_seq != input.first_seq {
        return Err(IndexerError::InvalidRequest(
            "firstSeq must equal the smallest item seq in the batch".into(),
        ));
    }

    // Verify any inline signed author redactions attached to this batch.
    let mut verified_redactions = Vec::new();
    if let Some(redactions) = &input.redactions {
        if redactions.is_empty() || redactions.len() > 256 {
            return Err(IndexerError::InvalidRequest(
                "redactions length must be 1..=256".into(),
            ));
        }
        for red in redactions {
            let op =
                verify_inline_redaction(state, &input.conversation_id, &token, &writer_pk, red)
                    .await?;
            verified_redactions.push(op);
        }
    }

    let outcome = state
        .store
        .put_batch(
            &state.config,
            &PutBatchParams {
                conversation_id: &input.conversation_id,
                generation: input.generation,
                era_id: input.era_id,
                epoch: input.epoch,
                first_seq: input.first_seq,
                sequencer_did: &token.sequencer_did,
                writer_did: input.writer_did.as_str(),
                writer_device_id: &input.writer_device_id,
                is_witness,
                batch_sha256: &declared_batch_sha,
                writer_signature: &writer_sig,
                items: &verified_items,
                era_link: new_era_link.as_ref(),
                redactions: &verified_redactions,
                now,
            },
        )
        .await?;

    let mut out = PutBatchOutput::new(outcome.stored, outcome.item_count);
    if outcome.purged_count > 0 || input.redactions.is_some() {
        out.purged_count = Some(outcome.purged_count);
    }
    json_ok_value(&out)
}

async fn verify_inline_redaction(
    state: &AppState,
    conversation_id: &str,
    token: &VerifiedArchiveToken,
    writer_pk: &[u8; 32],
    red: &SpaceBatchRedaction,
) -> Result<VerifiedRedactionOp, IndexerError> {
    if red.message_id.is_empty() || red.message_id.len() > 128 {
        return Err(IndexerError::InvalidRequest(
            "invalid redaction.messageId".into(),
        ));
    }
    let pk_bytes = red
        .redaction
        .transport_pubkey
        .as_ref()
        .map(|b| b.0.as_slice())
        .ok_or_else(|| {
            IndexerError::InvalidSignature("author redaction requires transportPubkey".into())
        })?;
    let sig_bytes = red
        .redaction
        .sig
        .as_ref()
        .map(|b| b.0.as_slice())
        .ok_or_else(|| IndexerError::InvalidSignature("author redaction requires sig".into()))?;

    // Check against cached message author/key OR the authenticated writer's own key.
    let cached = state
        .store
        .lookup_message_author_keys(conversation_id, &red.message_id)
        .await?;
    let (author_did, generations) = if let Some(found) = cached
        .iter()
        .find(|info| info.sender_transport_pubkey.as_slice() == pk_bytes)
    {
        (
            found.author_did.clone(),
            generations_attesting_key(&cached, &found.author_did, pk_bytes),
        )
    } else if pk_bytes == writer_pk {
        (token.member_did.clone(), BTreeSet::from([token.generation]))
    } else {
        return Err(IndexerError::NotAuthorized(
            "redaction transportPubkey is not bound to the message author".into(),
        ));
    };

    verify_author_redaction_signature(
        &author_did,
        conversation_id,
        &red.message_id,
        pk_bytes,
        sig_bytes,
    )?;

    Ok(VerifiedRedactionOp {
        author_did,
        message_id: red.message_id.clone(),
        generations,
    })
}

/// Generations in which a verified receipt bound `transport_pubkey` to `author_did`.
fn generations_attesting_key(
    cached: &[MessageAuthorInfo],
    author_did: &str,
    transport_pubkey: &[u8],
) -> BTreeSet<i64> {
    cached
        .iter()
        .filter(|info| {
            info.author_did == author_did
                && info.sender_transport_pubkey.as_slice() == transport_pubkey
        })
        .map(|info| info.generation)
        .collect()
}

async fn handle_get_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    match get_page_inner(&state, &headers, raw_query.as_deref()).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

struct ParsedPageQuery {
    conversation_id: uuid::Uuid,
    conversation_id_str: String,
    generation: i64,
    before_seq: Option<i64>,
    after_seq: Option<i64>,
    era_id: Option<i64>,
    limit: i64,
}

fn parse_page_query(raw: Option<&str>) -> Result<ParsedPageQuery, IndexerError> {
    let mut conversation_id = None;
    let mut generation = None;
    let mut before_seq = None;
    let mut after_seq = None;
    let mut era_id = None;
    let mut limit = None;

    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "conversationId" if conversation_id.is_none() => {
                let uuid = parse_canonical_uuid_v4(&value)?;
                conversation_id = Some((uuid, value.into_owned()));
            }
            "generation" if generation.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(|| IndexerError::InvalidRequest("invalid generation".into()))?;
                generation = Some(n);
            }
            "beforeSeq" if before_seq.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(|| IndexerError::InvalidRequest("invalid beforeSeq".into()))?;
                before_seq = Some(n);
            }
            "afterSeq" if after_seq.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(|| IndexerError::InvalidRequest("invalid afterSeq".into()))?;
                after_seq = Some(n);
            }
            "eraId" if era_id.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (0..=MAX_SAFE_INTEGER).contains(n))
                    .ok_or_else(|| IndexerError::InvalidRequest("invalid eraId".into()))?;
                era_id = Some(n);
            }
            "limit" if limit.is_none() => {
                let n = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=MAX_PAGE_LIMIT).contains(n))
                    .ok_or_else(|| IndexerError::InvalidRequest("limit must be 1..=100".into()))?;
                limit = Some(n);
            }
            _ => {
                return Err(IndexerError::InvalidRequest(format!(
                    "unexpected or duplicate query parameter '{key}'"
                )));
            }
        }
    }

    let (conversation_id, conversation_id_str) = conversation_id
        .ok_or_else(|| IndexerError::InvalidRequest("missing conversationId".into()))?;
    let generation =
        generation.ok_or_else(|| IndexerError::InvalidRequest("missing generation".into()))?;
    if let (Some(before), Some(after)) = (before_seq, after_seq) {
        if after >= before {
            return Err(IndexerError::InvalidRequest(
                "afterSeq must be strictly less than beforeSeq".into(),
            ));
        }
    }

    Ok(ParsedPageQuery {
        conversation_id,
        conversation_id_str,
        generation,
        before_seq,
        after_seq,
        era_id,
        limit: limit.unwrap_or(DEFAULT_PAGE_LIMIT),
    })
}

async fn get_page_inner(
    state: &AppState,
    headers: &HeaderMap,
    raw_query: Option<&str>,
) -> Result<Response, IndexerError> {
    let parsed = parse_page_query(raw_query)?;
    let now = Utc::now();
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = verify_archive_bearer_token(
        auth_header,
        &state.config,
        state.keys.as_ref(),
        parsed.conversation_id,
        parsed.generation,
        now.timestamp(),
    )
    .await?;

    let page = state
        .store
        .get_page(&PageQuery {
            conversation_id: &parsed.conversation_id_str,
            generation: parsed.generation,
            sequencer_did: &token.sequencer_did,
            before_seq: parsed.before_seq,
            after_seq: parsed.after_seq,
            era_id: parsed.era_id,
            limit: parsed.limit,
        })
        .await?;

    let mut entries = Vec::with_capacity(page.rows.len());
    for row in page.rows {
        let item: SealedMessage = petrel_core::from_json_strict(&row.item_json)
            .map_err(|e| IndexerError::Internal(format!("corrupt stored sealedMessage: {e}")))?;
        let writer_did = Did::parse(&row.writer_did)
            .map_err(|e| IndexerError::Internal(format!("corrupt stored writerDid: {e}")))?;
        let received_at = Datetime::parse(&row.received_at)
            .map_err(|e| IndexerError::Internal(format!("corrupt stored receivedAt: {e}")))?;
        let mut entry = ChannelArchiveEntry::new(
            row.conversation_id,
            row.generation,
            row.era_id,
            row.epoch,
            row.first_seq,
            writer_did,
            row.writer_device_id,
            item,
            received_at,
        );
        entry.is_witness = Some(row.is_witness);
        entry.batch_sha256 = Some(PetrelBytes(row.batch_sha256));
        entry.writer_signature = Some(PetrelBytes(row.writer_signature));
        entries.push(entry);
    }

    let mut out = GetPageOutput::new(entries, page.has_more);
    if !page.era_links.is_empty() {
        out.era_links = Some(
            page.era_links
                .into_iter()
                .map(|link| {
                    ChannelEraLinkView::new(
                        link.generation,
                        link.era_id,
                        link.opening_epoch,
                        PetrelBytes(link.ciphertext),
                    )
                })
                .collect(),
        );
    }
    out.next_before_seq = page.next_before_seq;
    out.next_after_seq = page.next_after_seq;

    json_ok_value(&out)
}

/// Request body for standalone `POST /xrpc/blue.catbird.partridge.purgeChannelArchive`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PurgeRequest {
    #[serde(default)]
    account_deleted_entry: Option<Value>,
    #[serde(default)]
    author_redaction: Option<StandaloneAuthorRedaction>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StandaloneAuthorRedaction {
    conversation_id: String,
    #[serde(default)]
    generation: Option<i64>,
    author_did: String,
    message_id: String,
    transport_pubkey: Value,
    sig: Value,
}

async fn handle_purge(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    match purge_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn purge_inner(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, IndexerError> {
    let req: PurgeRequest = serde_json::from_slice(body)
        .map_err(|e| IndexerError::InvalidRequest(format!("invalid purge payload: {e}")))?;
    if req.account_deleted_entry.is_none() && req.author_redaction.is_none() {
        return Err(IndexerError::InvalidRequest(
            "must supply accountDeletedEntry or authorRedaction".into(),
        ));
    }

    let now = Utc::now();
    let mut total_purged: i64 = 0;

    if let Some(entry_val) = &req.account_deleted_entry {
        let verified =
            verify_account_deleted_entry(entry_val, &state.config, state.keys.as_ref()).await?;
        total_purged += state
            .store
            .purge_deleted_account(
                &verified.conversation_id.hyphenated().to_string(),
                &verified.sequencer_did,
                &verified.deleted_did,
                now,
            )
            .await?;
    }

    if let Some(red) = &req.author_redaction {
        let conversation_id = parse_canonical_uuid_v4(&red.conversation_id)?;
        validate_bare_did(&red.author_did)
            .map_err(|_| IndexerError::InvalidRequest("invalid authorDid".into()))?;
        if red.message_id.is_empty() || red.message_id.len() > 128 {
            return Err(IndexerError::InvalidRequest("invalid messageId".into()));
        }
        let pk_bytes = decode_atproto_bytes_value(&red.transport_pubkey).ok_or_else(|| {
            IndexerError::InvalidSignature("invalid transportPubkey bytes".into())
        })?;
        let sig_bytes = decode_atproto_bytes_value(&red.sig)
            .ok_or_else(|| IndexerError::InvalidSignature("invalid sig bytes".into()))?;

        // Verify signature AND key ownership: either the key matches the cached message's
        // `senderTransportPubkey` for `authorDid`, OR the caller carries a valid channel
        // archive token whose `did == authorDid`, issued by the token generation's pinned
        // sequencer (checked in the purge transaction) and limited to that generation.
        let cached = state
            .store
            .lookup_message_author_keys(&red.conversation_id, &red.message_id)
            .await?;
        let mut generations = generations_attesting_key(&cached, &red.author_did, &pk_bytes);
        let mut token_authority = None;
        if generations.is_empty() {
            let auth_header = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            // Allow token-backed pre-emptive redaction for an author before message arrives,
            // requiring a valid channel token matching `(conversationId, authorDid)`.
            let expected_generation = red
                .generation
                .filter(|g| (0..=MAX_SAFE_INTEGER).contains(g))
                .unwrap_or(0);
            let token = verify_archive_bearer_token(
                auth_header,
                &state.config,
                state.keys.as_ref(),
                conversation_id,
                expected_generation,
                now.timestamp(),
            )
            .await
            .map_err(|_| {
                IndexerError::NotAuthorized(
                    "authorRedaction key does not match cached message author".into(),
                )
            })?;
            if token.member_did != red.author_did {
                return Err(IndexerError::NotAuthorized(
                    "token did does not match authorDid".into(),
                ));
            }
            generations.insert(token.generation);
            token_authority = Some((token.generation, token.sequencer_did));
        }

        verify_author_redaction_signature(
            &red.author_did,
            &red.conversation_id,
            &red.message_id,
            &pk_bytes,
            &sig_bytes,
        )?;
        total_purged += state
            .store
            .purge_author_message(
                &red.conversation_id,
                &VerifiedRedactionOp {
                    author_did: red.author_did.clone(),
                    message_id: red.message_id.clone(),
                    generations,
                },
                token_authority
                    .as_ref()
                    .map(|(generation, sequencer)| (*generation, sequencer.as_str())),
                now,
            )
            .await?;
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "purged": true,
            "purgedCount": total_purged,
        })),
    )
        .into_response())
}

pub fn wire_json_value<T: ToValue>(dto: &T) -> serde_json::Result<Value> {
    fn project(value: petrel_core::Value) -> serde_json::Result<Value> {
        match value {
            petrel_core::Value::Bytes(bytes) => Ok(json!({"$bytes": STANDARD.encode(bytes)})),
            petrel_core::Value::Array(items) => items
                .into_iter()
                .map(project)
                .collect::<Result<Vec<_>, _>>()
                .map(Into::into),
            petrel_core::Value::Object(entries) => entries
                .into_iter()
                .map(|(k, v)| Ok((k, project(v)?)))
                .collect::<Result<serde_json::Map<_, _>, _>>()
                .map(Into::into),
            scalar => serde_json::to_value(scalar),
        }
    }
    project(dto.to_value().map_err(serde::ser::Error::custom)?)
}

pub fn wire_json_bytes<T: ToValue>(dto: &T) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&wire_json_value(dto)?)
}

fn json_ok_value<T: ToValue>(dto: &T) -> Result<Response, IndexerError> {
    let bytes = wire_json_bytes(dto)
        .map_err(|e| IndexerError::Internal(format!("JSON encode failed: {e}")))?;
    let mut response = (StatusCode::OK, bytes).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}
