//! Dedicated SQLite WAL store for `archive-indexer` (zero shared DB access with `mls-ds`).
//!
//! Tuned for `netcup`'s `MemoryHigh=384M` / `MemoryMax=512M` systemd cgroup cap and
//! `< 250 ms` p95 50-message scrollback across 1,000+ writers via covering primary-key
//! and era-seq B-tree indexes.

use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    time::Duration,
};

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    Row as _, Sqlite, SqlitePool, Transaction,
};

use crate::{
    config::{
        Config, MAX_ERA_LINKS_PER_WRITER, MAX_ERA_LINK_CANDIDATES_PER_ERA, MAX_PAGE_ERA_LINKS,
        MAX_PAGE_ITEM_BYTES, MAX_WITNESSES_PER_SEQ,
    },
    error::IndexerError,
};

/// Takes the write lock up front. A deferred transaction that reads before it writes fails
/// with `SQLITE_BUSY_SNAPSHOT` under concurrent writers, which `busy_timeout` never retries.
const BEGIN_WRITE: &str = "BEGIN IMMEDIATE";

#[derive(Clone)]
pub struct ArchiveStore {
    pool: SqlitePool,
}

#[derive(Debug, Clone)]
pub struct NewArchiveItem {
    pub seq: i64,
    pub message_id: String,
    pub author_did: String,
    pub sender_transport_pubkey: [u8; 32],
    pub item_json: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NewEraLink {
    pub era_id: i64,
    pub opening_epoch: i64,
    pub ciphertext: Vec<u8>,
}

/// A signature-checked author redaction and the generations it may purge.
///
/// A receipt attests an author's key only within its own generation, and a membership token
/// speaks only for the generation it names, so neither may purge another generation.
#[derive(Debug, Clone)]
pub struct VerifiedRedactionOp {
    pub author_did: String,
    pub message_id: String,
    pub generations: BTreeSet<i64>,
}

#[derive(Debug, Clone)]
pub struct PutBatchParams<'a> {
    pub conversation_id: &'a str,
    pub generation: i64,
    pub era_id: i64,
    pub epoch: i64,
    pub first_seq: i64,
    pub sequencer_did: &'a str,
    pub writer_did: &'a str,
    pub writer_device_id: &'a str,
    pub is_witness: bool,
    pub batch_sha256: &'a [u8; 32],
    pub writer_signature: &'a [u8; 64],
    pub items: &'a [NewArchiveItem],
    pub era_link: Option<&'a NewEraLink>,
    pub redactions: &'a [VerifiedRedactionOp],
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PutBatchOutcome {
    pub stored: bool,
    pub item_count: i64,
    pub purged_count: i64,
}

#[derive(Debug, Clone)]
pub struct StoredArchiveRow {
    pub conversation_id: String,
    pub generation: i64,
    pub era_id: i64,
    pub epoch: i64,
    pub first_seq: i64,
    pub seq: i64,
    pub writer_did: String,
    pub writer_device_id: String,
    pub is_witness: bool,
    pub batch_sha256: Vec<u8>,
    pub writer_signature: Vec<u8>,
    pub item_json: Vec<u8>,
    pub received_at: String,
}

#[derive(Debug, Clone)]
pub struct StoredEraLink {
    pub generation: i64,
    pub era_id: i64,
    pub opening_epoch: i64,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PageQuery<'a> {
    pub conversation_id: &'a str,
    pub generation: i64,
    pub sequencer_did: &'a str,
    pub before_seq: Option<i64>,
    pub after_seq: Option<i64>,
    pub era_id: Option<i64>,
    pub limit: i64,
}

#[derive(Debug, Clone)]
pub struct PageResult {
    pub rows: Vec<StoredArchiveRow>,
    pub era_links: Vec<StoredEraLink>,
    pub next_before_seq: Option<i64>,
    pub next_after_seq: Option<i64>,
    pub has_more: bool,
}

#[derive(Debug, Clone)]
pub struct MessageAuthorInfo {
    pub generation: i64,
    pub author_did: String,
    pub sender_transport_pubkey: [u8; 32],
}

impl ArchiveStore {
    /// Open (or create) the dedicated SQLite WAL database at `db_path` with
    /// memory-bounded PRAGMAs and run idempotent schema DDL.
    pub async fn open(db_path: &Path, max_conns: u32) -> Result<Self, String> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create data dir '{}': {e}", parent.display()))?;
        }
        let options = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true)
            .pragma("temp_store", "MEMORY")
            .pragma("cache_size", "-4096")
            .pragma("mmap_size", "0")
            .pragma("wal_autocheckpoint", "1000");

        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns.clamp(1, 32))
            .connect_with(options)
            .await
            .map_err(|e| format!("failed to open archive-indexer SQLite WAL: {e}"))?;

        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    async fn init_schema(&self) -> Result<(), String> {
        let statements = [
            "CREATE TABLE IF NOT EXISTS channel_sequencers (
                conversation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                sequencer_did TEXT NOT NULL,
                pinned_at TEXT NOT NULL,
                PRIMARY KEY (conversation_id, generation)
            )",
            "CREATE TABLE IF NOT EXISTS archive_entries (
                conversation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                writer_did TEXT NOT NULL,
                era_id INTEGER NOT NULL,
                epoch INTEGER NOT NULL,
                first_seq INTEGER NOT NULL,
                writer_device_id TEXT NOT NULL,
                is_witness INTEGER NOT NULL DEFAULT 0,
                author_did TEXT NOT NULL,
                sender_transport_pubkey BLOB NOT NULL,
                message_id TEXT NOT NULL,
                batch_sha256 BLOB NOT NULL,
                writer_signature BLOB NOT NULL,
                item_json BLOB NOT NULL,
                item_bytes INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (conversation_id, generation, seq, writer_did)
            )",
            "CREATE INDEX IF NOT EXISTS idx_archive_entries_era_seq
                ON archive_entries (conversation_id, generation, era_id, seq, writer_did)",
            "CREATE INDEX IF NOT EXISTS idx_archive_entries_author_msg
                ON archive_entries (conversation_id, author_did, message_id)",
            "CREATE INDEX IF NOT EXISTS idx_archive_entries_writer
                ON archive_entries (conversation_id, writer_did)",
            "CREATE INDEX IF NOT EXISTS idx_archive_entries_msg
                ON archive_entries (conversation_id, message_id)",
            "CREATE TABLE IF NOT EXISTS writer_quotas (
                conversation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                writer_did TEXT NOT NULL,
                entry_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (conversation_id, generation, writer_did)
            )",
            "CREATE TABLE IF NOT EXISTS era_links (
                conversation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                writer_did TEXT NOT NULL,
                era_id INTEGER NOT NULL,
                opening_epoch INTEGER NOT NULL,
                ciphertext BLOB NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (conversation_id, generation, writer_did, era_id)
            )",
            "CREATE TABLE IF NOT EXISTS purged_messages (
                conversation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                author_did TEXT NOT NULL,
                message_id TEXT NOT NULL,
                purged_at TEXT NOT NULL,
                PRIMARY KEY (conversation_id, generation, author_did, message_id)
            )",
            "CREATE TABLE IF NOT EXISTS purged_accounts (
                conversation_id TEXT NOT NULL,
                sequencer_did TEXT NOT NULL,
                deleted_did TEXT NOT NULL,
                purged_at TEXT NOT NULL,
                PRIMARY KEY (conversation_id, sequencer_did, deleted_did)
            )",
        ];
        for sql in statements {
            sqlx::query(sql)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("schema init failed: {e}"))?;
        }
        Ok(())
    }

    pub async fn health_check(&self) -> Result<(), IndexerError> {
        let one: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
        if one == 1 {
            Ok(())
        } else {
            Err(IndexerError::Internal(
                "unexpected sqlite health response".into(),
            ))
        }
    }

    /// Look up the cached original author DID and sender transport public key for
    /// `(conversation_id, message_id)` so author redactions can verify key ownership.
    pub async fn lookup_message_author_keys(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<Vec<MessageAuthorInfo>, IndexerError> {
        let rows = sqlx::query(
            "SELECT DISTINCT generation, author_did, sender_transport_pubkey
               FROM archive_entries
              WHERE conversation_id = ?1 AND message_id = ?2",
        )
        .bind(conversation_id)
        .bind(message_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let author_did: String = row.get("author_did");
            let pk_bytes: Vec<u8> = row.get("sender_transport_pubkey");
            if let Ok(pk) = <[u8; 32]>::try_from(pk_bytes.as_slice()) {
                out.push(MessageAuthorInfo {
                    generation: row.get("generation"),
                    author_did,
                    sender_transport_pubkey: pk,
                });
            }
        }
        Ok(out)
    }

    /// Atomically store one verified batch (with per-seq witness cap, per-writer
    /// entry & byte quotas, optional deterministic `eraLink`, and optional inline
    /// signed redactions).
    pub async fn put_batch(
        &self,
        config: &Config,
        params: &PutBatchParams<'_>,
    ) -> Result<PutBatchOutcome, IndexerError> {
        let mut tx = self
            .pool
            .begin_with(BEGIN_WRITE)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let now_str = params.now.to_rfc3339_opts(SecondsFormat::Millis, true);
        pin_or_verify_sequencer(
            &mut tx,
            params.conversation_id,
            params.generation,
            params.sequencer_did,
            &now_str,
        )
        .await?;

        // Check if the writer itself has been account-deleted in this conversation.
        let writer_purged: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM purged_accounts
                 WHERE conversation_id = ?1 AND sequencer_did = ?2 AND deleted_did = ?3
            )",
        )
        .bind(params.conversation_id)
        .bind(params.sequencer_did)
        .bind(params.writer_did)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        // Load writer's current quota counters.
        let quota_row = sqlx::query(
            "SELECT entry_count, total_bytes
               FROM writer_quotas
              WHERE conversation_id = ?1 AND generation = ?2 AND writer_did = ?3",
        )
        .bind(params.conversation_id)
        .bind(params.generation)
        .bind(params.writer_did)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let mut cur_entries = quota_row
            .as_ref()
            .map(|r| r.get::<i64, _>("entry_count").max(0) as u64)
            .unwrap_or(0);
        let mut cur_bytes = quota_row
            .as_ref()
            .map(|r| r.get::<i64, _>("total_bytes").max(0) as u64)
            .unwrap_or(0);

        let mut stored_count: i64 = 0;

        if !writer_purged {
            for item in params.items {
                // Skip items whose author or messageId was already purged (late-witness protection).
                let item_purged: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM purged_accounts
                         WHERE conversation_id = ?1 AND sequencer_did = ?2 AND deleted_did = ?3
                    ) OR EXISTS(
                        SELECT 1 FROM purged_messages
                         WHERE conversation_id = ?1 AND generation = ?4
                           AND author_did = ?3 AND message_id = ?5
                    )",
                )
                .bind(params.conversation_id)
                .bind(params.sequencer_did)
                .bind(&item.author_did)
                .bind(params.generation)
                .bind(&item.message_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| IndexerError::Internal(e.to_string()))?;
                if item_purged {
                    continue;
                }

                // Check whether this exact writer already stored this seq.
                let existing: Option<(i64, i64, i64)> = sqlx::query_as(
                    "SELECT era_id, epoch, item_bytes
                       FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2
                        AND seq = ?3 AND writer_did = ?4",
                )
                .bind(params.conversation_id)
                .bind(params.generation)
                .bind(item.seq)
                .bind(params.writer_did)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| IndexerError::Internal(e.to_string()))?;

                let new_bytes = item.item_json.len() as u64;

                if let Some((old_era, old_epoch, old_bytes)) = existing {
                    if old_era != params.era_id || old_epoch != params.epoch {
                        return Err(IndexerError::InvalidRequest(
                            "conflicting eraId/epoch for already-indexed seq".into(),
                        ));
                    }
                    let adjusted_bytes = cur_bytes
                        .saturating_sub(old_bytes.max(0) as u64)
                        .saturating_add(new_bytes);
                    if adjusted_bytes > config.max_bytes_per_writer_per_convo {
                        return Err(IndexerError::QuotaExceeded(
                            "writer byte quota exceeded for conversation".into(),
                        ));
                    }
                    sqlx::query(
                        "UPDATE archive_entries
                            SET first_seq = ?5,
                                writer_device_id = ?6,
                                is_witness = ?7,
                                batch_sha256 = ?8,
                                writer_signature = ?9,
                                item_json = ?10,
                                item_bytes = ?11,
                                received_at = ?12
                          WHERE conversation_id = ?1 AND generation = ?2
                            AND seq = ?3 AND writer_did = ?4",
                    )
                    .bind(params.conversation_id)
                    .bind(params.generation)
                    .bind(item.seq)
                    .bind(params.writer_did)
                    .bind(params.first_seq)
                    .bind(params.writer_device_id)
                    .bind(i64::from(params.is_witness))
                    .bind(params.batch_sha256.as_slice())
                    .bind(params.writer_signature.as_slice())
                    .bind(&item.item_json)
                    .bind(new_bytes as i64)
                    .bind(&now_str)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| IndexerError::Internal(e.to_string()))?;
                    cur_bytes = adjusted_bytes;
                    stored_count += 1;
                    continue;
                }

                // Enforce at most 2 witness copies per (conversation_id, generation, seq).
                if params.is_witness {
                    let witness_count: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*)
                           FROM archive_entries
                          WHERE conversation_id = ?1 AND generation = ?2
                            AND seq = ?3 AND is_witness = 1",
                    )
                    .bind(params.conversation_id)
                    .bind(params.generation)
                    .bind(item.seq)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| IndexerError::Internal(e.to_string()))?;
                    if witness_count as usize >= MAX_WITNESSES_PER_SEQ {
                        continue;
                    }
                }

                // Enforce strict per-writer entry & byte quotas.
                let next_entries = cur_entries.saturating_add(1);
                let next_bytes = cur_bytes.saturating_add(new_bytes);
                if next_entries > config.max_entries_per_writer_per_convo {
                    return Err(IndexerError::QuotaExceeded(
                        "writer entry quota exceeded for conversation".into(),
                    ));
                }
                if next_bytes > config.max_bytes_per_writer_per_convo {
                    return Err(IndexerError::QuotaExceeded(
                        "writer byte quota exceeded for conversation".into(),
                    ));
                }

                sqlx::query(
                    "INSERT INTO archive_entries (
                        conversation_id, generation, seq, writer_did,
                        era_id, epoch, first_seq, writer_device_id,
                        is_witness, author_did, sender_transport_pubkey, message_id,
                        batch_sha256, writer_signature, item_json, item_bytes, received_at
                    ) VALUES (
                        ?1, ?2, ?3, ?4,
                        ?5, ?6, ?7, ?8,
                        ?9, ?10, ?11, ?12,
                        ?13, ?14, ?15, ?16, ?17
                    )",
                )
                .bind(params.conversation_id)
                .bind(params.generation)
                .bind(item.seq)
                .bind(params.writer_did)
                .bind(params.era_id)
                .bind(params.epoch)
                .bind(params.first_seq)
                .bind(params.writer_device_id)
                .bind(i64::from(params.is_witness))
                .bind(&item.author_did)
                .bind(item.sender_transport_pubkey.as_slice())
                .bind(&item.message_id)
                .bind(params.batch_sha256.as_slice())
                .bind(params.writer_signature.as_slice())
                .bind(&item.item_json)
                .bind(new_bytes as i64)
                .bind(&now_str)
                .execute(&mut *tx)
                .await
                .map_err(|e| IndexerError::Internal(e.to_string()))?;

                cur_entries = next_entries;
                cur_bytes = next_bytes;
                stored_count += 1;
            }

            if stored_count > 0 {
                sqlx::query(
                    "INSERT INTO writer_quotas (conversation_id, generation, writer_did, entry_count, total_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (conversation_id, generation, writer_did) DO UPDATE
                        SET entry_count = excluded.entry_count,
                            total_bytes = excluded.total_bytes",
                )
                .bind(params.conversation_id)
                .bind(params.generation)
                .bind(params.writer_did)
                .bind(cur_entries as i64)
                .bind(cur_bytes as i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| IndexerError::Internal(e.to_string()))?;
            }
        }

        // Each writer owns its own link per era. The first writer used to decide the link for
        // everyone, so one unusable link hid all older history.
        let mut era_link = params.era_link.filter(|_| !writer_purged);
        if let Some(link) = era_link {
            let (other_links, known): (i64, bool) = sqlx::query_as(
                "SELECT COUNT(*), COALESCE(MAX(era_id = ?4), 0) FROM era_links
                  WHERE conversation_id = ?1 AND generation = ?2 AND writer_did = ?3",
            )
            .bind(params.conversation_id)
            .bind(params.generation)
            .bind(params.writer_did)
            .bind(link.era_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
            if other_links >= MAX_ERA_LINKS_PER_WRITER && !known {
                tracing::warn!(
                    other_links,
                    "era link skipped: this writer reached its era limit"
                );
                era_link = None;
            }
        }
        if let Some(link) = era_link {
            sqlx::query(
                "INSERT INTO era_links (conversation_id, generation, writer_did, era_id, opening_epoch, ciphertext, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (conversation_id, generation, writer_did, era_id) DO UPDATE
                    SET opening_epoch = excluded.opening_epoch,
                        ciphertext = excluded.ciphertext",
            )
            .bind(params.conversation_id)
            .bind(params.generation)
            .bind(params.writer_did)
            .bind(link.era_id)
            .bind(link.opening_epoch)
            .bind(&link.ciphertext)
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
        }

        let mut purged_count: i64 = 0;
        for redaction in params.redactions {
            purged_count +=
                purge_author_message_in_tx(&mut tx, params.conversation_id, redaction, &now_str)
                    .await?;
        }

        tx.commit()
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;

        Ok(PutBatchOutcome {
            stored: stored_count > 0 || era_link.is_some() || purged_count > 0,
            item_count: stored_count,
            purged_count,
        })
    }

    /// Paginated 1-request scrollback read (`blue.catbird.partridge.getChannelArchivePage`).
    pub async fn get_page(&self, query: &PageQuery<'_>) -> Result<PageResult, IndexerError> {
        // Verify pinned canonical sequencer if this channel/generation has one.
        let pinned_seq: Option<String> = sqlx::query_scalar(
            "SELECT sequencer_did FROM channel_sequencers
              WHERE conversation_id = ?1 AND generation = ?2",
        )
        .bind(query.conversation_id)
        .bind(query.generation)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        if let Some(pinned) = pinned_seq {
            if pinned != query.sequencer_did {
                return Err(IndexerError::NotAuthorized(
                    "token sequencerDid does not match channel's canonical sequencer".into(),
                ));
            }
        }

        let forward = query.after_seq.is_some() && query.before_seq.is_none();
        let fetch_limit = query.limit + 1;

        let mut distinct_seqs: Vec<i64> = match (query.era_id, query.before_seq, query.after_seq) {
            // Backward (latest or beforeSeq), no era filter: uses PRIMARY KEY directly.
            (None, None, None) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2
                      ORDER BY seq DESC LIMIT ?3",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            (None, Some(before), None) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND seq < ?3
                      ORDER BY seq DESC LIMIT ?4",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(before)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            // Forward catch-up (afterSeq only), no era filter.
            (None, None, Some(after)) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND seq > ?3
                      ORDER BY seq ASC LIMIT ?4",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(after)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            // Bounded window (afterSeq < seq < beforeSeq), no era filter.
            (None, Some(before), Some(after)) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2
                        AND seq > ?3 AND seq < ?4
                      ORDER BY seq DESC LIMIT ?5",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(after)
                .bind(before)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            // Era-filtered queries: use idx_archive_entries_era_seq covering index.
            (Some(era), None, None) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                      ORDER BY seq DESC LIMIT ?4",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(era)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            (Some(era), Some(before), None) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                        AND seq < ?4
                      ORDER BY seq DESC LIMIT ?5",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(era)
                .bind(before)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            (Some(era), None, Some(after)) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                        AND seq > ?4
                      ORDER BY seq ASC LIMIT ?5",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(era)
                .bind(after)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
            (Some(era), Some(before), Some(after)) => {
                sqlx::query_scalar(
                    "SELECT DISTINCT seq FROM archive_entries
                      WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                        AND seq > ?4 AND seq < ?5
                      ORDER BY seq DESC LIMIT ?6",
                )
                .bind(query.conversation_id)
                .bind(query.generation)
                .bind(era)
                .bind(after)
                .bind(before)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let mut has_more = (distinct_seqs.len() as i64) > query.limit;
        if has_more {
            distinct_seqs.truncate(query.limit as usize);
        }
        let within_budget = self.seqs_within_byte_budget(query, &distinct_seqs).await?;
        if within_budget < distinct_seqs.len() {
            distinct_seqs.truncate(within_budget);
            has_more = true;
        }

        let rows =
            if distinct_seqs.is_empty() {
                Vec::new()
            } else {
                let min_seq = *distinct_seqs.iter().min().unwrap_or(&0);
                let max_seq = *distinct_seqs.iter().max().unwrap_or(&0);
                let seq_set: BTreeSet<i64> = distinct_seqs.iter().copied().collect();

                let raw_rows =
                    match (query.era_id, forward) {
                        (None, false) => sqlx::query(
                            "SELECT seq, writer_did, era_id, epoch, first_seq, writer_device_id,
                                is_witness, batch_sha256, writer_signature, item_json, received_at
                           FROM archive_entries
                          WHERE conversation_id = ?1 AND generation = ?2
                            AND seq >= ?3 AND seq <= ?4
                          ORDER BY seq DESC, is_witness ASC, writer_did ASC",
                        )
                        .bind(query.conversation_id)
                        .bind(query.generation)
                        .bind(min_seq)
                        .bind(max_seq)
                        .fetch_all(&self.pool)
                        .await,
                        (None, true) => sqlx::query(
                            "SELECT seq, writer_did, era_id, epoch, first_seq, writer_device_id,
                                is_witness, batch_sha256, writer_signature, item_json, received_at
                           FROM archive_entries
                          WHERE conversation_id = ?1 AND generation = ?2
                            AND seq >= ?3 AND seq <= ?4
                          ORDER BY seq ASC, is_witness ASC, writer_did ASC",
                        )
                        .bind(query.conversation_id)
                        .bind(query.generation)
                        .bind(min_seq)
                        .bind(max_seq)
                        .fetch_all(&self.pool)
                        .await,
                        (Some(era), false) => sqlx::query(
                            "SELECT seq, writer_did, era_id, epoch, first_seq, writer_device_id,
                                is_witness, batch_sha256, writer_signature, item_json, received_at
                           FROM archive_entries
                          WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                            AND seq >= ?4 AND seq <= ?5
                          ORDER BY seq DESC, is_witness ASC, writer_did ASC",
                        )
                        .bind(query.conversation_id)
                        .bind(query.generation)
                        .bind(era)
                        .bind(min_seq)
                        .bind(max_seq)
                        .fetch_all(&self.pool)
                        .await,
                        (Some(era), true) => sqlx::query(
                            "SELECT seq, writer_did, era_id, epoch, first_seq, writer_device_id,
                                is_witness, batch_sha256, writer_signature, item_json, received_at
                           FROM archive_entries
                          WHERE conversation_id = ?1 AND generation = ?2 AND era_id = ?3
                            AND seq >= ?4 AND seq <= ?5
                          ORDER BY seq ASC, is_witness ASC, writer_did ASC",
                        )
                        .bind(query.conversation_id)
                        .bind(query.generation)
                        .bind(era)
                        .bind(min_seq)
                        .bind(max_seq)
                        .fetch_all(&self.pool)
                        .await,
                    }
                    .map_err(|e| IndexerError::Internal(e.to_string()))?;

                // Cap returned copies per seq to 1 sender + MAX_WITNESSES_PER_SEQ (3 total),
                // matching Lexicon `entries.maxLength = 300` for `limit <= 100`.
                let mut per_seq_counts: HashMap<i64, usize> = HashMap::new();
                let mut out = Vec::with_capacity(raw_rows.len());
                for r in raw_rows {
                    let seq: i64 = r.get("seq");
                    if !seq_set.contains(&seq) {
                        continue;
                    }
                    let cnt = per_seq_counts.entry(seq).or_insert(0);
                    if *cnt > MAX_WITNESSES_PER_SEQ {
                        continue;
                    }
                    *cnt += 1;
                    out.push(StoredArchiveRow {
                        conversation_id: query.conversation_id.to_owned(),
                        generation: query.generation,
                        era_id: r.get("era_id"),
                        epoch: r.get("epoch"),
                        first_seq: r.get("first_seq"),
                        seq,
                        writer_did: r.get("writer_did"),
                        writer_device_id: r.get("writer_device_id"),
                        is_witness: r.get::<i64, _>("is_witness") != 0,
                        batch_sha256: r.get("batch_sha256"),
                        writer_signature: r.get("writer_signature"),
                        item_json: r.get("item_json"),
                        received_at: r.get("received_at"),
                    });
                }
                out
            };

        let era_links = self
            .era_link_candidates(query.conversation_id, query.generation)
            .await?;

        let min_seq = distinct_seqs.iter().min().copied();
        let max_seq = distinct_seqs.iter().max().copied();
        let (next_before_seq, next_after_seq) = if forward {
            (min_seq, if has_more { max_seq } else { None })
        } else {
            (if has_more { min_seq } else { None }, max_seq)
        };

        Ok(PageResult {
            rows,
            era_links,
            next_before_seq,
            next_after_seq,
            has_more,
        })
    }

    /// How many of `seqs` (in page order) fit in one response. At least one always does, so
    /// paging moves forward however large a single item is.
    async fn seqs_within_byte_budget(
        &self,
        query: &PageQuery<'_>,
        seqs: &[i64],
    ) -> Result<usize, IndexerError> {
        let (Some(min_seq), Some(max_seq)) = (seqs.iter().min(), seqs.iter().max()) else {
            return Ok(0);
        };
        let sizes: Vec<(i64, i64)> = sqlx::query_as(
            "SELECT seq, item_bytes
               FROM archive_entries
              WHERE conversation_id = ?1 AND generation = ?2
                AND seq >= ?3 AND seq <= ?4
                AND (?5 IS NULL OR era_id = ?5)
              ORDER BY seq ASC, is_witness ASC, writer_did ASC",
        )
        .bind(query.conversation_id)
        .bind(query.generation)
        .bind(min_seq)
        .bind(max_seq)
        .bind(query.era_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        // Count only the copies a page returns for each seq.
        let mut bytes_by_seq: HashMap<i64, (usize, i64)> = HashMap::new();
        for (seq, item_bytes) in sizes {
            let (copies, bytes) = bytes_by_seq.entry(seq).or_insert((0, 0));
            if *copies <= MAX_WITNESSES_PER_SEQ {
                *copies += 1;
                *bytes = bytes.saturating_add(item_bytes.max(0));
            }
        }

        let mut total = 0_i64;
        for (index, seq) in seqs.iter().enumerate() {
            total = total.saturating_add(bytes_by_seq.get(seq).map_or(0, |(_, bytes)| *bytes));
            if index > 0 && total > MAX_PAGE_ITEM_BYTES {
                return Ok(index);
            }
        }
        Ok(seqs.len())
    }

    /// Era links for one page, newest era first, with the ciphertext most writers agree on first
    /// within an era.
    ///
    /// Honest writers derive the same ciphertext for an era, so agreement is evidence. Rows are
    /// taken in turns across writers, so no writer can fill the page alone.
    async fn era_link_candidates(
        &self,
        conversation_id: &str,
        generation: i64,
    ) -> Result<Vec<StoredEraLink>, IndexerError> {
        let rows = sqlx::query(
            "SELECT era_id, opening_epoch, ciphertext
               FROM (
                    SELECT era_id, opening_epoch, ciphertext, received_at, writer_did,
                           ROW_NUMBER() OVER (
                               PARTITION BY writer_did ORDER BY era_id DESC
                           ) AS turn
                      FROM era_links
                     WHERE conversation_id = ?1 AND generation = ?2
               )
              ORDER BY turn ASC, received_at ASC, writer_did ASC
              LIMIT 1024",
        )
        .bind(conversation_id)
        .bind(generation)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        // Distinct candidates in turn order, each with the number of writers that sent it.
        let mut candidates: Vec<(StoredEraLink, usize)> = Vec::new();
        let mut positions: HashMap<(i64, i64, Vec<u8>), usize> = HashMap::new();
        for row in rows {
            let link = StoredEraLink {
                generation,
                era_id: row.get("era_id"),
                opening_epoch: row.get("opening_epoch"),
                ciphertext: row.get("ciphertext"),
            };
            let key = (link.era_id, link.opening_epoch, link.ciphertext.clone());
            if let Some(&position) = positions.get(&key) {
                candidates[position].1 += 1;
            } else {
                positions.insert(key, candidates.len());
                candidates.push((link, 1));
            }
        }

        // Rank candidates within each era by agreement and keep the best few.
        let mut by_agreement: Vec<usize> = (0..candidates.len()).collect();
        by_agreement.sort_by_key(|&i| std::cmp::Reverse(candidates[i].1));
        let mut kept_per_era: HashMap<i64, usize> = HashMap::new();
        let mut keep = vec![false; candidates.len()];
        for i in by_agreement {
            let kept = kept_per_era.entry(candidates[i].0.era_id).or_insert(0);
            if *kept < MAX_ERA_LINK_CANDIDATES_PER_ERA {
                *kept += 1;
                keep[i] = true;
            }
        }

        let mut selected: Vec<(StoredEraLink, usize)> = candidates
            .into_iter()
            .zip(keep)
            .filter_map(|(candidate, keep)| keep.then_some(candidate))
            .take(MAX_PAGE_ERA_LINKS)
            .collect();
        selected.sort_by_key(|(link, writers)| std::cmp::Reverse((link.era_id, *writers)));
        Ok(selected.into_iter().map(|(link, _)| link).collect())
    }

    /// Immediately purge all cached rows (sender + witness copies) of one unsent message in
    /// the generations `redaction` was authorized for.
    ///
    /// `token_authority` names the `(generation, sequencerDid)` of the membership token that
    /// authorized the purge, if one was needed. It must be that generation's pinned sequencer.
    pub async fn purge_author_message(
        &self,
        conversation_id: &str,
        redaction: &VerifiedRedactionOp,
        token_authority: Option<(i64, &str)>,
        now: DateTime<Utc>,
    ) -> Result<i64, IndexerError> {
        let mut tx = self
            .pool
            .begin_with(BEGIN_WRITE)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
        let now_str = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        if let Some((generation, sequencer_did)) = token_authority {
            pin_or_verify_sequencer(
                &mut tx,
                conversation_id,
                generation,
                sequencer_did,
                &now_str,
            )
            .await?;
        }
        let purged =
            purge_author_message_in_tx(&mut tx, conversation_id, redaction, &now_str).await?;
        tx.commit()
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
        Ok(purged)
    }

    /// Immediately purge all cached rows authored OR witnessed by `deleted_did` in every
    /// generation of `conversation_id` that `sequencer_did` is pinned for, and refuse later
    /// copies arriving under that sequencer.
    ///
    /// The notice names no generation, so its reach is the signer's own generations. After a
    /// sequencer migration each generation's sequencer has to send its own notice.
    pub async fn purge_deleted_account(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        deleted_did: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, IndexerError> {
        let mut tx = self
            .pool
            .begin_with(BEGIN_WRITE)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;

        // Refuse a sequencer that holds no generation of an already pinned conversation.
        let pinned_sequencers: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT sequencer_did FROM channel_sequencers WHERE conversation_id = ?1",
        )
        .bind(conversation_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;
        if !pinned_sequencers.is_empty() && !pinned_sequencers.iter().any(|s| s == sequencer_did) {
            return Err(IndexerError::NotAuthorized(
                "accountDeletedEntry sequencerDid does not match channel sequencer".into(),
            ));
        }

        let now_str = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        sqlx::query(
            "INSERT INTO purged_accounts (conversation_id, sequencer_did, deleted_did, purged_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (conversation_id, sequencer_did, deleted_did) DO NOTHING",
        )
        .bind(conversation_id)
        .bind(sequencer_did)
        .bind(deleted_did)
        .bind(&now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        // Collect affected writer deltas before deleting so writer_quotas stay exact.
        let deltas: Vec<(i64, String, i64, i64)> = sqlx::query_as(
            "SELECT generation, writer_did, COUNT(*) AS cnt, COALESCE(SUM(item_bytes), 0) AS bytes
               FROM archive_entries
              WHERE conversation_id = ?1
                AND (author_did = ?2 OR writer_did = ?2)
                AND generation IN (
                    SELECT generation FROM channel_sequencers
                     WHERE conversation_id = ?1 AND sequencer_did = ?3
                )
              GROUP BY generation, writer_did",
        )
        .bind(conversation_id)
        .bind(deleted_did)
        .bind(sequencer_did)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let result = sqlx::query(
            "DELETE FROM archive_entries
              WHERE conversation_id = ?1
                AND (author_did = ?2 OR writer_did = ?2)
                AND generation IN (
                    SELECT generation FROM channel_sequencers
                     WHERE conversation_id = ?1 AND sequencer_did = ?3
                )",
        )
        .bind(conversation_id)
        .bind(deleted_did)
        .bind(sequencer_did)
        .execute(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        for (gen, writer_did, cnt, bytes) in deltas {
            decrement_writer_quota(&mut tx, conversation_id, gen, &writer_did, cnt, bytes).await?;
        }

        // Era links hold no message content, and other members may need this copy to reach older
        // history. Keep the links under one random label instead of the deleted account's DID.
        sqlx::query(
            "WITH label AS MATERIALIZED (SELECT 'deleted:' || lower(hex(randomblob(16))) AS value)
             UPDATE era_links
                SET writer_did = (SELECT value FROM label)
              WHERE conversation_id = ?1 AND writer_did = ?2
                AND generation IN (
                    SELECT generation FROM channel_sequencers
                     WHERE conversation_id = ?1 AND sequencer_did = ?3
                )",
        )
        .bind(conversation_id)
        .bind(deleted_did)
        .bind(sequencer_did)
        .execute(&mut *tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;

        Ok(result.rows_affected() as i64)
    }
}

async fn pin_or_verify_sequencer(
    tx: &mut Transaction<'_, Sqlite>,
    conversation_id: &str,
    generation: i64,
    sequencer_did: &str,
    now_str: &str,
) -> Result<(), IndexerError> {
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_did FROM channel_sequencers
          WHERE conversation_id = ?1 AND generation = ?2",
    )
    .bind(conversation_id)
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| IndexerError::Internal(e.to_string()))?;

    match existing {
        Some(pinned) if pinned != sequencer_did => Err(IndexerError::NotAuthorized(
            "token sequencerDid does not match channel's pinned sequencer".into(),
        )),
        Some(_) => Ok(()),
        None => {
            sqlx::query(
                "INSERT INTO channel_sequencers (conversation_id, generation, sequencer_did, pinned_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .bind(conversation_id)
            .bind(generation)
            .bind(sequencer_did)
            .bind(now_str)
            .execute(&mut **tx)
            .await
            .map_err(|e| IndexerError::Internal(e.to_string()))?;
            Ok(())
        }
    }
}

async fn purge_author_message_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    conversation_id: &str,
    redaction: &VerifiedRedactionOp,
    now_str: &str,
) -> Result<i64, IndexerError> {
    let mut purged = 0;
    for &generation in &redaction.generations {
        sqlx::query(
            "INSERT INTO purged_messages (conversation_id, generation, author_did, message_id, purged_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (conversation_id, generation, author_did, message_id) DO NOTHING",
        )
        .bind(conversation_id)
        .bind(generation)
        .bind(&redaction.author_did)
        .bind(&redaction.message_id)
        .bind(now_str)
        .execute(&mut **tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let deltas: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT writer_did, COUNT(*) AS cnt, COALESCE(SUM(item_bytes), 0) AS bytes
               FROM archive_entries
              WHERE conversation_id = ?1 AND generation = ?2
                AND author_did = ?3 AND message_id = ?4
              GROUP BY writer_did",
        )
        .bind(conversation_id)
        .bind(generation)
        .bind(&redaction.author_did)
        .bind(&redaction.message_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;

        let result = sqlx::query(
            "DELETE FROM archive_entries
              WHERE conversation_id = ?1 AND generation = ?2
                AND author_did = ?3 AND message_id = ?4",
        )
        .bind(conversation_id)
        .bind(generation)
        .bind(&redaction.author_did)
        .bind(&redaction.message_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| IndexerError::Internal(e.to_string()))?;
        purged += result.rows_affected() as i64;

        for (writer_did, cnt, bytes) in deltas {
            decrement_writer_quota(tx, conversation_id, generation, &writer_did, cnt, bytes)
                .await?;
        }
    }
    Ok(purged)
}

async fn decrement_writer_quota(
    tx: &mut Transaction<'_, Sqlite>,
    conversation_id: &str,
    generation: i64,
    writer_did: &str,
    cnt: i64,
    bytes: i64,
) -> Result<(), IndexerError> {
    sqlx::query(
        "UPDATE writer_quotas
            SET entry_count = MAX(0, entry_count - ?4),
                total_bytes = MAX(0, total_bytes - ?5)
          WHERE conversation_id = ?1 AND generation = ?2 AND writer_did = ?3",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(writer_did)
    .bind(cnt)
    .bind(bytes)
    .execute(&mut **tx)
    .await
    .map_err(|e| IndexerError::Internal(e.to_string()))?;
    Ok(())
}
