//! Runtime configuration loaded from environment variables matching
//! `docs/ops/atmosphere-groups-netcup/catbird-archive-indexer.service`.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
};

pub const DEFAULT_BIND: &str = "127.0.0.1:3050";
pub const DEFAULT_SERVICE_DID: &str = "did:web:archive.catbird.blue";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/catbird-archive-indexer";
pub const DEFAULT_MAX_BATCH_BYTES: usize = 1_048_576;
pub const DEFAULT_MAX_CONNS: u32 = 16;
pub const DEFAULT_MAX_ENTRIES_PER_WRITER_PER_CONVO: u64 = 10_000;
pub const DEFAULT_MAX_BYTES_PER_WRITER_PER_CONVO: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_WRITES_PER_MINUTE_PER_WRITER: u32 = 120;
/// Maximum witness copies retained per `(conversationId, generation, seq)` in
/// addition to the original sender copy (Spec §7.2 / §7.3 `k = 2`).
pub const MAX_WITNESSES_PER_SEQ: usize = 2;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub service_did: String,
    pub data_dir: PathBuf,
    /// When non-empty, ONLY these canonical sequencer DIDs are trusted.
    pub trusted_sequencers: BTreeSet<String>,
    /// Maximum HTTP request body size (bytes) accepted on `putChannelArchiveBatch`.
    pub max_batch_bytes: usize,
    /// Bounded SQLite WAL connection pool size (kept small for 384M/512M cgroup cap).
    pub max_conns: u32,
    /// Maximum cached items stored per `(conversationId, generation, writerDid)`.
    pub max_entries_per_writer_per_convo: u64,
    /// Maximum cached item payload bytes stored per `(conversationId, generation, writerDid)`.
    pub max_bytes_per_writer_per_convo: u64,
    /// Maximum `putChannelArchiveBatch` writes per minute per `(conversationId, writerDid)`.
    pub max_writes_per_minute_per_writer: u32,
    /// Optional static P-256 Multikey overrides (`kid` -> multibase string) loaded from
    /// `ARCHIVE_INDEXER_SEQUENCER_KEYS_JSON` for pinned/air-gapped ops or tests.
    pub static_sequencer_keys: BTreeMap<String, String>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_raw =
            std::env::var("ARCHIVE_INDEXER_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());
        let bind: SocketAddr = bind_raw
            .trim()
            .parse()
            .map_err(|e| format!("invalid ARCHIVE_INDEXER_BIND '{bind_raw}': {e}"))?;

        let service_did = std::env::var("ARCHIVE_INDEXER_SERVICE_DID")
            .unwrap_or_else(|_| DEFAULT_SERVICE_DID.to_owned())
            .trim()
            .to_owned();
        validate_bare_did(&service_did)
            .map_err(|e| format!("invalid ARCHIVE_INDEXER_SERVICE_DID: {e}"))?;

        let data_dir = PathBuf::from(
            std::env::var("ARCHIVE_INDEXER_DATA_DIR")
                .unwrap_or_else(|_| DEFAULT_DATA_DIR.to_owned()),
        );

        let mut trusted_sequencers = BTreeSet::new();
        if let Ok(raw) = std::env::var("ARCHIVE_INDEXER_TRUSTED_SEQUENCERS") {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if entry == "*" {
                    trusted_sequencers.clear();
                    break;
                }
                validate_bare_did(entry).map_err(|e| {
                    format!("invalid ARCHIVE_INDEXER_TRUSTED_SEQUENCERS entry '{entry}': {e}")
                })?;
                trusted_sequencers.insert(entry.to_owned());
            }
        }

        let max_batch_bytes = parse_env_usize(
            "ARCHIVE_INDEXER_MAX_BATCH_BYTES",
            DEFAULT_MAX_BATCH_BYTES,
            1024,
            16 * 1024 * 1024,
        )?;
        let max_conns = parse_env_u32("ARCHIVE_INDEXER_MAX_CONNS", DEFAULT_MAX_CONNS, 1, 32)?;
        let max_entries_per_writer_per_convo = parse_env_u64(
            "ARCHIVE_INDEXER_MAX_ENTRIES_PER_WRITER_PER_CONVO",
            DEFAULT_MAX_ENTRIES_PER_WRITER_PER_CONVO,
            1,
            10_000_000,
        )?;
        let max_bytes_per_writer_per_convo = parse_env_u64(
            "ARCHIVE_INDEXER_MAX_BYTES_PER_WRITER_PER_CONVO",
            DEFAULT_MAX_BYTES_PER_WRITER_PER_CONVO,
            1024,
            10 * 1024 * 1024 * 1024,
        )?;
        let max_writes_per_minute_per_writer = parse_env_u32(
            "ARCHIVE_INDEXER_MAX_WRITES_PER_MINUTE_PER_WRITER",
            DEFAULT_MAX_WRITES_PER_MINUTE_PER_WRITER,
            1,
            100_000,
        )?;

        let static_sequencer_keys = match std::env::var("ARCHIVE_INDEXER_SEQUENCER_KEYS_JSON") {
            Ok(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw)
                .map_err(|e| format!("invalid ARCHIVE_INDEXER_SEQUENCER_KEYS_JSON: {e}"))?,
            _ => BTreeMap::new(),
        };

        Ok(Self {
            bind,
            service_did,
            data_dir,
            trusted_sequencers,
            max_batch_bytes,
            max_conns,
            max_entries_per_writer_per_convo,
            max_bytes_per_writer_per_convo,
            max_writes_per_minute_per_writer,
            static_sequencer_keys,
        })
    }

    pub fn for_test(service_did: impl Into<String>, data_dir: PathBuf) -> Self {
        Self {
            bind: DEFAULT_BIND.parse().expect("default bind"),
            service_did: service_did.into(),
            data_dir,
            trusted_sequencers: BTreeSet::new(),
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_conns: 8,
            max_entries_per_writer_per_convo: DEFAULT_MAX_ENTRIES_PER_WRITER_PER_CONVO,
            max_bytes_per_writer_per_convo: DEFAULT_MAX_BYTES_PER_WRITER_PER_CONVO,
            max_writes_per_minute_per_writer: 100_000,
            static_sequencer_keys: BTreeMap::new(),
        }
    }

    pub fn sqlite_path(&self) -> PathBuf {
        self.data_dir.join("archive-indexer.sqlite")
    }
}

pub fn validate_bare_did(did: &str) -> Result<(), String> {
    if did.is_empty() || did.len() > 261 || did.contains('#') || !did.is_ascii() {
        return Err("DID must be a non-empty ASCII bare DID without fragment".to_owned());
    }
    if !(did.starts_with("did:web:") || did.starts_with("did:plc:")) {
        return Err("DID must use did:web or did:plc".to_owned());
    }
    petrel_core::Did::parse(did)
        .map(|_| ())
        .map_err(|e| format!("malformed DID: {e}"))
}

fn parse_env_usize(name: &str, default: usize, min: usize, max: usize) -> Result<usize, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = raw
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("invalid {name}='{raw}': {e}"))?;
            if !(min..=max).contains(&parsed) {
                return Err(format!("{name} must be within {min}..={max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn parse_env_u32(name: &str, default: u32, min: u32, max: u32) -> Result<u32, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = raw
                .trim()
                .parse::<u32>()
                .map_err(|e| format!("invalid {name}='{raw}': {e}"))?;
            if !(min..=max).contains(&parsed) {
                return Err(format!("{name} must be within {min}..={max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}

fn parse_env_u64(name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid {name}='{raw}': {e}"))?;
            if !(min..=max).contains(&parsed) {
                return Err(format!("{name} must be within {min}..={max}"));
            }
            Ok(parsed)
        }
        _ => Ok(default),
    }
}
