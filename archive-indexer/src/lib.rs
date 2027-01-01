#![forbid(unsafe_code)]
//! Standalone Partridge v2 ciphertext-only Channel Archive Indexer sidecar
//! (`archive.catbird.blue`, Spec §7.2 / §7.3 / §10.2 / Dec 28 §5.1).
//!
//! Security and isolation invariants:
//! - Holds ONLY opaque AEAD ciphertext batches, deterministic `eraLink` records,
//!   and `I13` receipts. Never holds `gen_secret`, `eraReadSecret`, `eraRoot`,
//!   or any chain key; never pulls from writers' PDSes.
//! - Zero shared database access to `mls-ds` (dedicated SQLite WAL store under
//!   `ARCHIVE_INDEXER_DATA_DIR`, bounded connection pool and page cache sized
//!   for `MemoryHigh=384M` / `MemoryMax=512M` on `netcup`).
//! - Authenticates BOTH reads (`getChannelArchivePage`) and writes
//!   (`putChannelArchiveBatch`) using short-lived (300 s) low-S ES256
//!   channel-membership JWTs signed exclusively by each channel's canonical
//!   `sequencerDid` (`#mls-receipt-N`).
//! - Writes additionally require a strict Ed25519 writer device signature over
//!   the domain-separated `batchSha256` and pass a cheap `I13` receipt
//!   structural + ES256 pre-filter, with sender + up to 2 witness copies per
//!   `seq` and strict per-writer quotas.
//! - Signed `accountDeletedEntry` and `authorRedaction` notices immediately
//!   purge the author's cached rows (including witness copies) and block stale
//!   re-insertion.

pub mod config;
pub mod crypto;
pub mod error;
pub mod http;
pub mod keys;
pub mod store;
