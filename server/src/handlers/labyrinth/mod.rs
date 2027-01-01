//! HTTP layer of the clean-slate Partridge directory (`blue.catbird.partridge.*`).
//!
//! The directory, account-lifecycle, and erasable recovery-share endpoints.

mod directory;
mod params;
mod recovery_shares;
pub(crate) mod retention;

pub(crate) use directory::read_federated_directory;
use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, FromRef},
    http::{header::CONTENT_TYPE, HeaderValue},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};

use crate::handlers::chat::ChatRuntime;
use crate::labyrinth::error::LabyrinthResult;
use crate::storage::DbPool;

/// NSID prefix of every Partridge endpoint.
pub const NSID_PREFIX: &str = "blue.catbird.partridge.";

const KIB: usize = 1024;
const LIMIT_DEFAULT: usize = 64 * KIB;

/// Active procedures and their body limits.
pub const PROCEDURES: &[(&str, usize)] = &[
    ("publishEpochHead", LIMIT_DEFAULT),
    ("purgeMailbox", LIMIT_DEFAULT),
    ("deleteAccountData", LIMIT_DEFAULT),
    ("putRecoveryShare", LIMIT_DEFAULT),
    ("getRecoveryShare", LIMIT_DEFAULT),
    ("deleteRecoveryShare", LIMIT_DEFAULT),
];

/// Active queries.
pub const QUERIES: &[&str] = &[
    "getEpochHead",
    "getMailboxKeysRecord",
    "getChatDeviceKeys",
    "getMemberDevices",
    "listRecoveryShares",
    "listRecoveryShareEvents",
    "getRecoveryShareCapabilities",
];

fn path(name: &str) -> String {
    format!("/xrpc/{NSID_PREFIX}{name}")
}

/// A `200 OK` JSON response with the exact bytes (also the replay bytes).
fn json_ok(bytes: Vec<u8>) -> Response {
    let mut response = Response::new(axum::body::Body::from(bytes));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn respond(result: LabyrinthResult<Vec<u8>>) -> Response {
    match result {
        Ok(bytes) => json_ok(bytes),
        Err(error) => error.into_response(),
    }
}

/// Build the `blue.catbird.partridge.*` router.
pub fn labyrinth_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    DbPool: FromRef<S>,
    Arc<ChatRuntime>: FromRef<S>,
{
    Router::new()
        .route(
            &path("publishEpochHead"),
            post(directory::publish_epoch_head),
        )
        .route(&path("purgeMailbox"), post(retention::purge_mailbox))
        .route(
            &path("deleteAccountData"),
            post(retention::delete_account_data),
        )
        .route(
            &path("putRecoveryShare"),
            post(recovery_shares::put_recovery_share),
        )
        .route(
            &path("getRecoveryShare"),
            post(recovery_shares::get_recovery_share),
        )
        .route(
            &path("deleteRecoveryShare"),
            post(recovery_shares::delete_recovery_share),
        )
        .route(&path("getEpochHead"), get(directory::get_epoch_head))
        .route(
            &path("getMailboxKeysRecord"),
            get(directory::get_mailbox_keys_record),
        )
        .route(
            &path("getChatDeviceKeys"),
            get(directory::get_chat_device_keys),
        )
        .route(
            &path("getMemberDevices"),
            get(directory::get_member_devices),
        )
        .route(
            &path("listRecoveryShares"),
            get(recovery_shares::list_recovery_shares),
        )
        .route(
            &path("listRecoveryShareEvents"),
            get(recovery_shares::list_recovery_share_events),
        )
        .route(
            &path("getRecoveryShareCapabilities"),
            get(recovery_shares::get_recovery_share_capabilities),
        )
        .layer(DefaultBodyLimit::max(LIMIT_DEFAULT))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARTRIDGE_LEXICON_DIR_ENV: &str = "PARTRIDGE_LEXICON_DIR";

    fn resolve_partridge_lexicon_dir(
        env_override: Option<&std::ffi::OsStr>,
        manifest_dir: &std::path::Path,
    ) -> Result<std::path::PathBuf, String> {
        let (dir, from_env) = match env_override.filter(|v| !v.is_empty()) {
            Some(v) => (std::path::PathBuf::from(v), true),
            None => (
                manifest_dir.join("../../PetrelCatbird/lexicons/blue/catbird/partridge"),
                false,
            ),
        };
        if !dir.is_dir() {
            return Err(if from_env {
                format!(
                    "Partridge lexicon directory set via {PARTRIDGE_LEXICON_DIR_ENV} does not exist: {}. \
                     Point {PARTRIDGE_LEXICON_DIR_ENV} at PetrelCatbird/lexicons/blue/catbird/partridge.",
                    dir.display()
                )
            } else {
                format!(
                    "Canonical Partridge lexicon directory not found at {}. \
                     Clone joshlacal/PetrelCatbird beside mls-ds or set {PARTRIDGE_LEXICON_DIR_ENV} \
                     to PetrelCatbird/lexicons/blue/catbird/partridge.",
                    dir.display()
                )
            });
        }
        Ok(dir)
    }

    #[test]
    fn every_lexicon_endpoint_is_registered_exactly_once() {
        let dir = resolve_partridge_lexicon_dir(
            std::env::var_os(PARTRIDGE_LEXICON_DIR_ENV).as_deref(),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let mut lexicon = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&dir).expect("partridge lexicon dir") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
            let kind = doc["defs"]["main"]["type"].as_str().unwrap_or_default();
            if kind == "query" || kind == "procedure" {
                let id = doc["id"].as_str().expect("id");
                lexicon.insert((
                    id.trim_start_matches(NSID_PREFIX).to_owned(),
                    kind.to_owned(),
                ));
            }
        }
        let mut served = std::collections::BTreeSet::new();
        for (name, _) in PROCEDURES {
            assert!(served.insert(((*name).to_owned(), "procedure".to_owned())));
        }
        for name in QUERIES {
            assert!(served.insert(((*name).to_owned(), "query".to_owned())));
        }
        // Partridge v2 channel archive endpoints are served by the standalone
        // `archive-indexer` sidecar (`archive.catbird.blue`), not by `mls-ds`.
        for indexer_endpoint in [
            ("getChannelArchivePage".to_owned(), "query".to_owned()),
            ("putChannelArchiveBatch".to_owned(), "procedure".to_owned()),
        ] {
            assert!(
                lexicon.remove(&indexer_endpoint),
                "expected standalone archive-indexer endpoint in lexicon dir: {indexer_endpoint:?}"
            );
            assert!(
                !served.contains(&indexer_endpoint),
                "archive-indexer endpoint must not be served by mls-ds: {indexer_endpoint:?}"
            );
        }
        assert_eq!(served, lexicon);
        assert_eq!(served.len(), 13);
    }

    #[test]
    fn missing_partridge_lexicon_dir_reports_actionable_error() {
        let missing_manifest = std::path::Path::new("/nonexistent/mls-ds-workspace/mls-ds/server");
        let err = resolve_partridge_lexicon_dir(None, missing_manifest).unwrap_err();
        assert!(
            err.contains("PetrelCatbird/lexicons/blue/catbird/partridge"),
            "missing sibling error should name expected path: {err}"
        );
        assert!(
            err.contains(PARTRIDGE_LEXICON_DIR_ENV),
            "missing sibling error should name env override: {err}"
        );

        let missing_override = std::ffi::OsStr::new("/nonexistent/custom/partridge");
        let err =
            resolve_partridge_lexicon_dir(Some(missing_override), missing_manifest).unwrap_err();
        assert!(err.contains("/nonexistent/custom/partridge"), "{err}");
        assert!(err.contains(PARTRIDGE_LEXICON_DIR_ENV), "{err}");

        let canonical = resolve_partridge_lexicon_dir(
            std::env::var_os(PARTRIDGE_LEXICON_DIR_ENV).as_deref(),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        )
        .expect("canonical partridge dir");
        let resolved = resolve_partridge_lexicon_dir(Some(canonical.as_os_str()), missing_manifest)
            .expect("explicit override should resolve");
        assert_eq!(resolved, canonical);
    }
}
