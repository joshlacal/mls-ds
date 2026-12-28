//! Fail-closed support for the encrypted direct-request acceptance suite.
//!
//! This module deliberately owns no product behavior. It establishes the local
//! authority boundary for later request tests: one exact PostgreSQL database,
//! the immutable 14-migration clean-chat baseline, an executable shipping
//! server artifact, and separate real MLS stores for every enrolled device.
//! Until the request handlers and isolated preparation API land, methods that
//! need them return a typed dependency error rather than manufacturing a pass.

#![allow(dead_code)]

#[path = "../../../server/tests/common/direct_request_migrations.rs"]
mod request_migrations;
pub use request_migrations::{
    assert_current_migration_frontier, reviewed_auth_replay_prerequisite, reviewed_baseline,
    reviewed_migrations, reviewed_prerequisites, reviewed_request_migrations, BaselineMigration,
    FEDERATION_CACHE_SCHEMA,
};

/// The next signed `sendCounter`: strictly increasing across this test binary,
/// so every device's hand-built sends are ordered as they are built.
pub fn next_send_counter() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, LazyLock, Mutex, OnceLock},
};

use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_mls::chat_v2::transcript::direct_request::{self as protocol, DirectRequestKind};
use catbird_mls::client::chat_wire;
use catbird_mls::orchestrator::direct_request_bootstrap::DirectRequestBootstrap;
use mls_e2e_tests::mls_engine::MlsEngine;
use openmls_basic_credential::SignatureKeyPair;
use p256::{
    ecdsa::{signature::Signer as _, Signature, SigningKey},
    pkcs8::{EncodePrivateKey, LineEnding},
};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384};
use uuid::Uuid;

pub const REQUEST_TEST_DATABASE_NAME: &str = "catbird_direct_requests_test_20260919";
pub const REQUEST_TEST_DATABASE_URL: &str =
    "postgresql://127.0.0.1:5432/catbird_direct_requests_test_20260919";
pub const REQUEST_TEST_DATABASE_ENV: &str = "REQUEST_TEST_DATABASE_URL";
pub const REQUEST_SERVER_BINARY_ENV: &str = "REQUEST_SERVER_BINARY";
pub const REQUEST_AUTH_FIXTURE_ENV: &str = "REQUEST_AUTH_FIXTURE";
pub const REQUEST_SERVER_FIXTURE_BINARY_ENV: &str = "REQUEST_SERVER_FIXTURE_BINARY";
pub const RELATIONSHIP_APPVIEW_HOST: &str = "public.api.bsky.app";
const AUTH_JTI_MIGRATION: &str =
    include_str!("../../../server/migrations/20260214000002_auth_jti_nonce.sql");
const AUTH_JTI_MIGRATION_SHA384: &str =
    "a653190a473ce3535c946769e8e269173fcf22c1cc6196063eb9461e4766bc084a57c61d2b3a4ffee4b5a1b4da06856b";
const SERVICE_AUTH_MIGRATION: &str =
    include_str!("../../../server/migrations/20260820000001_chat_service_auth_admissions.sql");
const SERVICE_AUTH_MIGRATION_SHA384: &str =
    "2e8cb6bf47498402e56ba5c2fc753114c1d46e0767c98aa243c47993eb4f51a84de89469a8ae9af6bfac751ddadd18ac";
const SERVICE_AUTH_MIGRATION_VERSION: i64 = 20260820000001;
const SERVICE_AUTH_MIGRATION_DESCRIPTION: &str = "chat service auth admissions";

static DATABASE_SETUP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
/// The HTTPS fixture PDS root serving each DID (`HttpsDidFixture::start`), so
/// that enrolling a device through `seed_service_device` also publishes its
/// PDS device record, as a real client's enrollment does.
static FIXTURE_PDS_ROOTS: LazyLock<Mutex<HashMap<String, PathBuf>>> =
    LazyLock::new(Default::default);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FaultBoundary {
    BeforeRequest,
    AfterRequestBeforeResponse,
    AfterCommittedResponse,
}

#[derive(Clone, Debug, Default)]
pub struct DeterministicFaultTransport {
    remaining: HashMap<FaultBoundary, usize>,
    trace: Vec<FaultBoundary>,
}

impl DeterministicFaultTransport {
    pub fn fail_on(mut self, boundary: FaultBoundary, occurrence: usize) -> Result<Self> {
        anyhow::ensure!(occurrence > 0, "fault occurrence must be positive");
        self.remaining.insert(boundary, occurrence);
        Ok(self)
    }

    pub fn checkpoint(&mut self, boundary: FaultBoundary) -> Result<()> {
        self.trace.push(boundary);
        if let Some(remaining) = self.remaining.get_mut(&boundary) {
            *remaining -= 1;
            if *remaining == 0 {
                self.remaining.remove(&boundary);
                bail!("deterministic transport fault at {boundary:?}")
            }
        }
        Ok(())
    }

    pub fn trace(&self) -> &[FaultBoundary] {
        &self.trace
    }

    pub async fn post_json(
        &mut self,
        client: &reqwest::Client,
        url: &str,
        body: &Value,
    ) -> Result<reqwest::Response> {
        self.checkpoint(FaultBoundary::BeforeRequest)?;
        let response = client
            .post(url)
            .json(body)
            .send()
            .await
            .context("deterministic request transport")?;
        // Failing here deliberately discards a real response after the server
        // could have committed, reproducing an unknown publication outcome.
        self.checkpoint(FaultBoundary::AfterRequestBeforeResponse)?;
        self.checkpoint(FaultBoundary::AfterCommittedResponse)?;
        Ok(response)
    }
}

/// The only alternatives to the shared guarded database, each dedicated to
/// one test and loopback-only. Returns the database name when `url` is:
/// - `127.0.0.1:<port != 5432>/catbird_direct_requests_faketime_<[a-z0-9_]{1,40}>`,
///   a private cluster from `e2e-tests/support/faketime_postgres.py` whose
///   clock the test advances; or
/// - `127.0.0.1:5432/catbird_direct_requests_fault_<16 lowercase hex>`, a
///   dedicated fault-injection clone on the shared cluster.
pub fn dedicated_request_database_name(url: &str) -> Option<&str> {
    let (port, name) = url
        .strip_prefix("postgresql://127.0.0.1:")?
        .split_once('/')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    let valid = if let Some(suffix) = name.strip_prefix("catbird_direct_requests_faketime_") {
        port != 0
            && port != 5432
            && (1..=40).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    } else if let Some(suffix) = name.strip_prefix("catbird_direct_requests_fault_") {
        url == format!("postgresql://127.0.0.1:5432/{name}")
            && suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    } else {
        false
    };
    valid.then_some(name)
}

pub fn validate_request_test_database_url(value: Option<&str>) -> Result<String> {
    match value {
        Some(REQUEST_TEST_DATABASE_URL) => Ok(REQUEST_TEST_DATABASE_NAME.to_owned()),
        Some(url) => match dedicated_request_database_name(url) {
            Some(name) => Ok(name.to_owned()),
            None => bail!(
                "{REQUEST_TEST_DATABASE_ENV} must equal {REQUEST_TEST_DATABASE_URL} or name a dedicated faketime/fault request database"
            ),
        },
        None => bail!("{REQUEST_TEST_DATABASE_ENV} is required"),
    }
}

static ROUTED_DATABASE_URL: OnceLock<String> = OnceLock::new();

/// Target of every harness psql, fixture, and guarded-connection call. Fixed
/// once per process: an explicit `route_to_dedicated_database`, else a
/// dedicated `REQUEST_TEST_DATABASE_URL`, else the shared guarded database.
pub fn request_database_url() -> &'static str {
    ROUTED_DATABASE_URL.get_or_init(|| match std::env::var(REQUEST_TEST_DATABASE_ENV) {
        Ok(url) if dedicated_request_database_name(&url).is_some() => url,
        _ => REQUEST_TEST_DATABASE_URL.to_owned(),
    })
}

/// Route this whole test process to one dedicated database. Must precede the
/// first harness database use; rerouting to a different target fails.
pub fn route_to_dedicated_database(url: &str) -> Result<()> {
    anyhow::ensure!(
        dedicated_request_database_name(url).is_some(),
        "{url} is not a dedicated faketime/fault request database"
    );
    let routed = ROUTED_DATABASE_URL.get_or_init(|| url.to_owned());
    anyhow::ensure!(
        routed == url,
        "request harness already routed to {routed}; cannot reroute to {url}"
    );
    Ok(())
}

fn validate_reviewed_baseline_source() -> Result<()> {
    let baseline = reviewed_baseline();
    anyhow::ensure!(
        baseline.len() == 14,
        "reviewed baseline must contain 14 migrations"
    );
    for (index, entry) in baseline.iter().enumerate() {
        let bytes = entry.sql.as_bytes();
        anyhow::ensure!(
            hex::encode(Sha384::digest(bytes)) == entry.reviewed_sha384,
            "reviewed migration checksum mismatch for {}",
            entry.filename
        );
        let filename_version = entry
            .filename
            .split_once('_')
            .and_then(|(version, _)| version.parse::<i64>().ok())
            .context("invalid reviewed migration filename")?;
        anyhow::ensure!(
            filename_version == entry.version,
            "filename/version mismatch"
        );
        if index > 0 {
            anyhow::ensure!(
                baseline[index - 1].version < entry.version,
                "reviewed migrations are not strictly ordered"
            );
        }
    }
    Ok(())
}

fn validate_reviewed_request_sources() -> Result<()> {
    let migrations = reviewed_request_migrations();
    for (index, entry) in migrations.iter().enumerate() {
        anyhow::ensure!(
            hex::encode(Sha384::digest(entry.sql.as_bytes())) == entry.reviewed_sha384,
            "reviewed request migration checksum mismatch for {}",
            entry.filename
        );
        if index > 0 {
            anyhow::ensure!(
                migrations[index - 1].version < entry.version,
                "reviewed request migrations are not strictly ordered"
            );
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DatabaseAuthority {
    pub database: String,
    pub user: String,
    pub owner: String,
    pub server_address: String,
    pub baseline_migrations: usize,
    pub additive_migrations: usize,
}

pub async fn connect_guarded_request_database(max_connections: u32) -> Result<DatabaseAuthority> {
    anyhow::ensure!(
        max_connections > 0,
        "request test pool must have a connection"
    );
    let raw = std::env::var(REQUEST_TEST_DATABASE_ENV).ok();
    validate_request_test_database_url(raw.as_deref())?;
    let expected_database = validate_request_test_database_url(Some(request_database_url()))?;
    let _setup = DATABASE_SETUP_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| anyhow::anyhow!("encrypted-request database setup lock poisoned"))?;
    let authority = psql_query(
        "SELECT current_database(),current_user,pg_get_userbyid(d.datdba),host(inet_server_addr()) FROM pg_database d WHERE d.datname=current_database()",
    )?;
    let fields = authority.trim().split('\t').collect::<Vec<_>>();
    anyhow::ensure!(
        fields.len() == 4,
        "unexpected database authority projection"
    );
    let database = fields[0].to_owned();
    let user = fields[1].to_owned();
    let owner = fields[2].to_owned();
    let server_address = fields[3].to_owned();
    anyhow::ensure!(
        database == expected_database,
        "unexpected request database {database}"
    );
    anyhow::ensure!(
        user == owner,
        "request database role {user} is not owner {owner}"
    );
    anyhow::ensure!(
        server_address == "127.0.0.1",
        "request database is not loopback: {server_address:?}"
    );

    install_or_validate_reviewed_baseline_at(request_database_url())?;
    install_auth_replay_prerequisite()?;
    install_service_auth_prerequisite()?;
    let ledger: Vec<InstalledMigration> = serde_json::from_str(&psql_query(
        "SELECT coalesce(json_agg(json_build_object('version',version,'description',description,'success',success,'checksum',encode(checksum,'hex')) ORDER BY version),'[]'::json)::text FROM public._sqlx_migrations",
    )?)
    .context("decode encrypted-request migration ledger")?;
    let expected: Vec<_> = reviewed_migrations().collect();
    anyhow::ensure!(
        ledger.len() == expected.len(),
        "request migration ledger count drift: expected {}, found {}",
        expected.len(),
        ledger.len()
    );
    for (row, expected) in ledger.iter().zip(&expected) {
        anyhow::ensure!(
            row.version == expected.version
                && row.description == expected.description
                && row.success
                && row.checksum == expected.reviewed_sha384,
            "reviewed request migration ledger drift at {}",
            expected.version
        );
    }
    Ok(DatabaseAuthority {
        database,
        user,
        owner,
        server_address,
        baseline_migrations: 14,
        additive_migrations: reviewed_request_migrations().len(),
    })
}

fn install_auth_replay_prerequisite() -> Result<()> {
    anyhow::ensure!(
        hex::encode(Sha384::digest(AUTH_JTI_MIGRATION.as_bytes())) == AUTH_JTI_MIGRATION_SHA384,
        "canonical auth JTI migration checksum drift"
    );
    let auth_replay = reviewed_auth_replay_prerequisite();
    let installed = psql_query(&format!(
        "SELECT EXISTS(SELECT 1 FROM public._sqlx_migrations WHERE version={})",
        auth_replay.version
    ))?;
    if installed.trim() == "f" {
        apply_migration(request_database_url(), &auth_replay)?;
    } else {
        psql_exec(AUTH_JTI_MIGRATION)?;
    }
    anyhow::ensure!(
        psql_query("SELECT to_regclass('public.auth_jti_nonce')::text")?.trim() == "auth_jti_nonce",
        "canonical auth JTI replay store is unavailable"
    );
    Ok(())
}

fn install_service_auth_prerequisite() -> Result<()> {
    anyhow::ensure!(
        hex::encode(Sha384::digest(SERVICE_AUTH_MIGRATION.as_bytes()))
            == SERVICE_AUTH_MIGRATION_SHA384,
        "canonical service-auth admission migration checksum drift"
    );
    let exists =
        psql_query("SELECT to_regclass('chat.service_auth_admissions') IS NOT NULL")? == "t\n";
    if !exists {
        psql_exec(SERVICE_AUTH_MIGRATION)?;
    }
    let columns = psql_query(
        "SELECT string_agg(attname||':'||format_type(atttypid,atttypmod)||':'||attnotnull::text,',' ORDER BY attnum) \
         FROM pg_attribute WHERE attrelid='chat.service_auth_admissions'::regclass \
         AND attnum>0 AND NOT attisdropped",
    )?;
    anyhow::ensure!(
        columns.trim() == "admission_id:uuid:true,issuer_did:text:true,endpoint_nsid:text:true,device_id:uuid:true,jti_sha256:bytea:true,token_sha256:bytea:true,token_iat:timestamp with time zone:true,token_exp:timestamp with time zone:true,consumed_at:timestamp with time zone:true",
        "service-auth admission column contract drift"
    );
    let constraints = psql_query(
        "SELECT string_agg(conname,',' ORDER BY conname) FROM pg_constraint \
         WHERE conrelid='chat.service_auth_admissions'::regclass",
    )?;
    anyhow::ensure!(
        constraints.trim() == "service_auth_admissions_endpoint_chat,service_auth_admissions_issuer_nonempty,service_auth_admissions_jti_digest,service_auth_admissions_jti_once,service_auth_admissions_pkey,service_auth_admissions_time_profile,service_auth_admissions_token_digest",
        "service-auth admission constraint contract drift"
    );
    anyhow::ensure!(
        psql_query("SELECT to_regclass('chat.service_auth_admissions_expiry_idx')::text")?.trim()
            == "chat.service_auth_admissions_expiry_idx",
        "service-auth admission expiry index is unavailable"
    );
    let ledger_row = psql_query(&format!(
        "SELECT description||E'\\t'||success::text||E'\\t'||encode(checksum,'hex') \
         FROM public._sqlx_migrations WHERE version={SERVICE_AUTH_MIGRATION_VERSION}"
    ))?;
    if ledger_row.trim().is_empty() {
        psql_exec(&format!(
            "INSERT INTO public._sqlx_migrations(version,description,success,checksum,execution_time) \
             VALUES({SERVICE_AUTH_MIGRATION_VERSION},'{SERVICE_AUTH_MIGRATION_DESCRIPTION}',TRUE,decode('{SERVICE_AUTH_MIGRATION_SHA384}','hex'),0)"
        ))?;
    }
    let ledger_row = psql_query(&format!(
        "SELECT description||E'\\t'||success::text||E'\\t'||encode(checksum,'hex') \
         FROM public._sqlx_migrations WHERE version={SERVICE_AUTH_MIGRATION_VERSION}"
    ))?;
    anyhow::ensure!(
        ledger_row.trim()
            == format!(
                "{SERVICE_AUTH_MIGRATION_DESCRIPTION}\ttrue\t{SERVICE_AUTH_MIGRATION_SHA384}"
            ),
        "service-auth migration ledger row conflicts with reviewed source"
    );
    Ok(())
}

#[derive(Deserialize)]
struct InstalledMigration {
    version: i64,
    description: String,
    success: bool,
    checksum: String,
}

/// Install the reviewed request schema on a dedicated loopback fixture database.
pub fn install_reviewed_dedicated_baseline(db_url: &str) -> Result<()> {
    anyhow::ensure!(
        dedicated_request_database_name(db_url).is_some(),
        "request schema installation requires a dedicated fixture database"
    );
    install_or_validate_reviewed_baseline_at(db_url)
}

fn install_or_validate_reviewed_baseline_at(db_url: &str) -> Result<()> {
    validate_request_test_database_url(Some(db_url))?;
    assert_current_migration_frontier(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../server/migrations"
    )));
    validate_reviewed_baseline_source()?;
    validate_reviewed_request_sources()?;
    let ledger_exists = psql_query_at(
        db_url,
        "SELECT CASE WHEN to_regclass('public._sqlx_migrations') IS NULL THEN '0' ELSE '1' END",
    )? == "1\n";
    let installed_versions = if ledger_exists {
        psql_query_at(
            db_url,
            "SELECT version::text FROM public._sqlx_migrations ORDER BY version",
        )?
        .lines()
        .map(str::parse::<i64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse installed migration versions")?
    } else {
        Vec::new()
    };
    if !installed_versions.is_empty() && installed_versions.len() < 14 {
        bail!("encrypted-request database contains a partial reviewed baseline")
    }
    if installed_versions.is_empty() {
        psql_exec_at(db_url,
            "CREATE TABLE IF NOT EXISTS public._sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL)",
        )?;
        for migration in reviewed_baseline() {
            apply_migration(db_url, &migration)?;
        }
    }

    psql_exec_at(db_url, FEDERATION_CACHE_SCHEMA)?;
    for migration in reviewed_prerequisites() {
        anyhow::ensure!(
            hex::encode(Sha384::digest(migration.sql.as_bytes())) == migration.reviewed_sha384,
            "prerequisite source checksum mismatch for {}",
            migration.filename
        );
        if !installed_versions.contains(&migration.version) {
            apply_migration(db_url, &migration)?;
        }
    }
    let inventory_gc_contract = psql_query_at(db_url,
        "SELECT (position('device_inventory_items' in immutable.prosrc)>0 AND position('session_replication_role' in immutable.prosrc)=0)::text||E'\\t'||(count(gc.oid)=2 AND bool_and(position('session_replication_role' in gc.prosrc)=0))::text FROM pg_proc immutable JOIN pg_namespace immutable_ns ON immutable_ns.oid=immutable.pronamespace LEFT JOIN pg_proc gc ON gc.pronamespace=immutable.pronamespace AND gc.proname IN ('gc_expired_inventory_sessions','gc_expired_device_inventory_sessions') WHERE immutable_ns.nspname='chat' AND immutable.proname='enforce_immutable_identity' GROUP BY immutable.prosrc",
    )?;
    anyhow::ensure!(
        inventory_gc_contract.trim() == "true\ttrue",
        "inventory-GC immutable-row allowlist contract is unavailable"
    );
    for migration in reviewed_request_migrations() {
        if !installed_versions.contains(&migration.version) {
            apply_migration(db_url, &migration)?;
        }
    }
    Ok(())
}

fn apply_migration(db_url: &str, migration: &BaselineMigration) -> Result<()> {
    let checksum = hex::encode(Sha384::digest(migration.sql.as_bytes()));
    let escaped_description = migration.description.replace('\'', "''");
    let script = format!(
        "BEGIN; SELECT pg_advisory_xact_lock(20260919); SET LOCAL chat.operation_claim_activation_approved = 'handlers-and-legacy-apis-sealed'; {}\nINSERT INTO public._sqlx_migrations(version,description,success,checksum,execution_time) VALUES({},'{}',TRUE,decode('{}','hex'),0); COMMIT;",
        migration.sql, migration.version, escaped_description, checksum
    );
    psql_exec_at(db_url, &script).with_context(|| format!("apply {}", migration.filename))
}

pub fn psql_query(sql: &str) -> Result<String> {
    psql_query_at(request_database_url(), sql)
}

fn psql_query_at(db_url: &str, sql: &str) -> Result<String> {
    let output = Command::new("psql")
        .args([
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-A",
            "-t",
            "-F",
            "\t",
            "-d",
            db_url,
            "-c",
            sql,
        ])
        .output()
        .context("launch psql for encrypted-request harness")?;
    anyhow::ensure!(
        output.status.success(),
        "psql query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).context("psql returned non-UTF8 output")
}

fn psql_exec(sql: &str) -> Result<()> {
    psql_exec_at(request_database_url(), sql)
}

fn psql_exec_at(db_url: &str, sql: &str) -> Result<()> {
    let output = Command::new("psql")
        .args(["-X", "-v", "ON_ERROR_STOP=1", "-q", "-d", db_url, "-c", sql])
        .output()
        .context("launch psql mutation for encrypted-request harness")?;
    anyhow::ensure!(
        output.status.success(),
        "psql mutation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[derive(Clone, Debug)]
pub struct HarnessPrerequisites {
    pub server_binary: PathBuf,
    pub auth_fixture: PathBuf,
}

impl HarnessPrerequisites {
    pub fn from_env() -> Result<Self> {
        let server_binary = required_file(REQUEST_SERVER_BINARY_ENV)?;
        let auth_fixture = required_file(REQUEST_AUTH_FIXTURE_ENV)?;
        let metadata = std::fs::metadata(&server_binary)
            .with_context(|| format!("stat server binary {}", server_binary.display()))?;
        anyhow::ensure!(
            metadata.is_file() && metadata.len() > 0,
            "server binary is empty"
        );
        anyhow::ensure!(
            server_binary.file_name().and_then(|name| name.to_str()) == Some("catbird-server"),
            "{REQUEST_SERVER_BINARY_ENV} must name the shipping catbird-server executable"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            anyhow::ensure!(
                metadata.permissions().mode() & 0o111 != 0,
                "server binary is not executable"
            );
        }
        let fixture_bytes = std::fs::read(&auth_fixture)
            .with_context(|| format!("read auth fixture {}", auth_fixture.display()))?;
        serde_json::from_slice::<Value>(&fixture_bytes).context("auth fixture is not JSON")?;
        Ok(Self {
            server_binary,
            auth_fixture,
        })
    }
}

fn required_file(variable: &str) -> Result<PathBuf> {
    let path = std::env::var_os(variable).context(format!("{variable} is required"))?;
    let path = PathBuf::from(path);
    anyhow::ensure!(path.is_absolute(), "{variable} must be an absolute path");
    anyhow::ensure!(
        path.is_file(),
        "{variable} does not name a file: {}",
        path.display()
    );
    Ok(path)
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestCapabilities {
    pub can_preview: bool,
    pub can_accept: bool,
    pub can_close: bool,
    pub can_send: bool,
    pub can_emit_receipts: bool,
    pub can_administer: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RequestConsent {
    IncomingPending,
    OutgoingPending,
    Accepted,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestPreview {
    pub text: String,
    pub consent: RequestConsent,
    pub capabilities: RequestCapabilities,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SentRequest {
    pub conversation_id: String,
    pub message_id: String,
    pub request_id: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservedEffects {
    pub typing: usize,
    pub receipts: usize,
    pub application_sends: usize,
    pub notifications_with_plaintext: usize,
}

impl ObservedEffects {
    pub fn consent_sensitive_count(&self) -> usize {
        self.typing + self.receipts + self.application_sends + self.notifications_with_plaintext
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServerSnapshot {
    pub request_rows: usize,
    pub message_rows: usize,
    pub welcome_rows: usize,
    pub plaintext_matches: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushAuthSnapshot {
    pub device_auth_generation: i64,
    pub key_enrollment_auth_generation: i64,
    /// The device's whole `chat.push_gateway_bindings` row (D2), as JSON.
    pub gateway_binding: Value,
    pub service_jti_rows: usize,
    pub chat_admission_rows: usize,
}

pub struct FixtureProcess {
    child: Child,
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct HttpsDidFixture {
    pub port: u16,
    pub ca_pem: PathBuf,
    pub root: PathBuf,
    pub hosts: Vec<String>,
    _process: FixtureProcess,
}

impl HttpsDidFixture {
    pub fn reserve_port() -> Result<u16> {
        Ok(std::net::TcpListener::bind("127.0.0.1:0")
            .context("reserve HTTPS DID fixture port")?
            .local_addr()?
            .port())
    }

    pub fn start(port: u16, documents: &[(String, Value)]) -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "catbird-request-did-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root)?;
        let ca_key = root.join("ca-key.pem");
        let ca_pem = root.join("ca.pem");
        let server_key = root.join("server-key.pem");
        let server_csr = root.join("server.csr");
        let server_pem = root.join("server.pem");
        let extension = root.join("server.ext");
        let mut hosts = documents
            .iter()
            .map(|(did, _)| {
                did.strip_prefix("did:web:")
                    .context("fixture identity is not did:web")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>>>()?;
        anyhow::ensure!(
            hosts.len() == documents.len() && hosts.iter().all(|host| !host.contains(':')),
            "fixture identities must be bare did:web hosts"
        );
        hosts.push(RELATIONSHIP_APPVIEW_HOST.to_owned());
        hosts.sort();
        hosts.dedup();
        let subject_alt_names = hosts
            .iter()
            .map(|host| format!("DNS:{host}"))
            .collect::<Vec<_>>()
            .join(",");
        std::fs::write(
            &extension,
            format!("subjectAltName={subject_alt_names}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"),
        )?;
        run_checked(
            Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    // Covers faketime runs that advance every clock past the
                    // seven-day request import horizon.
                    "90",
                    "-subj",
                    "/CN=Catbird Request Fixture CA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout",
                ])
                .arg(&ca_key)
                .arg("-out")
                .arg(&ca_pem),
            "generate HTTPS fixture CA",
        )?;
        run_checked(
            Command::new("openssl")
                .args([
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-subj",
                    "/CN=request-fixture.catbird.blue",
                    "-keyout",
                ])
                .arg(&server_key)
                .arg("-out")
                .arg(&server_csr),
            "generate HTTPS fixture CSR",
        )?;
        run_checked(
            Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-days",
                    // Covers faketime runs that advance every clock past the
                    // seven-day request import horizon.
                    "90",
                    "-sha256",
                    "-CAcreateserial",
                    "-in",
                ])
                .arg(&server_csr)
                .arg("-CA")
                .arg(&ca_pem)
                .arg("-CAkey")
                .arg(&ca_key)
                .arg("-extfile")
                .arg(&extension)
                .arg("-out")
                .arg(&server_pem),
            "sign HTTPS fixture certificate",
        )?;
        let mut full_chain = std::fs::read(&server_pem)?;
        full_chain.push(b'\n');
        full_chain.extend_from_slice(&std::fs::read(&ca_pem)?);
        std::fs::write(&server_pem, full_chain)?;
        for (did, document) in documents {
            let host = did
                .strip_prefix("did:web:")
                .context("fixture identity is not did:web")?;
            anyhow::ensure!(
                !host.contains(':'),
                "fixture identity must be a bare did:web"
            );
            let directory = root.join(host).join(".well-known");
            std::fs::create_dir_all(&directory)?;
            std::fs::write(directory.join("did.json"), serde_json::to_vec(document)?)?;
            // Every served party has published its chat declaration, as an
            // enrolled account does; tests override or delete the file.
            write_chat_declaration(&root, did, "all")?;
            FIXTURE_PDS_ROOTS
                .lock()
                .map_err(|_| anyhow::anyhow!("fixture PDS registry poisoned"))?
                .insert(did.clone(), root.clone());
        }
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("support/https_did_fixture.py");
        let mut child = Command::new("python3")
            .arg(script)
            .arg(&root)
            .arg(&server_pem)
            .arg(&server_key)
            .arg(port.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("start HTTPS DID fixture")?;
        let ready = read_child_line(&mut child, "HTTPS DID fixture")?;
        let ready: Value = serde_json::from_str(&ready)?;
        anyhow::ensure!(ready["port"] == port, "HTTPS DID fixture port drift");
        Ok(Self {
            port,
            ca_pem,
            root,
            hosts,
            _process: FixtureProcess { child },
        })
    }
}

fn run_checked(command: &mut Command, label: &str) -> Result<()> {
    let output = command.output().with_context(|| label.to_owned())?;
    anyhow::ensure!(
        output.status.success(),
        "{label}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn read_child_line(child: &mut Child, label: &str) -> Result<String> {
    let stdout = child.stdout.take().context(format!("{label} stdout"))?;
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .with_context(|| format!("read {label} readiness"))?;
    anyhow::ensure!(!line.trim().is_empty(), "{label} exited before readiness");
    Ok(line)
}

#[derive(Clone)]
pub struct ServiceIdentity {
    pub did: String,
    pub device_id: Uuid,
    jwt_key: SigningKey,
    read_signers: Arc<Mutex<HashMap<(String, Uuid), SignatureKeyPair>>>,
    pub jwt_jwk: Value,
    audience: String,
}

impl ServiceIdentity {
    pub fn new(did: String) -> Self {
        let jwt_key = <SigningKey as p256::elliptic_curve::Generate>::generate();
        let point = jwt_key.verifying_key().to_sec1_point(false);
        let jwt_jwk = json!({
            "kty":"EC", "crv":"P-256",
            "x":URL_SAFE_NO_PAD.encode(point.x().expect("P256 x")),
            "y":URL_SAFE_NO_PAD.encode(point.y().expect("P256 y"))
        });
        Self {
            did,
            device_id: Uuid::new_v4(),
            jwt_key,
            read_signers: Arc::default(),
            jwt_jwk,
            audience: "did:web:chat.catbird.blue#atproto_mls".to_owned(),
        }
    }

    /// Bind the same MLS key this synthetic device used to enroll. Multiple
    /// devices may share an account JWT key, but their read signers stay distinct.
    pub fn bind_read_signer(&self, engine: &MlsEngine, identity: &str) -> Result<()> {
        self.bind_read_context(&engine.context(), identity)
    }

    pub fn bind_read_context(&self, ctx: &catbird_mls::MLSContext, identity: &str) -> Result<()> {
        anyhow::ensure!(
            identity == format!("{}#{}", self.did, self.device_id),
            "fixture MLS identity differs from the read device"
        );
        let raw = ctx.export_identity_key(identity.to_owned())?;
        let signer: SignatureKeyPair = serde_json::from_slice(&raw)?;
        self.read_signers
            .lock()
            .map_err(|_| anyhow::anyhow!("fixture read signer lock poisoned"))?
            .insert((self.did.clone(), self.device_id), signer);
        Ok(())
    }

    fn fixture_read_headers(
        &self,
        nsid: &str,
        raw_query: Option<&str>,
    ) -> Result<Vec<(String, String)>> {
        let signers = self
            .read_signers
            .lock()
            .map_err(|_| anyhow::anyhow!("fixture read signer lock poisoned"))?;
        let Some(signer) = signers.get(&(self.did.clone(), self.device_id)) else {
            // Unenrolled fixture identities can still exercise the server's rejection.
            return Ok(Vec::new());
        };
        let pairs: Vec<_> =
            url::form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()).collect();
        let pairs: Vec<_> = pairs
            .iter()
            .map(|(k, v)| (k.as_ref(), v.as_ref()))
            .collect();
        let canonical = chat_wire::canonical_query_string(&pairs);
        Ok(chat_wire::build_chat_read_headers(
            nsid,
            &canonical,
            &self.did,
            &self.device_id.to_string(),
            signer,
            monotonic_utc_now().timestamp_millis(),
        )?
        .into_iter()
        .map(|header| (header.name, header.value))
        .collect())
    }

    pub fn with_audience(mut self, audience: &str) -> Self {
        self.audience = format!("{audience}#atproto_mls");
        self
    }

    pub fn did_document(&self) -> Value {
        let pds_host = self.did.strip_prefix("did:web:").expect("fixture did:web");
        json!({
            "id":self.did,
            "verificationMethod":[{
                "id":format!("{}#atproto", self.did),
                "type":"JsonWebKey2020",
                "controller":self.did,
                "publicKeyJwk":self.jwt_jwk
            }],
            "service":[{
                "id":"#atproto_pds",
                "type":"AtprotoPersonalDataServer",
                "serviceEndpoint":format!("https://{pds_host}")
            }]
        })
    }

    fn jwt_with_jti(&self, nsid: &str, valid_signature: bool, jti: Uuid) -> String {
        let now = monotonic_utc_now().timestamp();
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(
                &json!({"alg":"ES256","typ":"JWT","kid":format!("{}#atproto",self.did)}),
            )
            .unwrap(),
        );
        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"iss":self.did,"aud":self.audience,"lxm":nsid,"iat":now,"exp":now+60,"jti":jti.to_string()})).unwrap(),
        );
        let input = format!("{header}.{claims}");
        let signature: Signature = if valid_signature {
            self.jwt_key.sign(input.as_bytes())
        } else {
            SigningKey::from_bytes((&[99_u8; 32]).into())
                .expect("negative key")
                .sign(input.as_bytes())
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    fn jwt(&self, nsid: &str, valid_signature: bool) -> String {
        self.jwt_with_jti(nsid, valid_signature, Uuid::new_v4())
    }

    /// Mint a short-lived exact-NSID fixture token with a caller-selected JTI.
    /// The signing key remains process-local; this exists only so the shipping
    /// router replay store can be exercised with the exact same bearer twice.
    pub fn scoped_jwt_with_jti(&self, nsid: &str, jti: Uuid) -> String {
        self.jwt_with_jti(nsid, true, jti)
    }

    pub async fn post(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        nsid: &str,
        body: &Value,
        valid_signature: bool,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let response = client
            .post(format!("{base_url}/xrpc/{nsid}"))
            .bearer_auth(self.jwt(nsid, valid_signature))
            .json(body)
            .send()
            .await
            .context("shipping router request")?;
        let status = response.status();
        let bytes = response.bytes().await?.to_vec();
        Ok((status, bytes))
    }

    pub async fn get(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        nsid: &str,
        parameters: &[(String, String)],
    ) -> Result<(StatusCode, Vec<u8>)> {
        anyhow::ensure!(
            !parameters.iter().any(|(key, _)| key == "actorDeviceId"),
            "actor is supplied by fixture identity"
        );
        let mut query = vec![("actorDeviceId".to_owned(), self.device_id.to_string())];
        query.extend_from_slice(parameters);
        let query = chat_wire::canonical_query_string(
            &query
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
        );
        self.forward_exact_service_request(
            client,
            base_url,
            reqwest::Method::GET,
            nsid,
            Some(&query),
            None,
        )
        .await
    }

    /// Forward one exact client-produced XRPC body/query through the normal
    /// scoped service-auth verifier. The synthetic identity and signing key
    /// stay process-local; this helper neither injects actor coordinates nor
    /// parses and reserializes the client's wire bytes.
    pub async fn forward_exact_service_request(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        method: reqwest::Method,
        nsid: &str,
        encoded_query: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let headers = if method == reqwest::Method::GET {
            self.fixture_read_headers(nsid, encoded_query)?
        } else {
            Vec::new()
        };
        self.forward_exact_service_request_with_headers(
            client,
            base_url,
            method,
            nsid,
            encoded_query,
            body,
            &headers,
        )
        .await
    }

    /// Authenticate the gateway hop and preserve the originating client's read
    /// proof. A missing or partial proof is left for the delivery service to reject.
    pub async fn forward_exact_service_request_with_headers(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        method: reqwest::Method,
        nsid: &str,
        encoded_query: Option<&str>,
        body: Option<&[u8]>,
        headers: &[(String, String)],
    ) -> Result<(StatusCode, Vec<u8>)> {
        let suffix = nsid
            .strip_prefix("blue.catbird.chat.")
            .context("local fixture only forwards blue.catbird.chat endpoints")?;
        anyhow::ensure!(
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "invalid local fixture endpoint NSID"
        );
        anyhow::ensure!(
            encoded_query.is_none_or(|query| !query.starts_with('?') && !query.contains('#')),
            "encoded query must omit '?' and fragments"
        );
        match method {
            reqwest::Method::GET => anyhow::ensure!(body.is_none(), "GET body is forbidden"),
            reqwest::Method::POST => {
                anyhow::ensure!(body.is_some(), "POST body is required")
            }
            _ => anyhow::bail!("local fixture permits only GET and POST"),
        }
        let mut url = format!("{base_url}/xrpc/{nsid}");
        if let Some(query) = encoded_query.filter(|query| !query.is_empty()) {
            url.push('?');
            url.push_str(query);
        }
        let mut request = client
            .request(method, url)
            .bearer_auth(self.jwt(nsid, true));
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(chat_wire::CHAT_READ_HEADER)
                || name.eq_ignore_ascii_case(chat_wire::CHAT_READ_SIG_HEADER)
            {
                request = request.header(name.as_str(), value.as_str());
            }
        }
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let response = request
            .send()
            .await
            .context("local fixture exact service forwarding")?;
        let status = response.status();
        Ok((status, response.bytes().await?.to_vec()))
    }

    pub async fn get_device_key(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        owner_did: &str,
        device_id: Uuid,
        key_id: &str,
    ) -> Result<(StatusCode, Vec<u8>)> {
        const NSID: &str = "blue.catbird.chat.getDeviceKey";
        self.get(
            client,
            base_url,
            NSID,
            &[
                ("ownerDid".to_owned(), owner_did.to_owned()),
                ("deviceId".to_owned(), device_id.to_string()),
                ("keyId".to_owned(), key_id.to_owned()),
            ],
        )
        .await
    }
}

pub fn seed_service_device(identity: &ServiceIdentity, mls_public_key: &[u8]) -> Result<()> {
    let jkt = jwk_thumbprint(&identity.jwt_jwk)?;
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(mls_public_key));
    let public_hex = hex::encode(mls_public_key);
    psql_exec(&format!(
        "BEGIN; \
         INSERT INTO chat.principals(user_did,created_at) VALUES('{did}',clock_timestamp()) ON CONFLICT DO NOTHING; \
         INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,auth_generation,capabilities,created_at,updated_at) \
         VALUES('{did}','{device}','c01-fixture','active','{jkt}',1,chat.protocol_capabilities(),clock_timestamp(),clock_timestamp()) \
         ON CONFLICT(user_did,device_id) DO NOTHING; \
         INSERT INTO chat.device_keys(user_did,device_id,key_id,signing_public_key,enrollment_auth_generation,created_at) \
         VALUES('{did}','{device}','{key_id}',decode('{public_hex}','hex'),1,clock_timestamp()) \
         ON CONFLICT(user_did,device_id,key_id) DO NOTHING; COMMIT;",
        did = identity.did,
        device = identity.device_id,
    ))?;
    let root = FIXTURE_PDS_ROOTS
        .lock()
        .map_err(|_| anyhow::anyhow!("fixture PDS registry poisoned"))?
        .get(&identity.did)
        .cloned();
    match root {
        Some(root) => publish_device_key(&root, &identity.did, mls_public_key),
        None => Ok(()),
    }
}

fn jwk_thumbprint(jwk: &Value) -> Result<String> {
    let canonical = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        jwk["x"].as_str().context("JWK x")?,
        jwk["y"].as_str().context("JWK y")?
    );
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
}

pub fn signed_mls_request(
    engine: &MlsEngine,
    identity: &str,
    kind: DirectRequestKind,
    body: Value,
) -> Result<Value> {
    let transcript = protocol::direct_request_signing_bytes(kind, &serde_json::to_vec(&body)?)?;
    let signature = engine.sign_identity(identity, transcript)?;
    let wrapper = json!({"body":body,"signature":STANDARD.encode(signature)});
    let public = engine.identity_public_key(identity)?;
    protocol::verify_signed_request(kind, &serde_json::to_vec(&wrapper)?, &public)?;
    Ok(wrapper)
}

static LAST_OBSERVED_UTC_NOW: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn monotonic_utc_now() -> chrono::DateTime<chrono::Utc> {
    for _ in 0..10 {
        let now = chrono::Utc::now();
        let ts = now.timestamp();
        let last = LAST_OBSERVED_UTC_NOW.load(std::sync::atomic::Ordering::Relaxed);
        if last == 0 || ts + 5 >= last {
            LAST_OBSERVED_UTC_NOW.fetch_max(ts, std::sync::atomic::Ordering::Relaxed);
            return now;
        }
        std::thread::yield_now();
    }
    chrono::Utc::now()
}

pub fn canonical_now() -> String {
    monotonic_utc_now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn canonical_future(days: i64) -> String {
    (monotonic_utc_now() + chrono::Duration::days(days))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Publish `did`'s `blue.catbird.chat.declaration/self` on the HTTPS fixture
/// PDS rooted at `root`, homed on the fixture DS. Prepare resolves both
/// parties' homes from this record and consent reads its `allowIncoming`;
/// without it a party has no home (`RecipientAuthorityUnsupported`) and
/// `following` consent.
pub fn write_chat_declaration(root: &Path, did: &str, allow_incoming: &str) -> Result<()> {
    let directory = root.join("_policy/catbirdDeclaration");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join(did.replace(':', "%3A")),
        serde_json::to_vec(&json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": allow_incoming,
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": canonical_now()
        }))?,
    )?;
    Ok(())
}

/// The Welcome bootstrap a recipient core reconstructs from the publication
/// (catbird-mls `direct_request_receive::bootstrap`): the sender's bootstrap
/// without its sender-only opening capture, which a recipient never holds.
/// The core's cached Welcome import is keyed to its exact input, so a device
/// the fixture imports natively must be given what the core itself imports.
pub fn recipient_bootstrap(sender: &DirectRequestBootstrap) -> DirectRequestBootstrap {
    DirectRequestBootstrap {
        opening: None,
        ..sender.clone()
    }
}

/// Append `key` to `did`'s `blue.catbird.chat.device` records (listRecords) on
/// the HTTPS fixture PDS rooted at `root`: the repository authorization of the
/// account's MLS signature keys.
fn publish_device_key(root: &Path, did: &str, key: &[u8]) -> Result<()> {
    let directory = root.join("_policy/deviceKeys");
    std::fs::create_dir_all(&directory)?;
    let path = directory.join(did.replace(':', "%3A"));
    let mut published: Value = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => json!({"records": []}),
        Err(error) => return Err(error.into()),
    };
    let encoded = STANDARD.encode(key);
    let records = published["records"]
        .as_array_mut()
        .context("published device records")?;
    if !records
        .iter()
        .any(|record| record["value"]["mlsSignaturePublicKey"]["$bytes"] == encoded)
    {
        records.push(json!({"value": {
            "algorithm": "ed25519",
            "mlsSignaturePublicKey": {"$bytes": encoded},
            "createdAt": canonical_now()
        }}));
    }
    std::fs::write(path, serde_json::to_vec(&published)?)?;
    Ok(())
}

pub fn request_database_snapshot(request_id: Uuid) -> Result<ServerSnapshot> {
    let row = psql_query(&format!(
        "SELECT \
          (SELECT count(*) FROM chat.direct_request_attempts WHERE request_id='{request_id}'), \
          (SELECT count(*) FROM chat.entries WHERE transition_id='{request_id}'), \
          (SELECT count(*) FROM chat.direct_request_device_deliveries WHERE request_id='{request_id}'), \
          (SELECT count(*) FROM chat.entries WHERE transition_id='{request_id}' AND position(convert_to('Real encrypted first contact','UTF8') in accepted_payload_bytes)>0)"
    ))?;
    let fields = row.trim().split('\t').collect::<Vec<_>>();
    anyhow::ensure!(fields.len() == 4, "unexpected request snapshot");
    Ok(ServerSnapshot {
        request_rows: fields[0].parse()?,
        message_rows: fields[1].parse()?,
        welcome_rows: fields[2].parse()?,
        plaintext_matches: fields[3].parse()?,
    })
}

/// `I14`/`O7`: closing removes operational rows, not immutable terminal evidence.
/// Inspect the live schema so adding a conversation/request table cannot silently
/// weaken these assertions. Request attempts are permanent signed idempotency
/// receipts, without a conversation id; operation completions and close events
/// likewise intentionally survive the operational wipe.
pub fn assert_closed_conversation_wiped(
    conversation_id: Uuid,
    request_id: Option<Uuid>,
) -> Result<()> {
    let request_filter = if request_id.is_some() {
        "OR c.column_name IN ('request_id','direct_request_id')"
    } else {
        ""
    };
    let statements = psql_query(&format!(
        "SELECT string_agg(format( \
             'SELECT %L AS source, count(*) AS row_count FROM %I.%I WHERE %I::text = %L', \
             c.table_schema||'.'||c.table_name||'.'||c.column_name, \
             c.table_schema,c.table_name,c.column_name, \
             CASE WHEN c.column_name IN ('conversation_id','convo_id') THEN '{conversation_id}' ELSE '{}' END), \
             ' UNION ALL ' ORDER BY c.table_schema,c.table_name,c.column_name) \
         FROM information_schema.columns c \
         JOIN information_schema.tables t USING (table_schema,table_name) \
         WHERE t.table_type='BASE TABLE' AND c.table_schema IN ('chat','public') \
           AND c.table_name NOT IN ('operation_claims','idempotency_records','direct_request_attempts') \
           AND (c.column_name IN ('conversation_id','convo_id') {request_filter})",
        request_id.map(|id| id.to_string()).unwrap_or_default(),
    ))?;
    anyhow::ensure!(
        !statements.trim().is_empty(),
        "operational schema is missing"
    );
    let residue = psql_query(&format!(
        "SELECT source||'='||row_count FROM ({}) residue WHERE row_count<>0 ORDER BY source",
        statements.trim(),
    ))?;
    anyhow::ensure!(
        residue.trim().is_empty(),
        "closed conversation {conversation_id} retains operational rows: {residue}"
    );
    let terminal_count = psql_query(&format!(
        "SELECT count(*) FROM chat.conversation_close_terminal_entries terminal \
           JOIN chat.events event USING (event_position) \
          WHERE event.event_kind='conversationClosed' \
            AND convert_from(event.payload_bytes,'UTF8')::jsonb->>'conversationId'='{conversation_id}'"
    ))?;
    anyhow::ensure!(
        terminal_count.trim() == "1",
        "closed conversation must retain exactly one authenticated close event, found {terminal_count}"
    );
    Ok(())
}

pub fn push_auth_snapshot(identity: &ServiceIdentity) -> Result<PushAuthSnapshot> {
    let row = psql_query(&format!(
        "SELECT d.auth_generation,k.enrollment_auth_generation,to_jsonb(b), \
          (SELECT count(*) FROM auth_jti_nonce WHERE issuer_did='{did}'), \
          (SELECT count(*) FROM chat.service_auth_admissions WHERE issuer_did='{did}') \
         FROM chat.devices d \
         JOIN chat.device_keys k USING(user_did,device_id) \
         JOIN chat.push_gateway_bindings b USING(user_did,device_id) \
         WHERE d.user_did='{did}' AND d.device_id='{device}'",
        did = identity.did,
        device = identity.device_id,
    ))?;
    let fields = row.trim().split('\t').collect::<Vec<_>>();
    anyhow::ensure!(fields.len() == 5, "unexpected push auth snapshot");
    Ok(PushAuthSnapshot {
        device_auth_generation: fields[0].parse()?,
        key_enrollment_auth_generation: fields[1].parse()?,
        gateway_binding: serde_json::from_str(fields[2])?,
        service_jti_rows: fields[3].parse()?,
        chat_admission_rows: fields[4].parse()?,
    })
}

/// Targeted D2 wake run: the fixture drives exactly this publication's push
/// event through the production worker once `trigger_path` exists and writes
/// the outcome to `result_path`.
pub struct PushFixtureConfig {
    pub event_id: Uuid,
    pub trigger_path: PathBuf,
    pub result_path: PathBuf,
}

pub fn request_push_event_id(request_id: Uuid) -> Result<Uuid> {
    let id = psql_query(&format!(
        "SELECT event_id FROM chat.direct_request_push_events WHERE request_id='{request_id}'"
    ))?;
    Uuid::parse_str(id.trim()).context("exact request push event identity")
}

pub struct ShippingServerFixture {
    pub base_url: String,
    pub receipt_document: Vec<u8>,
    pub receipt_public_key: Vec<u8>,
    pub sequencer_receipt_public_key: Vec<u8>,
    /// Compressed P-256 `#atproto` key the fixture DS signs service JWTs and
    /// D2 Push Gateway wakes with (`SIGNING_KEY_PEM`).
    pub service_public_key: Vec<u8>,
    _process: FixtureProcess,
}

impl ShippingServerFixture {
    pub fn start(https: &HttpsDidFixture) -> Result<Self> {
        Self::start_configured(https, None, None, true)
    }
    pub fn start_without_sequencer_receipts(https: &HttpsDidFixture) -> Result<Self> {
        Self::start_configured(https, None, None, false)
    }
    pub fn start_with_client_runtime(
        https: &HttpsDidFixture,
        subscription_endpoint: &str,
    ) -> Result<Self> {
        let endpoint = reqwest::Url::parse(subscription_endpoint)
            .context("client runtime subscription endpoint is not a URL")?;
        anyhow::ensure!(
            endpoint.scheme() == "wss"
                && endpoint.host_str() == Some("chat.catbird.blue")
                && endpoint.port().is_none()
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none()
                && endpoint.path() == "/xrpc/blue.catbird.chat.subscribeEvents",
            "client runtime subscription endpoint must be canonical chat.catbird.blue wss subscribeEvents URL"
        );
        Self::start_configured(https, None, Some(subscription_endpoint), true)
    }
    pub fn start_with_push(https: &HttpsDidFixture, push: &PushFixtureConfig) -> Result<Self> {
        anyhow::ensure!(
            push.trigger_path.is_absolute() && push.result_path.is_absolute(),
            "push trigger/result paths must be absolute"
        );
        Self::start_configured(https, Some(push), None, true)
    }
    fn start_configured(
        https: &HttpsDidFixture,
        push: Option<&PushFixtureConfig>,
        subscription_endpoint: Option<&str>,
        issue_sequencer_receipts: bool,
    ) -> Result<Self> {
        let binary = required_file(REQUEST_SERVER_FIXTURE_BINARY_ENV)?;
        anyhow::ensure!(
            binary.file_name().and_then(|name| name.to_str())
                == Some("encrypted_request_server_fixture"),
            "{REQUEST_SERVER_FIXTURE_BINARY_ENV} must name encrypted_request_server_fixture"
        );
        let receipt = SigningKey::from_bytes((&[41_u8; 32]).into())?;
        let service = SigningKey::from_bytes((&[42_u8; 32]).into())?;
        let sequencer_receipt = SigningKey::from_bytes((&[43_u8; 32]).into())?;
        let sequencer_receipt_point = sequencer_receipt.verifying_key().to_sec1_point(true);
        let receipt_point = receipt.verifying_key().to_sec1_point(true);
        let receipt_key_id = protocol::direct_request_receipt_key_id(receipt_point.as_bytes())?;
        let retained_keys: Value = serde_json::from_str(&psql_query(
            "SELECT coalesce(json_agg(json_build_object('keyId',key_id,'publicKey',encode(public_key,'base64')) ORDER BY key_id),'[]'::json)::text FROM chat.direct_request_receipt_keys",
        )?)?;
        let mut methods = retained_keys
            .as_array()
            .context("request receipt key registry projection")?
            .iter()
            .map(|retained| -> Result<Value> {
                let key = STANDARD.decode(
                    retained["publicKey"]
                        .as_str()
                        .context("retained receipt public key")?,
                )?;
                anyhow::ensure!(
                    protocol::direct_request_receipt_key_id(&key)? == retained["keyId"],
                    "retained receipt key ID mismatch"
                );
                let mut multikey = vec![0x80, 0x24];
                multikey.extend_from_slice(&key);
                Ok(json!({
                    "id":retained["keyId"],
                    "controller":"did:web:chat.catbird.blue",
                    "type":"Multikey",
                    "publicKeyMultibase":multibase::encode(multibase::Base::Base58Btc,multikey)
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        if !methods.iter().any(|method| method["id"] == receipt_key_id) {
            let mut multikey = vec![0x80, 0x24];
            multikey.extend_from_slice(receipt_point.as_bytes());
            methods.push(json!({
                "id":receipt_key_id,
                "controller":"did:web:chat.catbird.blue",
                "type":"Multikey",
                "publicKeyMultibase":multibase::encode(multibase::Base::Base58Btc,multikey)
            }));
        }
        let mut sequencer_multikey = vec![0x80, 0x24];
        sequencer_multikey.extend_from_slice(sequencer_receipt_point.as_bytes());
        methods.push(json!({
            "id":"did:web:chat.catbird.blue#mls-receipt-1",
            "controller":"did:web:chat.catbird.blue",
            "type":"Multikey",
            "publicKeyMultibase":multibase::encode(multibase::Base::Base58Btc,sequencer_multikey)
        }));
        let receipt_document = serde_json::to_vec(&json!({
            "id":"did:web:chat.catbird.blue",
            "verificationMethod":methods
        }))?;
        let fixture_cursor_key_id = URL_SAFE_NO_PAD.encode([0xC1_u8; 32]);
        psql_exec(&format!(
            "BEGIN; \
             INSERT INTO chat.protocol_instances(singleton,protocol_version,protocol_instance_id,cursor_key_id) \
             VALUES(TRUE,'1','00000000-0000-4000-8000-000000000001','{fixture_cursor_key_id}') \
             ON CONFLICT(singleton) DO NOTHING; \
             INSERT INTO chat.event_retention(protocol_instance_id,retained_floor,updated_at) \
             SELECT protocol_instance_id,0,clock_timestamp() FROM chat.protocol_instances WHERE singleton=TRUE \
             ON CONFLICT(protocol_instance_id) DO NOTHING; COMMIT;",
        ))?;
        // The server test harness may have initialized this immutable fence
        // first. Like http_acceptance.rs, bind the fixture's synthetic A5
        // sealing secret to the stored key id instead of trying to rotate it.
        // The shipping runtime still validates that exact database fence.
        let cursor_key_id =
            psql_query("SELECT cursor_key_id FROM chat.protocol_instances WHERE singleton=TRUE")?
                .trim()
                .to_owned();
        let mut command = Command::new(binary);
        command
            .env("TEST_DATABASE_URL", request_database_url())
            .env("REQUEST_FIXTURE_DID_HOSTS", https.hosts.join(","))
            .env("REQUEST_FIXTURE_DID_PORT", https.port.to_string())
            .env("REQUEST_FIXTURE_DID_CA_PEM", &https.ca_pem)
            .env("DID_RESOLUTION_HOST_ALLOWLIST", https.hosts.join(","))
            .env("SERVICE_DID", "did:web:chat.catbird.blue")
            .env("CHAT_CUTOVER_ENABLED", "1")
            .env("CHAT_DIRECT_REQUESTS_ENABLED", "1")
            .env("CHAT_CURSOR_KEY_ID", &cursor_key_id)
            .env(
                "CHAT_CURSOR_SEALING_SECRET",
                URL_SAFE_NO_PAD.encode([0xA5_u8; 32]),
            )
            .env(
                "CHAT_SUBSCRIPTION_ENDPOINT",
                subscription_endpoint
                    .unwrap_or("wss://chat.example.test/xrpc/blue.catbird.chat.subscribeEvents"),
            )
            .env(
                "CHAT_REQUEST_RECEIPT_SIGNING_KEY_PEM",
                receipt.to_pkcs8_pem(LineEnding::LF)?.as_str(),
            )
            .env(
                "RECEIPT_SIGNING_KEY_PEM",
                sequencer_receipt.to_pkcs8_pem(LineEnding::LF)?.as_str(),
            )
            .env(
                "RECEIPT_VERIFICATION_METHOD",
                "did:web:chat.catbird.blue#mls-receipt-1",
            )
            .env(
                "SIGNING_KEY_PEM",
                service.to_pkcs8_pem(LineEnding::LF)?.as_str(),
            )
            .env(
                "CHAT_REQUEST_RECEIPT_DID_DOCUMENT_JSON",
                String::from_utf8(receipt_document.clone())?,
            )
            .env(
                "RUST_LOG",
                std::env::var("REQUEST_SERVER_RUST_LOG").unwrap_or_else(|_| "warn".into()),
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if !issue_sequencer_receipts {
            command.env_remove("RECEIPT_SIGNING_KEY_PEM");
        }
        if let Some(push) = push {
            command
                .env("REQUEST_FIXTURE_PUSH_EVENT_ID", push.event_id.to_string())
                .env("REQUEST_FIXTURE_PUSH_TRIGGER", &push.trigger_path)
                .env("REQUEST_FIXTURE_PUSH_RESULT", &push.result_path);
        }
        let mut child = command.spawn().context("start shipping router fixture")?;
        let ready = read_child_line(&mut child, "shipping router fixture")?;
        let ready: Value = serde_json::from_str(&ready)?;
        let base_url = ready["baseUrl"]
            .as_str()
            .context("shipping router readiness lacks baseUrl")?
            .to_owned();
        Ok(Self {
            base_url,
            receipt_document,
            receipt_public_key: receipt_point.as_bytes().to_vec(),
            sequencer_receipt_public_key: sequencer_receipt_point.as_bytes().to_vec(),
            service_public_key: service
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
            _process: FixtureProcess { child },
        })
    }
}

struct AccountState {
    devices: Vec<MlsEngine>,
    offline: bool,
    effects: ObservedEffects,
}

/// Real local acceptance rig. The database and MLS contexts are real; request
/// operations stay fail-closed until the corresponding production interfaces
/// are present and can be invoked without a test-only success path.
pub struct RequestRig {
    pub database_authority: DatabaseAuthority,
    pub prerequisites: HarnessPrerequisites,
    accounts: HashMap<String, AccountState>,
    pub fault_transport: DeterministicFaultTransport,
}

impl RequestRig {
    pub async fn local() -> Result<Self> {
        let prerequisites = HarnessPrerequisites::from_env()?;
        let database_authority = connect_guarded_request_database(5).await?;
        Ok(Self {
            database_authority,
            prerequisites,
            accounts: HashMap::new(),
            fault_transport: DeterministicFaultTransport::default(),
        })
    }

    pub async fn enroll(&mut self, account: &str, device_count: usize) -> Result<()> {
        anyhow::ensure!(!account.is_empty(), "account label is empty");
        anyhow::ensure!(device_count > 0, "device_count must be positive");
        anyhow::ensure!(
            !self.accounts.contains_key(account),
            "account already enrolled"
        );
        let mut devices = Vec::with_capacity(device_count);
        for index in 0..device_count {
            let engine = MlsEngine::new(&format!("direct-request-{account}-{index}"))?;
            let (package, hash_ref) = engine.create_key_package(account)?;
            anyhow::ensure!(
                !package.is_empty() && !hash_ref.is_empty(),
                "real key package generation returned empty material"
            );
            devices.push(engine);
        }
        self.accounts.insert(
            account.to_owned(),
            AccountState {
                devices,
                offline: false,
                effects: ObservedEffects::default(),
            },
        );
        Ok(())
    }

    pub async fn start_request(
        &mut self,
        _account: &str,
        _peer: &str,
        _text: &str,
    ) -> Result<SentRequest> {
        bail!("request production preparation/publication handlers are not installed; T02/T03/T04 are required")
    }

    pub async fn set_offline(&mut self, account: &str) -> Result<()> {
        self.accounts
            .get_mut(account)
            .context("unknown account")?
            .offline = true;
        Ok(())
    }

    pub async fn restart(&mut self, _account: &str) -> Result<()> {
        bail!("durable request-journal restart is not installed; T02/T06 are required")
    }

    pub async fn preview(&self, _account: &str, _conversation: &str) -> Result<RequestPreview> {
        bail!("request preview handler is not installed; T04/T05/T06 are required")
    }

    pub async fn accept(&mut self, _account: &str, _conversation: &str) -> Result<()> {
        bail!("versioned request acceptance handler is not installed; T05 is required")
    }

    pub async fn reply(&mut self, _account: &str, _conversation: &str, _text: &str) -> Result<()> {
        bail!("accepted request reply path is not installed; T05/T06 are required")
    }

    pub async fn server_snapshot(&self) -> Result<ServerSnapshot> {
        let request_table =
            psql_query("SELECT coalesce(to_regclass('chat.direct_request_operations')::text,'')")?;
        anyhow::ensure!(
            !request_table.trim().is_empty(),
            "direct-request schema is not installed; T03 is required"
        );
        bail!("T03 must expose the finalized request schema before snapshot queries can be frozen")
    }

    pub async fn effects(&self, account: &str) -> Result<ObservedEffects> {
        Ok(self
            .accounts
            .get(account)
            .context("unknown account")?
            .effects
            .clone())
    }

    pub fn independent_device_count(&self, account: &str) -> Result<usize> {
        Ok(self
            .accounts
            .get(account)
            .context("unknown account")?
            .devices
            .len())
    }
}

pub async fn assert_endpoint_absent(base_url: &str, nsid: &str) -> Result<StatusCode> {
    let response = reqwest::Client::new()
        .post(format!("{}/xrpc/{nsid}", base_url.trim_end_matches('/')))
        .json(&serde_json::json!({}))
        .send()
        .await
        .context("probe production endpoint")?;
    Ok(response.status())
}

pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}
