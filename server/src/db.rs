use anyhow::{anyhow, ensure, Context, Result};
use dashmap::DashMap;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    ConnectOptions, PgPool,
};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

pub type DbPool = PgPool;

/// Cached presence of optional chat schema tables, probed once at pool
/// initialization (or lazily once per database target for raw test pools) so
/// hot-path entry and inventory reads execute zero `to_regclass()` lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatSchemaTablePresence {
    pub group_transport_entry_recipients: bool,
    pub direct_request_transport_inbox: bool,
    pub remote_group_memberships: bool,
    pub devices_dormant_at: bool,
}

static CHAT_SCHEMA_TABLE_PRESENCE_CACHE: LazyLock<DashMap<String, ChatSchemaTablePresence>> =
    LazyLock::new(DashMap::new);

fn pool_schema_cache_key(pool: &PgPool) -> String {
    let opts = pool.connect_options();
    format!(
        "{}:{}/{}",
        opts.get_host(),
        opts.get_port(),
        opts.get_database().unwrap_or("")
    )
}

/// Probe optional chat schema table presence once and cache the result for
/// this pool's database target.
pub async fn probe_and_cache_chat_schema_tables(
    pool: &PgPool,
) -> std::result::Result<ChatSchemaTablePresence, sqlx::Error> {
    let (
        group_transport_entry_recipients,
        direct_request_transport_inbox,
        remote_group_memberships,
        devices_dormant_at,
    ): (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT to_regclass('chat.group_transport_entry_recipients') IS NOT NULL, \
                to_regclass('chat.direct_request_transport_inbox') IS NOT NULL, \
                to_regclass('chat.remote_group_memberships') IS NOT NULL, \
                EXISTS ( \
                    SELECT 1 \
                      FROM information_schema.columns \
                     WHERE table_schema = 'chat' \
                       AND table_name = 'devices' \
                       AND column_name = 'dormant_at' \
                )",
    )
    .fetch_one(pool)
    .await?;
    let presence = ChatSchemaTablePresence {
        group_transport_entry_recipients,
        direct_request_transport_inbox,
        remote_group_memberships,
        devices_dormant_at,
    };
    CHAT_SCHEMA_TABLE_PRESENCE_CACHE.insert(pool_schema_cache_key(pool), presence);
    Ok(presence)
}

/// Return cached optional chat schema table presence for this pool's database
/// target without executing any SQL if already initialized.
pub async fn chat_schema_table_presence(
    pool: &PgPool,
) -> std::result::Result<ChatSchemaTablePresence, sqlx::Error> {
    let key = pool_schema_cache_key(pool);
    if let Some(cached) = CHAT_SCHEMA_TABLE_PRESENCE_CACHE.get(&key) {
        return Ok(*cached);
    }
    probe_and_cache_chat_schema_tables(pool).await
}

/// Return whether this pool's database target already has cached schema table
/// presence flags (used by tests to verify zero per-request `to_regclass()`).
#[cfg(any(test, feature = "test-support"))]
pub fn is_chat_schema_table_presence_cached(pool: &PgPool) -> bool {
    CHAT_SCHEMA_TABLE_PRESENCE_CACHE.contains_key(&pool_schema_cache_key(pool))
}

/// Database configuration
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub database_url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Duration,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            database_url: std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| "postgres://localhost/catbird".to_string()),
            max_connections: std::env::var("DATABASE_MAX_CONNECTIONS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(90),
            min_connections: 2,
            acquire_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(600),
        }
    }
}

fn database_connect_options(
    database_url: &str,
    env_ssl_mode: Option<&str>,
) -> Result<PgConnectOptions> {
    // Use the same decoded host, hostaddr, and Unix socket options as the driver.
    // Connection strings can contain credentials, so omit their contents from errors.
    let url = url::Url::parse(database_url).map_err(|_| anyhow!("Invalid DATABASE_URL"))?;
    ensure!(
        matches!(url.scheme(), "postgres" | "postgresql"),
        "DATABASE_URL must use PostgreSQL"
    );
    let options = PgConnectOptions::from_url(&url)
        .map_err(|_| anyhow!("Invalid PostgreSQL connection options"))?;
    let host = options.get_host();
    let ip_literal = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    if options.get_socket().is_some()
        || host.starts_with('/')
        || host.eq_ignore_ascii_case("localhost")
        || ip_literal
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Ok(options);
    }

    // PostgreSQL URL parameters override PGSSLMODE. When neither specifies a
    // mode, replace SQLx's permissive default with full certificate verification.
    let url_mode = url
        .query_pairs()
        .filter(|(key, _)| key == "sslmode" || key == "ssl-mode")
        .map(|(_, mode)| mode)
        .last();
    if let Some(mode) = url_mode.as_deref().or(env_ssl_mode) {
        ensure!(
            matches!(mode.parse::<PgSslMode>(), Ok(PgSslMode::VerifyFull)),
            "Remote PostgreSQL connections require sslmode=verify-full"
        );
    }
    Ok(options.ssl_mode(PgSslMode::VerifyFull))
}

/// Initialize database connection pool with configuration
pub async fn init_db(config: DbConfig) -> Result<DbPool> {
    let options = database_connect_options(
        &config.database_url,
        std::env::var("PGSSLMODE").ok().as_deref(),
    )?;
    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(config.acquire_timeout)
        .idle_timeout(config.idle_timeout)
        .connect_with(options)
        .await
        .context("Failed to connect to database")?;

    tracing::warn!(
        "Database pool initialized with max_connections={}, min_connections={}, acquire_timeout={:?}",
        config.max_connections,
        config.min_connections,
        config.acquire_timeout
    );

    if std::env::var("SKIP_MIGRATIONS").is_ok() {
        tracing::warn!("SKIP_MIGRATIONS set — skipping migration check");
    } else {
        repair_2026_04_migration_versions(&pool).await?;

        let mut migration_connection = pool
            .acquire()
            .await
            .context("acquire migration connection")?;
        if std::env::var("CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED").as_deref()
            == Ok("handlers-and-legacy-apis-sealed")
        {
            sqlx::query(
                "SET chat.operation_claim_activation_approved = 'handlers-and-legacy-apis-sealed'",
            )
            .execute(&mut *migration_connection)
            .await
            .context("authorize operation-claim activation on the migration connection")?;
        }
        let migration_result = sqlx::migrate!("./migrations")
            .run(&mut *migration_connection)
            .await;
        if std::env::var("CHAT_OPERATION_CLAIM_ACTIVATION_APPROVED").as_deref()
            == Ok("handlers-and-legacy-apis-sealed")
        {
            sqlx::query("RESET chat.operation_claim_activation_approved")
                .execute(&mut *migration_connection)
                .await
                .context("reset operation-claim activation approval on the migration connection")?;
        }
        migration_connection
            .close()
            .await
            .context("close the migration connection")?;
        migration_result.context("Failed to run migrations")?;
    }

    probe_and_cache_chat_schema_tables(&pool)
        .await
        .context("Failed to probe chat schema table presence")?;

    Ok(pool)
}

async fn repair_2026_04_migration_versions(pool: &DbPool) -> Result<()> {
    let repairs: &[(i64, i64, &str)] = &[
        (20260403, 20260403100000, "drop read receipts"),
        (20260404, 20260404100000, "add confirmation tag"),
        (20260405, 20260405100000, "group reset support"),
        (20260406, 20260406100000, "drop message reactions"),
        (20260407, 20260407100000, "recovery failures"),
        (
            20260418,
            20260418100000,
            "reset votes and epoch authenticators",
        ),
        (20260425, 20260425100000, "messages wire epoch"),
        (20260426, 20260426100000, "reset votes failure mode"),
        (20260427, 20260427100000, "commit health columns"),
        (20260428, 20260428100000, "groupinfo 404 health columns"),
    ];

    let table_exists: (bool,) = sqlx::query_as(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = current_schema()
              AND table_name = '_sqlx_migrations'
        )",
    )
    .fetch_one(pool)
    .await
    .context("Failed to probe _sqlx_migrations existence")?;
    if !table_exists.0 {
        return Ok(());
    }

    let mut tx = pool
        .begin()
        .await
        .context("Failed to begin migration repair tx")?;

    let mut total_updated: u64 = 0;
    for (legacy_version, new_version, new_description) in repairs {
        sqlx::query(
            "DELETE FROM _sqlx_migrations \
             WHERE version = $1 \
               AND EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $2)",
        )
        .bind(new_version)
        .bind(legacy_version)
        .execute(&mut *tx)
        .await
        .with_context(|| {
            format!(
                "Failed to drop bootstrap-inserted _sqlx_migrations row for new version {}",
                new_version
            )
        })?;

        let result = sqlx::query(
            "UPDATE _sqlx_migrations \
             SET version = $1, description = $2 \
             WHERE version = $3",
        )
        .bind(new_version)
        .bind(new_description)
        .bind(legacy_version)
        .execute(&mut *tx)
        .await
        .with_context(|| {
            format!(
                "Failed to repair _sqlx_migrations row for legacy version {}",
                legacy_version
            )
        })?;
        total_updated += result.rows_affected();
    }

    tx.commit()
        .await
        .context("Failed to commit migration repair tx")?;

    if total_updated > 0 {
        tracing::warn!(
            updated_rows = total_updated,
            "Migrated {} legacy `_sqlx_migrations` rows to 14-digit versions \
             (chore/ci-cleanup repair). One-time bridge from the \
             YYYYMMDD_NNN_*.sql naming format.",
            total_updated
        );
    }

    Ok(())
}

/// Initialize database with default configuration
pub async fn init_db_default() -> Result<DbPool> {
    init_db(DbConfig::default()).await
}

/// Check database connectivity.
pub async fn health_check(pool: &DbPool) -> Result<bool> {
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(pool)
        .await
        .context("health check SELECT 1")?;
    Ok(one == 1)
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn remote_database_requires_full_identity_verification() {
        for url in [
            "postgresql://postgres.example/catbird",
            "postgresql://127.0.0.1/catbird?host=postgres.example",
            "postgresql://localhost/catbird?hostaddr=192.0.2.10",
        ] {
            let options = database_connect_options(url, None).unwrap();
            assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull));
        }
        for mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
            let url = format!("postgresql://postgres.example/catbird?ssl-mode={mode}");
            assert!(database_connect_options(&url, None).is_err());
            assert!(database_connect_options("postgresql://postgres.example", Some(mode)).is_err());
        }
        let explicit =
            "postgresql://postgres.example/catbird?sslrootcert=/run/pg-ca.pem&sslmode=verify-full";
        assert!(matches!(
            database_connect_options(explicit, Some("prefer"))
                .unwrap()
                .get_ssl_mode(),
            PgSslMode::VerifyFull
        ));
    }

    #[test]
    fn local_database_connections_support_disposable_fixtures() {
        for url in [
            "postgresql://127.0.0.1/catbird?sslmode=disable",
            "postgresql://[::1]/catbird?sslmode=disable",
            "postgresql://localhost/catbird?sslmode=disable",
            "postgresql://catbird@%2Fvar%2Frun%2Fpostgresql/catbird?sslmode=disable",
            "postgresql:///catbird?host=/var/run/postgresql&sslmode=disable",
        ] {
            let options = database_connect_options(url, None).unwrap();
            assert!(matches!(options.get_ssl_mode(), PgSslMode::Disable));
        }
    }
}
