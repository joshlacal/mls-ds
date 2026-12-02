-- =============================================================================
-- 00-apply-pq0010-migration.sql
--
-- Idempotently applies server/migrations/20261201000001_pq0010_protocol_capabilities.sql
-- against catbird_mls (which runs with SKIP_MIGRATIONS=1 in production and does not
-- have sqlx-cli installed on netcup) and records the exact sqlx SHA-384 checksum in
-- public._sqlx_migrations so both assert_clean_chat_empty.sql and catbird-deploy's
-- migration_gate (20261201000001 >= 20261201000001) pass cleanly.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 00-apply-pq0010-migration.sql
--   Commit (cutover):  psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 00-apply-pq0010-migration.sql
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?pq0010_commit}
\else
\set pq0010_commit 0
\endif
\if :{?expected_db}
\else
\set expected_db catbird_mls
\endif

\if :pq0010_commit
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ;
SET LOCAL lock_timeout = '5s';
\else
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL lock_timeout = '2s';
\endif
SET LOCAL plpgsql.check_asserts = on;

SELECT set_config('pq0010.expected_db', :'expected_db', true);

DO $pq0010_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_expected_sha384 CONSTANT TEXT := 'faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_existing_checksum BYTEA;
  v_existing_success BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 00-apply-pq0010-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
  ASSERT to_regnamespace('chat') IS NOT NULL,
    'Expected chat schema in catbird_mls database';
  ASSERT to_regclass('public._sqlx_migrations') IS NOT NULL,
    'Expected public._sqlx_migrations table in catbird_mls database';
  ASSERT to_regclass('public.push_accounts') IS NULL
     AND to_regclass('public.user_devices') IS NULL
     AND to_regclass('public.oauth_sessions') IS NULL,
    'Refusing to run mls-ds migration script against a nest or circle_appview database';

  SELECT count(*) INTO v_dirty_count
    FROM public._sqlx_migrations
   WHERE success IS DISTINCT FROM TRUE;
  ASSERT v_dirty_count = 0,
    format('public._sqlx_migrations contains %s dirty/failed row(s)', v_dirty_count);

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  IF v_max_version = 20261201000001 THEN
    ASSERT v_mig_count = 159,
      format('Expected 159 migrations when 20261201000001 is present, found %s', v_mig_count);
    SELECT checksum, success
      INTO STRICT v_existing_checksum, v_existing_success
      FROM public._sqlx_migrations
     WHERE version = 20261201000001;
    ASSERT v_existing_success IS TRUE,
      'Existing migration 20261201000001 has success <> TRUE';
    ASSERT v_existing_checksum = decode(v_expected_sha384, 'hex'),
      format('Existing migration 20261201000001 checksum mismatch: got %s, expected %s',
             encode(v_existing_checksum, 'hex'), v_expected_sha384);
  ELSIF v_mig_count = 158 AND v_max_version = 20261125000001 THEN
    NULL;
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before 20261201000001: count=%, max_version=% (expected 158/20261125000001 or 159/20261201000001)',
      v_mig_count, v_max_version;
  END IF;
END
$pq0010_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261201000001
) AS pq0010_migration_pending \gset
\if :pq0010_migration_pending
\ir ../../server/migrations/20261201000001_pq0010_protocol_capabilities.sql
\endif

DO $pq0010_mig_post$
DECLARE
  v_expected_sha384 CONSTANT TEXT := 'faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377';
  v_suite TEXT;
  v_mig_count BIGINT;
  v_checksum BYTEA;
BEGIN
  INSERT INTO public._sqlx_migrations (
    version,
    description,
    installed_on,
    success,
    checksum,
    execution_time
  )
  VALUES (
    20261201000001,
    'pq0010 protocol capabilities',
    clock_timestamp(),
    TRUE,
    decode(v_expected_sha384, 'hex'),
    1
  )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*) INTO v_mig_count FROM public._sqlx_migrations WHERE success = TRUE;
  ASSERT v_mig_count = 159,
    format('Expected 159 successful migrations after applying 20261201000001, found %s', v_mig_count);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261201000001;
  ASSERT v_checksum = decode(v_expected_sha384, 'hex'),
    'Recorded checksum for 20261201000001 does not match expected sqlx SHA-384';

  SELECT chat.protocol_capabilities()->>'cipherSuite' INTO STRICT v_suite;
  ASSERT v_suite = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
    format('Expected cipherSuite MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, got %L', v_suite);
END
$pq0010_mig_post$;

SELECT 'pq0010_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'pq0010_cipher_suite', chat.protocol_capabilities()->>'cipherSuite';

COMMIT;
\else
SELECT 'dry_run_read_only_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_current_cipher_suite', chat.protocol_capabilities()->>'cipherSuite';

ROLLBACK;
\endif
