-- =============================================================================
-- 05-apply-invite-link-migrations.sql
--
-- Applies the two invite-link migrations that landed on main after the pq0010
-- cutover suite was written:
--   server/migrations/20261202000001_invite_links_and_join_requests.sql
--   server/migrations/20261202000003_preserve_invite_delivery_receipts.sql
-- and records their exact sqlx SHA-384 checksums in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. The cutover suite (00-04) stops at 159 migrations
-- (20261201000001); an image built from main needs 161 (20261202000003).
--
-- ORDER: run this only AFTER run-pq0010-cutover.sh has finished and written
-- cutover-receipt.json, and BEFORE `catbird-deploy mls-ds`. It is deliberately
-- not part of the runner: 04-assert-pq0010-post-cutover.sql pins exactly 159
-- migrations and 100 chat tables and must pass first. Do not re-run 04 (or the
-- runner) after this step has committed; both will refuse the 161-migration
-- schema.
--
-- Keep catbird-mls-server.service stopped while this runs. Both migrations are
-- schema-only; they are applied in one transaction, so the database ends at
-- either 159 or 161 migrations, never 160.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 05-apply-invite-link-migrations.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 05-apply-invite-link-migrations.sql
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

DO $invite_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_pq0010_sha384 CONSTANT TEXT := 'faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377';
  v_links_sha384 CONSTANT TEXT := '1cde0f0ebd2a82e849a3ededa15554a63dcceea35a40d1a94f2b500ed924fb7c29d0de423aa15b1a035a94e456b781f0';
  v_receipts_sha384 CONSTANT TEXT := '84e90b309a179758269805a50e8150f39ed9d2f2104bc34218f8f710e1cd896e3cc2df60fd3f8332e13d0cd14769af6d';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_suite TEXT;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 05-apply-invite-link-migrations.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- The pq0010 cutover must already be committed: its migration is recorded
  -- with the verified checksum and the 0x0010 suite is the advertised one.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261201000001;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261201000001 is not recorded; run the pq0010 cutover (00-04) before this step';
  ASSERT v_checksum = decode(v_pq0010_sha384, 'hex'),
    'Recorded checksum for 20261201000001 does not match expected sqlx SHA-384';
  SELECT chat.protocol_capabilities()->>'cipherSuite' INTO STRICT v_suite;
  ASSERT v_suite = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
    format('Expected cipherSuite MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, got %L', v_suite);

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  IF v_mig_count = 161 AND v_max_version = 20261202000003 THEN
    -- Already applied: both rows must carry the expected checksums.
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261202000001;
    ASSERT v_checksum = decode(v_links_sha384, 'hex'),
      format('Existing migration 20261202000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_links_sha384);
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261202000003;
    ASSERT v_checksum = decode(v_receipts_sha384, 'hex'),
      format('Existing migration 20261202000003 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_receipts_sha384);
  ELSIF v_mig_count = 159 AND v_max_version = 20261201000001 THEN
    -- Pending: none of the objects the migrations create may exist yet.
    ASSERT to_regclass('chat.chat_invite_links') IS NULL
       AND to_regclass('chat.chat_join_requests') IS NULL
       AND to_regclass('chat.remote_join_requests') IS NULL
       AND to_regclass('chat.remote_join_request_admin_receipts') IS NULL,
      'Invite-link tables already exist although their migrations are not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the invite-link migrations: count=%, max_version=% (expected 159/20261201000001 or 161/20261202000003)',
      v_mig_count, v_max_version;
  END IF;
END
$invite_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261202000001
) AS invite_migrations_pending \gset
\if :invite_migrations_pending
\ir ../../server/migrations/20261202000001_invite_links_and_join_requests.sql
\ir ../../server/migrations/20261202000003_preserve_invite_delivery_receipts.sql
\endif

DO $invite_mig_post$
DECLARE
  v_links_sha384 CONSTANT TEXT := '1cde0f0ebd2a82e849a3ededa15554a63dcceea35a40d1a94f2b500ed924fb7c29d0de423aa15b1a035a94e456b781f0';
  v_receipts_sha384 CONSTANT TEXT := '84e90b309a179758269805a50e8150f39ed9d2f2104bc34218f8f710e1cd896e3cc2df60fd3f8332e13d0cd14769af6d';
  v_suite TEXT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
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
  VALUES
    (
      20261202000001,
      'invite links and join requests',
      clock_timestamp(),
      TRUE,
      decode(v_links_sha384, 'hex'),
      1
    ),
    (
      20261202000003,
      'preserve invite delivery receipts',
      clock_timestamp(),
      TRUE,
      decode(v_receipts_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 161 AND v_max_version = 20261202000003,
    format('Expected 161 successful migrations at max 20261202000003, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261202000001;
  ASSERT v_checksum = decode(v_links_sha384, 'hex'),
    'Recorded checksum for 20261202000001 does not match expected sqlx SHA-384';
  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261202000003;
  ASSERT v_checksum = decode(v_receipts_sha384, 'hex'),
    'Recorded checksum for 20261202000003 does not match expected sqlx SHA-384';

  ASSERT to_regclass('chat.chat_invite_links') IS NOT NULL
     AND to_regclass('chat.chat_join_requests') IS NOT NULL
     AND to_regclass('chat.remote_join_requests') IS NOT NULL
     AND to_regclass('chat.remote_join_request_admin_receipts') IS NOT NULL,
    'Invite-link tables are missing after applying their migrations';

  SELECT chat.protocol_capabilities()->>'cipherSuite' INTO STRICT v_suite;
  ASSERT v_suite = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
    format('Expected cipherSuite MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, got %L', v_suite);
END
$invite_mig_post$;

-- The role running this script (postgres, per the README) now owns whatever the
-- migrations created; hand it to the application role or the server gets 42501.
\ir handoff-migration-object-ownership.inc.psql

SELECT 'invite_link_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'invite_link_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations
UNION ALL
SELECT 'invite_link_cipher_suite', chat.protocol_capabilities()->>'cipherSuite';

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
