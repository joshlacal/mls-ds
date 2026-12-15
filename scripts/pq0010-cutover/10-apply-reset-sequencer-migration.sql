-- =============================================================================
-- 10-apply-reset-sequencer-migration.sql
--
-- Applies the Workstream C P2-5a sequencer migration schema update:
--   server/migrations/20261215000002_reset_request_sequencer_migration.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After step 09 the database is at 167 migrations
-- (20261215000001); an image that contains admin-signed generation+1
-- sequencer migration needs 168 (20261215000002).
--
-- ORDER: run this only AFTER 09-apply-pair-coordinator-pinning-migration.sql
-- has committed and BEFORE `catbird-deploy mls-ds` of an image that contains
-- this migration. It is deliberately not part of the runner, for the same
-- reason as steps 05..09: 04-assert-pq0010-post-cutover.sql pins exactly 159
-- migrations.
--
-- Keep catbird-mls-server.service stopped while this runs. The migration
-- takes an ACCESS EXCLUSIVE lock on chat.reset_requests and chat.conversations
-- inside one transaction, so the database ends at either 167 or 168
-- migrations, never in between.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 10-apply-reset-sequencer-migration.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 10-apply-reset-sequencer-migration.sql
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

DO $reset_seq_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_pair_pin_sha384 CONSTANT TEXT := '8ec8b556847e446fb80315cfc335a0d370a5e7bce7976c91c624e2b2ceeb2fab487de00f46702376addb72576788cd3b';
  v_reset_mig_sha384 CONSTANT TEXT := 'cdd829f6c5b7e6c60a25cab72a1c253b5360361bc67dc42f55094524ffc6db957b0c115296b4254621659382e0e00302';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_col BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 10-apply-reset-sequencer-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 09 must already be committed with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261215000001;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261215000001 is not recorded; run 09-apply-pair-coordinator-pinning-migration.sql before this step';
  ASSERT v_checksum = decode(v_pair_pin_sha384, 'hex'),
    'Recorded checksum for 20261215000001 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'reset_requests' AND column_name = 'new_sequencer_did'
  ) INTO v_has_col;

  IF v_mig_count = 168 AND v_max_version = 20261215000002 THEN
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261215000002;
    ASSERT v_checksum = decode(v_reset_mig_sha384, 'hex'),
      format('Existing migration 20261215000002 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_reset_mig_sha384);
  ELSIF v_mig_count = 167 AND v_max_version = 20261215000001 THEN
    ASSERT NOT v_has_col,
      'Reset sequencer migration column already exists although migration 20261215000002 is not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the reset sequencer migration: count=%, max_version=% (expected 167/20261215000001 or 168/20261215000002)',
      v_mig_count, v_max_version;
  END IF;
END
$reset_seq_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261215000002
) AS reset_seq_migration_pending \gset
\if :reset_seq_migration_pending
\ir ../../server/migrations/20261215000002_reset_request_sequencer_migration.sql
\endif

DO $reset_seq_mig_post$
DECLARE
  v_reset_mig_sha384 CONSTANT TEXT := 'cdd829f6c5b7e6c60a25cab72a1c253b5360361bc67dc42f55094524ffc6db957b0c115296b4254621659382e0e00302';
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_disabled_triggers BIGINT;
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
      20261215000002,
      'reset request sequencer migration',
      clock_timestamp(),
      TRUE,
      decode(v_reset_mig_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 168 AND v_max_version = 20261215000002,
    format('Expected 168 successful migrations at max 20261215000002, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261215000002;
  ASSERT v_checksum = decode(v_reset_mig_sha384, 'hex'),
    'Recorded checksum for 20261215000002 does not match expected sqlx SHA-384';

  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname IN ('chat', 'partridge')
     AND NOT t.tgisinternal
     AND t.tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('Found %s disabled trigger(s) in chat/partridge schemas after migration', v_disabled_triggers);

  ASSERT EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'reset_requests' AND column_name = 'new_sequencer_did')
     AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_constraint
            WHERE conrelid = 'chat.reset_requests'::regclass
              AND conname = 'reset_requests_new_sequencer_did_check')
     AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_constraint
            WHERE conrelid = 'chat.conversations'::regclass
              AND conname = 'conversations_historical_bootstrap_last_seq_check'),
    'Reset sequencer migration schema objects are missing after applying their migration';
END
$reset_seq_mig_post$;

\ir handoff-migration-object-ownership.inc.psql

SELECT 'reset_seq_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'reset_seq_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations;

COMMIT;
\else
SELECT 'dry_run_read_only_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations;

ROLLBACK;
\endif
