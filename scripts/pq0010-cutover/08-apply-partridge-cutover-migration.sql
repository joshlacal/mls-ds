-- =============================================================================
-- 08-apply-partridge-cutover-migration.sql
--
-- Applies the Partridge clean-slate cutover, split device trust-tier, and
-- dual-proof leaf-recovery admission-proof migration:
--   server/migrations/20261214000001_partridge_cutover_and_trust_tiers.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After step 07 the database is at 165 migrations
-- (20261210000001); an image that contains Partridge cutover needs 166
-- (20261214000001).
--
-- ORDER: run this only AFTER 07-apply-pending-device-expiry-migration.sql has
-- committed and BEFORE `catbird-deploy mls-ds` of an image that contains this
-- migration. It is deliberately not part of the runner, for the same reason
-- as steps 05, 06 and 07: 04-assert-pq0010-post-cutover.sql pins exactly 159
-- migrations.
--
-- Keep catbird-mls-server.service stopped while this runs. The migration
-- renames schema `labyrinth` -> `partridge`, rewrites conversation Space URIs,
-- and takes an ACCESS EXCLUSIVE lock on chat.devices and
-- chat.leaf_recovery_requests inside one transaction, so the database ends at
-- either 165 or 166 migrations, never in between.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 08-apply-partridge-cutover-migration.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 08-apply-partridge-cutover-migration.sql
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

DO $partridge_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_expiry_sha384 CONSTANT TEXT := '3b9bc5164264293534641eac6fb5db75b498fc16c609d3d6981f5fe2de025857c571310a55f6648760145d50adc4e64d';
  v_partridge_sha384 CONSTANT TEXT := 'ad8b3039abb54060adac26d1357723102b469e7842408d255a88980d0fd8493c449cca96273889d944f268ce060893c7';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_tier BOOLEAN;
  v_has_proof BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 08-apply-partridge-cutover-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 07 must already be committed: the pending-device expiry migration is
  -- recorded with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261210000001;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261210000001 is not recorded; run 07-apply-pending-device-expiry-migration.sql before this step';
  ASSERT v_checksum = decode(v_expiry_sha384, 'hex'),
    'Recorded checksum for 20261210000001 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'devices' AND column_name = 'verification_tier'
  ) INTO v_has_tier;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'leaf_recovery_requests' AND column_name = 'admission_proof'
  ) INTO v_has_proof;

  IF v_mig_count = 166 AND v_max_version = 20261214000001 THEN
    -- Already applied: the row must carry the expected checksum.
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261214000001;
    ASSERT v_checksum = decode(v_partridge_sha384, 'hex'),
      format('Existing migration 20261214000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_partridge_sha384);
  ELSIF v_mig_count = 165 AND v_max_version = 20261210000001 THEN
    -- Pending: labyrinth schema must still exist and Partridge objects must not yet exist.
    ASSERT to_regnamespace('labyrinth') IS NOT NULL
       AND to_regnamespace('partridge') IS NULL
       AND NOT v_has_tier
       AND NOT v_has_proof,
      'Partridge cutover schema objects already exist although their migration is not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the Partridge cutover migration: count=%, max_version=% (expected 165/20261210000001 or 166/20261214000001)',
      v_mig_count, v_max_version;
  END IF;
END
$partridge_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261214000001
) AS partridge_migration_pending \gset
\if :partridge_migration_pending
\ir ../../server/migrations/20261214000001_partridge_cutover_and_trust_tiers.sql
\endif

DO $partridge_mig_post$
DECLARE
  v_partridge_sha384 CONSTANT TEXT := 'ad8b3039abb54060adac26d1357723102b469e7842408d255a88980d0fd8493c449cca96273889d944f268ce060893c7';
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
      20261214000001,
      'partridge cutover and trust tiers',
      clock_timestamp(),
      TRUE,
      decode(v_partridge_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 166 AND v_max_version = 20261214000001,
    format('Expected 166 successful migrations at max 20261214000001, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261214000001;
  ASSERT v_checksum = decode(v_partridge_sha384, 'hex'),
    'Recorded checksum for 20261214000001 does not match expected sqlx SHA-384';

  -- Confirm every trigger temporarily disabled during backfill is re-enabled.
  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname IN ('chat', 'partridge')
     AND NOT t.tgisinternal
     AND t.tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('Found %s disabled trigger(s) in chat/partridge schemas after migration', v_disabled_triggers);

  ASSERT to_regnamespace('partridge') IS NOT NULL
     AND to_regnamespace('labyrinth') IS NULL
     AND EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'devices' AND column_name = 'verification_tier')
     AND EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'leaf_recovery_requests' AND column_name = 'admission_proof')
     AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_constraint
            WHERE conrelid = 'chat.leaf_recovery_requests'::regclass
              AND conname = 'leaf_recovery_requests_admission_proof_check'),
    'Partridge cutover schema objects are missing after applying their migration';
END
$partridge_mig_post$;

-- The role running this script (postgres, per the README) now owns whatever the
-- migration created; hand it to the application role or the server gets 42501.
\ir handoff-migration-object-ownership.inc.psql

SELECT 'partridge_cutover_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'partridge_cutover_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations
UNION ALL
SELECT 'partridge_cutover_verified_devices', count(*)::TEXT
  FROM chat.devices
 WHERE verification_tier = 'verified';

COMMIT;
\else
SELECT 'dry_run_read_only_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations;

ROLLBACK;
\endif
