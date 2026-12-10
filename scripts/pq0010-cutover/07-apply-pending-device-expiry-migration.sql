-- =============================================================================
-- 07-apply-pending-device-expiry-migration.sql
--
-- Applies the migration that lets the delivery service expire abandoned
-- pending_approval devices:
--   server/migrations/20261210000001_pending_device_expiry.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After step 06 the database is at 164 migrations
-- (20261203000003); an image that contains pending-device expiry needs 165
-- (20261210000001).
--
-- ORDER: run this only AFTER 06-apply-security-hardening-migrations.sql has
-- committed and BEFORE `catbird-deploy mls-ds` of an image that contains this
-- migration. It is deliberately not part of the runner, for the same reason
-- as steps 05 and 06: 04-assert-pq0010-post-cutover.sql pins exactly 159
-- migrations.
--
-- Keep catbird-mls-server.service stopped while this runs. The migration takes
-- an ACCESS EXCLUSIVE lock on chat.device_revocations and chat.devices and is
-- applied in one transaction, so the database ends at either 164 or 165
-- migrations, never in between.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 07-apply-pending-device-expiry-migration.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 07-apply-pending-device-expiry-migration.sql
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

DO $expiry_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_settlement_sha384 CONSTANT TEXT := '39a81a1629cd30c231bf715addfa0e27261ab9d8f7e0d116e13e1f2d107eec2bda2efd2333d8239364fecd914c016725';
  v_expiry_sha384 CONSTANT TEXT := '3b9bc5164264293534641eac6fb5db75b498fc16c609d3d6981f5fe2de025857c571310a55f6648760145d50adc4e64d';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_kind BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 07-apply-pending-device-expiry-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 06 must already be committed: the newest security-hardening
  -- migration is recorded with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261203000003;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261203000003 is not recorded; run 06-apply-security-hardening-migrations.sql before this step';
  ASSERT v_checksum = decode(v_settlement_sha384, 'hex'),
    'Recorded checksum for 20261203000003 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'device_revocations' AND column_name = 'revocation_kind'
  ) INTO v_has_kind;

  IF v_mig_count = 165 AND v_max_version = 20261210000001 THEN
    -- Already applied: the row must carry the expected checksum.
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261210000001;
    ASSERT v_checksum = decode(v_expiry_sha384, 'hex'),
      format('Existing migration 20261210000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_expiry_sha384);
  ELSIF v_mig_count = 164 AND v_max_version = 20261203000003 THEN
    -- Pending: none of the objects the migration creates may exist yet.
    ASSERT NOT v_has_kind
       AND to_regclass('chat.devices_pending_expiry_idx') IS NULL,
      'Pending-device expiry schema objects already exist although their migration is not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the pending-device expiry migration: count=%, max_version=% (expected 164/20261203000003 or 165/20261210000001)',
      v_mig_count, v_max_version;
  END IF;
END
$expiry_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261210000001
) AS expiry_migration_pending \gset
\if :expiry_migration_pending
\ir ../../server/migrations/20261210000001_pending_device_expiry.sql
\endif

DO $expiry_mig_post$
DECLARE
  v_expiry_sha384 CONSTANT TEXT := '3b9bc5164264293534641eac6fb5db75b498fc16c609d3d6981f5fe2de025857c571310a55f6648760145d50adc4e64d';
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
      20261210000001,
      'pending device expiry',
      clock_timestamp(),
      TRUE,
      decode(v_expiry_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 165 AND v_max_version = 20261210000001,
    format('Expected 165 successful migrations at max 20261210000001, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261210000001;
  ASSERT v_checksum = decode(v_expiry_sha384, 'hex'),
    'Recorded checksum for 20261210000001 does not match expected sqlx SHA-384';

  ASSERT EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'device_revocations' AND column_name = 'revocation_kind')
     AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_constraint
            WHERE conrelid = 'chat.device_revocations'::regclass
              AND conname = 'device_revocations_kind_shape_check')
     AND to_regclass('chat.devices_pending_expiry_idx') IS NOT NULL,
    'Pending-device expiry schema objects are missing after applying their migration';
END
$expiry_mig_post$;

-- The role running this script (postgres, per the README) now owns whatever the
-- migration created; hand it to the application role or the server gets 42501.
\ir handoff-migration-object-ownership.inc.psql

SELECT 'pending_device_expiry_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'pending_device_expiry_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations
UNION ALL
SELECT 'pending_device_expiry_signed_revocations', count(*)::TEXT
  FROM chat.device_revocations
 WHERE revocation_kind = 'signed';

COMMIT;
\else
SELECT 'dry_run_read_only_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations;

ROLLBACK;
\endif
