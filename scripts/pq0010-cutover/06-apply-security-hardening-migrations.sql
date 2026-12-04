-- =============================================================================
-- 06-apply-security-hardening-migrations.sql
--
-- Applies the three security-hardening migrations that the delivery service
-- needs once the authorization and transport hardening is deployed:
--   server/migrations/20261203000001_space_grants.sql
--   server/migrations/20261203000002_chat_device_origin.sql
--   server/migrations/20261203000003_push_recipient_settlement.sql
-- and records their exact sqlx SHA-384 checksums in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After the pq0010 cutover and step 05 the database is
-- at 161 migrations (20261202000003); an image that contains the hardening
-- needs 164 (20261203000003).
--
-- ORDER: run this only AFTER 05-apply-invite-link-migrations.sql has committed
-- and BEFORE `catbird-deploy mls-ds` of an image that contains these
-- migrations. It is deliberately not part of the runner, for the same reason
-- as step 05: 04-assert-pq0010-post-cutover.sql pins exactly 159 migrations.
-- An image built before the hardening must not be started against the
-- 164-migration schema for long: the new code is what writes
-- chat.devices.device_origin = 'federated' for remote devices.
--
-- Keep catbird-mls-server.service stopped while this runs. The three
-- migrations are applied in one transaction, so the database ends at either
-- 161 or 164 migrations, never in between. 20261203000002 briefly disables two
-- chat.devices triggers for its backfill and re-enables them before commit.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 06-apply-security-hardening-migrations.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 06-apply-security-hardening-migrations.sql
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

DO $hardening_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_receipts_sha384 CONSTANT TEXT := '84e90b309a179758269805a50e8150f39ed9d2f2104bc34218f8f710e1cd896e3cc2df60fd3f8332e13d0cd14769af6d';
  v_grants_sha384 CONSTANT TEXT := '3272d43077e1074a8fecd073112e8d60c122edad42746c757d8d15539330f4a343808b8691f925c56379a90dcd135f53';
  v_origin_sha384 CONSTANT TEXT := '0cf55e68f6c390451ec1197e42991faf95255e453c6cf34d3c23fafb333c9a6efec823ae004cf36b63012fffd9d7ea5c';
  v_settlement_sha384 CONSTANT TEXT := '39a81a1629cd30c231bf715addfa0e27261ab9d8f7e0d116e13e1f2d107eec2bda2efd2333d8239364fecd914c016725';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_origin BOOLEAN;
  v_has_withdrawn BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 06-apply-security-hardening-migrations.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 05 must already be committed: the newest invite-link migration is
  -- recorded with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261202000003;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261202000003 is not recorded; run 05-apply-invite-link-migrations.sql before this step';
  ASSERT v_checksum = decode(v_receipts_sha384, 'hex'),
    'Recorded checksum for 20261202000003 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'devices' AND column_name = 'device_origin'
  ) INTO v_has_origin;
  SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'chat' AND table_name = 'space_credential_jtis' AND column_name = 'grant_withdrawn'
  ) INTO v_has_withdrawn;

  IF v_mig_count = 164 AND v_max_version = 20261203000003 THEN
    -- Already applied: all three rows must carry the expected checksums.
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261203000001;
    ASSERT v_checksum = decode(v_grants_sha384, 'hex'),
      format('Existing migration 20261203000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_grants_sha384);
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261203000002;
    ASSERT v_checksum = decode(v_origin_sha384, 'hex'),
      format('Existing migration 20261203000002 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_origin_sha384);
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261203000003;
    ASSERT v_checksum = decode(v_settlement_sha384, 'hex'),
      format('Existing migration 20261203000003 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_settlement_sha384);
  ELSIF v_mig_count = 161 AND v_max_version = 20261202000003 THEN
    -- Pending: none of the objects the migrations create may exist yet.
    ASSERT NOT v_has_origin
       AND NOT v_has_withdrawn
       AND to_regclass('chat.authorized_space_subscribers') IS NULL
       AND to_regclass('chat.direct_request_push_recipient_results') IS NULL,
      'Security-hardening schema objects already exist although their migrations are not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the security-hardening migrations: count=%, max_version=% (expected 161/20261202000003 or 164/20261203000003)',
      v_mig_count, v_max_version;
  END IF;
END
$hardening_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261203000001
) AS hardening_migrations_pending \gset
\if :hardening_migrations_pending
\ir ../../server/migrations/20261203000001_space_grants.sql
\ir ../../server/migrations/20261203000002_chat_device_origin.sql
\ir ../../server/migrations/20261203000003_push_recipient_settlement.sql
\endif

DO $hardening_mig_post$
DECLARE
  v_grants_sha384 CONSTANT TEXT := '3272d43077e1074a8fecd073112e8d60c122edad42746c757d8d15539330f4a343808b8691f925c56379a90dcd135f53';
  v_origin_sha384 CONSTANT TEXT := '0cf55e68f6c390451ec1197e42991faf95255e453c6cf34d3c23fafb333c9a6efec823ae004cf36b63012fffd9d7ea5c';
  v_settlement_sha384 CONSTANT TEXT := '39a81a1629cd30c231bf715addfa0e27261ab9d8f7e0d116e13e1f2d107eec2bda2efd2333d8239364fecd914c016725';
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
      20261203000001,
      'space grants',
      clock_timestamp(),
      TRUE,
      decode(v_grants_sha384, 'hex'),
      1
    ),
    (
      20261203000002,
      'chat device origin',
      clock_timestamp(),
      TRUE,
      decode(v_origin_sha384, 'hex'),
      1
    ),
    (
      20261203000003,
      'push recipient settlement',
      clock_timestamp(),
      TRUE,
      decode(v_settlement_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 164 AND v_max_version = 20261203000003,
    format('Expected 164 successful migrations at max 20261203000003, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261203000001;
  ASSERT v_checksum = decode(v_grants_sha384, 'hex'),
    'Recorded checksum for 20261203000001 does not match expected sqlx SHA-384';
  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261203000002;
  ASSERT v_checksum = decode(v_origin_sha384, 'hex'),
    'Recorded checksum for 20261203000002 does not match expected sqlx SHA-384';
  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261203000003;
  ASSERT v_checksum = decode(v_settlement_sha384, 'hex'),
    'Recorded checksum for 20261203000003 does not match expected sqlx SHA-384';

  ASSERT EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'devices' AND column_name = 'device_origin')
     AND EXISTS (
           SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'chat' AND table_name = 'space_credential_jtis' AND column_name = 'grant_withdrawn')
     AND to_regclass('chat.authorized_space_subscribers') IS NOT NULL
     AND to_regclass('chat.direct_request_push_recipient_results') IS NOT NULL,
    'Security-hardening schema objects are missing after applying their migrations';

  -- 20261203000002 disables two chat.devices triggers for its backfill; both
  -- must be enabled again before this transaction commits.
  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger
   WHERE tgrelid = 'chat.devices'::regclass
     AND NOT tgisinternal
     AND tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('chat.devices has %s disabled trigger(s) after the device-origin migration', v_disabled_triggers);
END
$hardening_mig_post$;

-- The role running this script (postgres, per the README) now owns whatever the
-- migrations created; hand it to the application role or the server gets 42501.
\ir handoff-migration-object-ownership.inc.psql

SELECT 'security_hardening_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'security_hardening_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations
UNION ALL
SELECT 'security_hardening_federated_devices', count(*)::TEXT
  FROM chat.devices
 WHERE device_origin = 'federated';

COMMIT;
\else
SELECT 'dry_run_read_only_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'dry_run_read_only_migration_count', count(*)::TEXT
  FROM public._sqlx_migrations;

ROLLBACK;
\endif
