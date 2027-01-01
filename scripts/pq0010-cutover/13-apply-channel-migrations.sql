-- =============================================================================
-- 13-apply-channel-migrations.sql
--
-- Applies the five encrypted channel migrations:
--   server/migrations/20261231000001_channel_kind_and_moderator_role.sql
--   server/migrations/20261231000002_channel_events.sql
--   server/migrations/20261231000003_channel_scaling_v4.sql
--   server/migrations/20261231000004_channel_od1c_workspace_binding.sql
--   server/migrations/20261231000005_channel_validate_constraints.sql
-- and records their exact sqlx SHA-384 checksums in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After step 12 the database is at 171 migrations
-- (20261229000001); an image that serves channels needs 176 (20261231000005).
--
-- ORDER: run this only AFTER 12-apply-space-write-grant-locks-migration.sql has
-- committed and BEFORE `catbird-deploy mls-ds` of an image that contains these
-- migrations. It is deliberately not part of the runner, for the same reason as
-- steps 05..12: 04-assert-pq0010-post-cutover.sql pins exactly 159 migrations.
--
-- Keep catbird-mls-server.service stopped while this runs, because the
-- migrations replace constraints and trigger functions on tables that every
-- send and commit writes.
--
-- Each migration commits in its own transaction, as sqlx would apply it, so the
-- last one validates the constraints without holding the locks that added them.
-- If a migration fails, the earlier ones stay committed with their checksums.
-- Fix the cause and run this file again: it resumes at the first migration that
-- is not recorded.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 13-apply-channel-migrations.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 13-apply-channel-migrations.sql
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

BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL lock_timeout = '2s';
SET LOCAL plpgsql.check_asserts = on;

SELECT set_config('pq0010.expected_db', :'expected_db', true);

DO $channel_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_prev_sha384 CONSTANT TEXT := '75562e1cad8d31b0d409bf2e4a35c1ef53d082739907f4bf57b98756ad194d195c231a46e55c33487d103a4c2d4b04ad';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_expected_max BIGINT := 20261229000001;
  v_checksum BYTEA;
  v_mig RECORD;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 13-apply-channel-migrations.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 12 must already be committed with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261229000001;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261229000001 is not recorded; run 12-apply-space-write-grant-locks-migration.sql before this step';
  ASSERT v_checksum = decode(v_prev_sha384, 'hex'),
    'Recorded checksum for 20261229000001 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;
  ASSERT v_mig_count BETWEEN 171 AND 176,
    format('Expected between 171 and 176 migrations, found %s', v_mig_count);

  -- Only an unbroken prefix of the five may be recorded, each unchanged.
  FOR v_mig IN
    SELECT * FROM (VALUES
      (172, 20261231000001::BIGINT, 'da5bee8cd1ab3c5f7a4a3575721c642d94e06ac9d2ed677c0d9d2d881c2349fa30c8ffc732833a88ecfe48e0b6ddaf1c'),
      (173, 20261231000002::BIGINT, 'd041ac03dbfad11da575ada3282dfe5f35a5acf8cc2167325be1ebfc60394a660488ec4674be7bae32f34d246332cd40'),
      (174, 20261231000003::BIGINT, '5399622b30391fc7581f2e8e406f7da591b4b49e5fa3eda5d6d3a075097e34b4825d92cb93f2659e1073ba2d8731020a'),
      (175, 20261231000004::BIGINT, '22416582397078a75f233e59226a41b78bb93eb7fb2f5733b8112f93993195c6cbc90504e5a4f820bd9cca3b2cea216d'),
      (176, 20261231000005::BIGINT, 'da1f9b96308628b68a4c83a74fece87abc5d060820ebe6c13528177bed0d2128ac62ff0b810a66491cea47a5f61e1f5b')
    ) AS expected (position, version, sha384)
    ORDER BY position
  LOOP
    EXIT WHEN v_mig.position > v_mig_count;
    SELECT checksum INTO v_checksum
      FROM public._sqlx_migrations
     WHERE version = v_mig.version;
    ASSERT v_checksum IS NOT NULL,
      format('Migration %s is missing although %s migrations are recorded', v_mig.version, v_mig_count);
    ASSERT v_checksum = decode(v_mig.sha384, 'hex'),
      format('Existing migration %s checksum mismatch: got %s, expected %s',
             v_mig.version, encode(v_checksum, 'hex'), v_mig.sha384);
    v_expected_max := v_mig.version;
  END LOOP;
  ASSERT v_max_version = v_expected_max,
    format('Unexpected newest migration %s for %s migrations (expected %s)',
           v_max_version, v_mig_count, v_expected_max);
END
$channel_mig_pre$;

SELECT 'channel_migrations_preflight_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'channel_migrations_preflight_count', count(*)::TEXT
  FROM public._sqlx_migrations;

ROLLBACK;

\if :pq0010_commit

-- 1 of 5: channel kind and moderator role
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261231000001
) AS channel_migration_1_pending \gset
\if :channel_migration_1_pending
BEGIN;
SET LOCAL lock_timeout = '5s';
\ir ../../server/migrations/20261231000001_channel_kind_and_moderator_role.sql
INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
VALUES (
  20261231000001,
  'channel kind and moderator role',
  clock_timestamp(),
  TRUE,
  decode('da5bee8cd1ab3c5f7a4a3575721c642d94e06ac9d2ed677c0d9d2d881c2349fa30c8ffc732833a88ecfe48e0b6ddaf1c', 'hex'),
  1
);
\ir handoff-migration-object-ownership.inc.psql
COMMIT;
\endif

-- 2 of 5: channel events
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261231000002
) AS channel_migration_2_pending \gset
\if :channel_migration_2_pending
BEGIN;
SET LOCAL lock_timeout = '5s';
\ir ../../server/migrations/20261231000002_channel_events.sql
INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
VALUES (
  20261231000002,
  'channel events',
  clock_timestamp(),
  TRUE,
  decode('d041ac03dbfad11da575ada3282dfe5f35a5acf8cc2167325be1ebfc60394a660488ec4674be7bae32f34d246332cd40', 'hex'),
  1
);
\ir handoff-migration-object-ownership.inc.psql
COMMIT;
\endif

-- 3 of 5: channel scaling v4
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261231000003
) AS channel_migration_3_pending \gset
\if :channel_migration_3_pending
BEGIN;
SET LOCAL lock_timeout = '5s';
\ir ../../server/migrations/20261231000003_channel_scaling_v4.sql
INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
VALUES (
  20261231000003,
  'channel scaling v4',
  clock_timestamp(),
  TRUE,
  decode('5399622b30391fc7581f2e8e406f7da591b4b49e5fa3eda5d6d3a075097e34b4825d92cb93f2659e1073ba2d8731020a', 'hex'),
  1
);
\ir handoff-migration-object-ownership.inc.psql
COMMIT;
\endif

-- 4 of 5: channel od1c workspace binding
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261231000004
) AS channel_migration_4_pending \gset
\if :channel_migration_4_pending
BEGIN;
SET LOCAL lock_timeout = '5s';
\ir ../../server/migrations/20261231000004_channel_od1c_workspace_binding.sql
INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
VALUES (
  20261231000004,
  'channel od1c workspace binding',
  clock_timestamp(),
  TRUE,
  decode('22416582397078a75f233e59226a41b78bb93eb7fb2f5733b8112f93993195c6cbc90504e5a4f820bd9cca3b2cea216d', 'hex'),
  1
);
\ir handoff-migration-object-ownership.inc.psql
COMMIT;
\endif

-- 5 of 5: channel validate constraints
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261231000005
) AS channel_migration_5_pending \gset
\if :channel_migration_5_pending
BEGIN;
SET LOCAL lock_timeout = '5s';
\ir ../../server/migrations/20261231000005_channel_validate_constraints.sql
INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
VALUES (
  20261231000005,
  'channel validate constraints',
  clock_timestamp(),
  TRUE,
  decode('da1f9b96308628b68a4c83a74fece87abc5d060820ebe6c13528177bed0d2128ac62ff0b810a66491cea47a5f61e1f5b', 'hex'),
  1
);
\ir handoff-migration-object-ownership.inc.psql
COMMIT;
\endif

BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL plpgsql.check_asserts = on;

DO $channel_mig_post$
DECLARE
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_unvalidated BIGINT;
  v_disabled_triggers BIGINT;
BEGIN
  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 176 AND v_max_version = 20261231000005,
    format('Expected 176 successful migrations at max 20261231000005, found count=%s max=%s',
           v_mig_count, v_max_version);

  -- 20260728000004 leaves its cutover constraint NOT VALID on purpose.
  SELECT count(*) INTO v_unvalidated
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.connamespace
   WHERE n.nspname = 'chat'
     AND NOT c.convalidated
     AND c.conname <> 'idempotency_records_operation_claim_required_after_cutover';
  ASSERT v_unvalidated = 0,
    format('Found %s constraint(s) in the chat schema that were never validated', v_unvalidated);

  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname IN ('chat', 'partridge')
     AND NOT t.tgisinternal
     AND t.tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('Found %s disabled trigger(s) in chat/partridge schemas after migration', v_disabled_triggers);
END
$channel_mig_post$;

SELECT 'channel_migrations_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'channel_migrations_count', count(*)::TEXT
  FROM public._sqlx_migrations;

COMMIT;
\endif
