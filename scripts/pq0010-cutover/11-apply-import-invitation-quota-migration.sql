-- =============================================================================
-- 11-apply-import-invitation-quota-migration.sql
--
-- Applies the invitation-limit repair for imported conversations:
--   server/migrations/20261224000001_restore_historical_bootstrap_invitation_quota.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- Why this exists: production mls-ds runs with SKIP_MIGRATIONS=1 and netcup
-- has no sqlx-cli, so nothing applies migrations there automatically, and
-- catbird-deploy's migration_gate refuses an image whose newest migration is
-- ahead of the database. After step 10 the database is at 168 migrations
-- (20261215000002); an image that contains this repair needs 169
-- (20261224000001).
--
-- ORDER: run this only AFTER 10-apply-reset-sequencer-migration.sql has
-- committed and BEFORE `catbird-deploy mls-ds` of an image that contains this
-- migration. It is deliberately not part of the runner, for the same reason as
-- steps 05..10: 04-assert-pq0010-post-cutover.sql pins exactly 159 migrations.
--
-- The migration only replaces the function chat.enforce_invitation_quota(). It
-- changes no table and rewrites no rows. It runs in one transaction, so the
-- database ends at either 168 or 169 migrations, never in between.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 11-apply-import-invitation-quota-migration.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 11-apply-import-invitation-quota-migration.sql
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

DO $import_quota_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_prev_sha384 CONSTANT TEXT := 'cdd829f6c5b7e6c60a25cab72a1c253b5360361bc67dc42f55094524ffc6db957b0c115296b4254621659382e0e00302';
  v_quota_mig_sha384 CONSTANT TEXT := 'a512e32e58d75c467cbbcf1d2e87db18fc3ffe7e341d38ee4fe7ab16f14f9c24a20e04056fcf98b131a3b8bc7dcab9c2';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_exemption BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 11-apply-import-invitation-quota-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 10 must already be committed with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261215000002;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261215000002 is not recorded; run 10-apply-reset-sequencer-migration.sql before this step';
  ASSERT v_checksum = decode(v_prev_sha384, 'hex'),
    'Recorded checksum for 20261215000002 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  v_has_exemption := position('convo_cutoff' IN pg_get_functiondef('chat.enforce_invitation_quota()'::regprocedure)) > 0;

  IF v_mig_count = 169 AND v_max_version = 20261224000001 THEN
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261224000001;
    ASSERT v_checksum = decode(v_quota_mig_sha384, 'hex'),
      format('Existing migration 20261224000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_quota_mig_sha384);
  ELSIF v_mig_count = 168 AND v_max_version = 20261215000002 THEN
    ASSERT NOT v_has_exemption,
      'The import exemption is already present although migration 20261224000001 is not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the import invitation quota migration: count=%, max_version=% (expected 168/20261215000002 or 169/20261224000001)',
      v_mig_count, v_max_version;
  END IF;
END
$import_quota_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261224000001
) AS import_quota_migration_pending \gset
\if :import_quota_migration_pending
\ir ../../server/migrations/20261224000001_restore_historical_bootstrap_invitation_quota.sql
\endif

DO $import_quota_mig_post$
DECLARE
  v_quota_mig_sha384 CONSTANT TEXT := 'a512e32e58d75c467cbbcf1d2e87db18fc3ffe7e341d38ee4fe7ab16f14f9c24a20e04056fcf98b131a3b8bc7dcab9c2';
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
      20261224000001,
      'restore historical bootstrap invitation quota',
      clock_timestamp(),
      TRUE,
      decode(v_quota_mig_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 169 AND v_max_version = 20261224000001,
    format('Expected 169 successful migrations at max 20261224000001, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261224000001;
  ASSERT v_checksum = decode(v_quota_mig_sha384, 'hex'),
    'Recorded checksum for 20261224000001 does not match expected sqlx SHA-384';

  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname IN ('chat', 'partridge')
     AND NOT t.tgisinternal
     AND t.tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('Found %s disabled trigger(s) in chat/partridge schemas after migration', v_disabled_triggers);

  ASSERT position('convo_cutoff' IN pg_get_functiondef('chat.enforce_invitation_quota()'::regprocedure)) > 0
     AND position('t.kind IN (''creation'', ''policy'')' IN pg_get_functiondef('chat.enforce_invitation_quota()'::regprocedure)) > 0,
    'chat.enforce_invitation_quota() is missing the import exemption or the invite-link filter';
END
$import_quota_mig_post$;

\ir handoff-migration-object-ownership.inc.psql

SELECT 'import_quota_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'import_quota_migration_count', count(*)::TEXT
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
