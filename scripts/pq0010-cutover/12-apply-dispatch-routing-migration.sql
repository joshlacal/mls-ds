-- =============================================================================
-- 12-apply-dispatch-routing-migration.sql
--
-- Applies the per-device dispatch and structured event routing columns migration:
--   server/migrations/20261226000001_chat_events_dispatch_and_routing.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- ORDER: run this only AFTER 11b-apply-account-deletion-records-migration.sql has
-- committed and BEFORE `catbird-deploy mls-ds` of an image that contains this
-- migration. It is deliberately not part of the runner, for the same reason as
-- steps 05..11b: 04-assert-pq0010-post-cutover.sql pins exactly 159 migrations.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production). Invoke via psql -f:
--   Dry-run (default): psql -X -v ON_ERROR_STOP=1 -d catbird_mls -f 12-apply-dispatch-routing-migration.sql
--   Commit:            psql -X -v ON_ERROR_STOP=1 -v pq0010_commit=1 -d catbird_mls -f 12-apply-dispatch-routing-migration.sql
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

DO $dispatch_routing_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_prev_sha384 CONSTANT TEXT := '218375d326eac1fb2b356a53af80b6037cce607bbfec67e2250b7ae92b05010ca758ad7fe344415905bf867c80e7704e';
  v_dispatch_mig_sha384 CONSTANT TEXT := '542e140c7e9a8b277cfb34864645ef7093fd3221bd93906b76ccb4e9fa834c88f8f69f933db3f93013fb7c2cc26c6a1c';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_has_cols BOOLEAN;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 12-apply-dispatch-routing-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  -- Step 11b must already be committed with the verified checksum.
  SELECT checksum INTO v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261225000001;
  ASSERT v_checksum IS NOT NULL,
    'Migration 20261225000001 is not recorded; run 11b-apply-account-deletion-records-migration.sql before this step';
  ASSERT v_checksum = decode(v_prev_sha384, 'hex'),
    'Recorded checksum for 20261225000001 does not match expected sqlx SHA-384';

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations;

  SELECT count(*) = 2 INTO v_has_cols
    FROM information_schema.columns
   WHERE table_schema = 'chat'
     AND table_name = 'events'
     AND column_name IN ('conversation_id', 'welcome_id');

  IF v_mig_count = 171 AND v_max_version = 20261226000001 THEN
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261226000001;
    ASSERT v_checksum = decode(v_dispatch_mig_sha384, 'hex'),
      format('Existing migration 20261226000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_dispatch_mig_sha384);
  ELSIF v_mig_count = 170 AND v_max_version = 20261225000001 THEN
    ASSERT NOT v_has_cols,
      'chat.events routing columns are already present although migration 20261226000001 is not recorded';
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before the dispatch routing migration: count=%, max_version=% (expected 170/20261225000001 or 171/20261226000001)',
      v_mig_count, v_max_version;
  END IF;
END
$dispatch_routing_mig_pre$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261226000001
) AS dispatch_routing_migration_pending \gset
\if :dispatch_routing_migration_pending
\ir ../../server/migrations/20261226000001_chat_events_dispatch_and_routing.sql
\endif

DO $dispatch_routing_mig_post$
DECLARE
  v_dispatch_mig_sha384 CONSTANT TEXT := '542e140c7e9a8b277cfb34864645ef7093fd3221bd93906b76ccb4e9fa834c88f8f69f933db3f93013fb7c2cc26c6a1c';
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_disabled_triggers BIGINT;
  v_has_cols BOOLEAN;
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
      20261226000001,
      'chat events dispatch and routing',
      clock_timestamp(),
      TRUE,
      decode(v_dispatch_mig_sha384, 'hex'),
      1
    )
  ON CONFLICT (version) DO NOTHING;

  SELECT count(*), max(version)
    INTO v_mig_count, v_max_version
    FROM public._sqlx_migrations
   WHERE success = TRUE;
  ASSERT v_mig_count = 171 AND v_max_version = 20261226000001,
    format('Expected 171 successful migrations at max 20261226000001, found count=%s max=%s',
           v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum
    FROM public._sqlx_migrations
   WHERE version = 20261226000001;
  ASSERT v_checksum = decode(v_dispatch_mig_sha384, 'hex'),
    'Recorded checksum for 20261226000001 does not match expected sqlx SHA-384';

  SELECT count(*) INTO v_disabled_triggers
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname IN ('chat', 'partridge')
     AND NOT t.tgisinternal
     AND t.tgenabled = 'D';
  ASSERT v_disabled_triggers = 0,
    format('Found %s disabled trigger(s) in chat/partridge schemas after migration', v_disabled_triggers);

  SELECT count(*) = 2 INTO v_has_cols
    FROM information_schema.columns
   WHERE table_schema = 'chat'
     AND table_name = 'events'
     AND column_name IN ('conversation_id', 'welcome_id');
  ASSERT v_has_cols,
    'chat.events routing columns missing after migration 20261226000001';
END
$dispatch_routing_mig_post$;

COMMIT;
\else
ROLLBACK;
\endif
