-- =============================================================================
-- 12-apply-drop-labyrinth-and-space-host-migration.sql
--
-- Applies the migration that decouples mls-ds from Labyrinth and Space-host
-- responsibilities (CB-44..CB-48):
--   server/migrations/20261226000001_drop_labyrinth_and_space_host.sql
-- and records its exact sqlx SHA-384 checksum in public._sqlx_migrations.
--
-- ORDER: run this only AFTER 11b-apply-account-deletion-records-migration.sql has
-- committed (170 migrations / 20261225000001) and AFTER Labyrinth epoch heads,
-- conversation Spaces, and recovery shares have been migrated to their
-- standalone services (labyrinth-witness, atproto-spacesd, labyrinth-recovery).
--
-- IRREVERSIBLE: this drops tables and their rows. Take a pg_dump of catbird_mls
-- and prove that it restores before committing. An mls-ds image built before the
-- decoupling needs these tables, so rolling the server back after this step also
-- needs the dump. It is deliberately not part of the runner, for the same reason
-- as steps 05..11b.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK; never acquires DDL locks on live production).
--
-- DATA GUARD: both modes report how many rows the drop would delete. A commit is
-- refused while any remain unless -v pq0010_data_moved=1 states that they have been
-- moved and checked, or that the operator has decided to discard them.
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?pq0010_commit}
\else
\set pq0010_commit 0
\endif
\if :{?pq0010_data_moved}
\else
\set pq0010_data_moved 0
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
SELECT set_config('pq0010.commit', :'pq0010_commit', true);
SELECT set_config('pq0010.data_moved', :'pq0010_data_moved', true);

DO $decouple_mig_pre$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_prev_sha384 CONSTANT TEXT := '218375d326eac1fb2b356a53af80b6037cce607bbfec67e2250b7ae92b05010ca758ad7fe344415905bf867c80e7704e';
  v_decouple_sha384 CONSTANT TEXT := 'd7f5190fc68b46ad44c9f0e29fbfc108a0eb957b884ca9b30c5fc8a11af7b74b3c2083774c1f23ff055560b8402c5f1a';
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 12-apply-drop-labyrinth-and-space-host-migration.sql on database %I (expected %I)', current_database(), v_expected_db);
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

  IF v_mig_count = 171 AND v_max_version = 20261226000001 THEN
    SELECT checksum INTO STRICT v_checksum
      FROM public._sqlx_migrations
     WHERE version = 20261226000001;
    ASSERT v_checksum = decode(v_decouple_sha384, 'hex'),
      format('Existing migration 20261226000001 checksum mismatch: got %s, expected %s',
             encode(v_checksum, 'hex'), v_decouple_sha384);
  ELSIF v_mig_count = 170 AND v_max_version = 20261225000001 THEN
    NULL;
  ELSE
    RAISE EXCEPTION
      'Unexpected _sqlx_migrations state before decoupling migration: count=%, max_version=% (expected 170/20261225000001 or 171/20261226000001)',
      v_mig_count, v_max_version;
  END IF;
END
$decouple_mig_pre$;

DO $decouple_mig_rows$
DECLARE
  v_table TEXT;
  v_rows BIGINT;
  v_total BIGINT := 0;
BEGIN
  FOR v_table IN
    SELECT format('%I.%I', n.nspname, c.relname)
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND (n.nspname IN ('partridge', 'labyrinth')
            OR (n.nspname = 'chat' AND c.relname IN (
                  'conversation_spaces', 'conversation_space_records',
                  'conversation_space_subscribers', 'conversation_space_writers',
                  'conversation_space_syncers', 'managed_space_members')))
     ORDER BY 1
  LOOP
    EXECUTE 'SELECT count(*) FROM ' || v_table INTO v_rows;
    RAISE NOTICE 'step 12 would delete % row(s) from %', v_rows, v_table;
    v_total := v_total + v_rows;
  END LOOP;
  ASSERT v_total = 0
      OR current_setting('pq0010.commit') = '0'
      OR current_setting('pq0010.data_moved') = '1',
    format('Refusing to delete %s row(s); move and check them first, then pass -v pq0010_data_moved=1', v_total);
END
$decouple_mig_rows$;

\if :pq0010_commit
SELECT NOT EXISTS (
  SELECT 1 FROM public._sqlx_migrations WHERE version = 20261226000001
) AS decouple_migration_pending \gset
\if :decouple_migration_pending
\ir ../../server/migrations/20261226000001_drop_labyrinth_and_space_host.sql
\endif

DO $decouple_mig_post$
DECLARE
  v_decouple_sha384 CONSTANT TEXT := 'd7f5190fc68b46ad44c9f0e29fbfc108a0eb957b884ca9b30c5fc8a11af7b74b3c2083774c1f23ff055560b8402c5f1a';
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
      20261226000001,
      'drop labyrinth and space host',
      clock_timestamp(),
      TRUE,
      decode(v_decouple_sha384, 'hex'),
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
  ASSERT v_checksum = decode(v_decouple_sha384, 'hex'),
    'Recorded checksum for 20261226000001 does not match expected sqlx SHA-384';

  ASSERT to_regnamespace('partridge') IS NULL
     AND to_regnamespace('labyrinth') IS NULL
     AND to_regclass('chat.conversation_spaces') IS NULL
     AND to_regclass('chat.managed_space_members') IS NULL,
    'Labyrinth or Space-host schema objects remain after decoupling migration';
END
$decouple_mig_post$;

\ir handoff-migration-object-ownership.inc.psql

SELECT 'decouple_migration_version' AS check_name, max(version)::TEXT AS check_value
  FROM public._sqlx_migrations
UNION ALL
SELECT 'decouple_migration_count', count(*)::TEXT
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
