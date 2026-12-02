-- =============================================================================
-- 03-nest-push-clean-slate-wipe.sql
--
-- Scoped MLS D2 Push Gateway key cleanup in Nest's Postgres database (catbird_push_prod).
--
-- ABSOLUTE HARD INVARIANTS (Audit Gap 4):
--   1. NEVER touch Catbird user sessions (stored in Valkey DB 1, never touched here)
--      or session-bound social push / account tables (push_accounts, user_devices,
--      push_preferences, notification_preferences, activity_subscriptions, etc.).
--   2. NEVER touch Bluesky DM (chat.bsky.convo) notification tables:
--        * chat_muted_convos
--        * chat_notified_watermarks
--        * chat_poll_state
--        * chat_mute_sync_generations
--   3. NEVER touch _sqlx_migrations or catbird-firehose witness_* tables.
--   4. Delete STRICTLY rows in public.push_gateway_keys where:
--        allowed_mls_service_did = 'did:web:chat.catbird.blue'
--   5. Enforces SET LOCAL plpgsql.check_asserts = on plus pre- and post-DELETE
--      DO $$ ASSERT ... $$ guards inside a REPEATABLE READ transaction verifying that
--      ZERO inbound FKs/triggers exist on push_gateway_keys and that EVERY other table
--      in the entire database has an identical row count before and after the DELETE.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK — NEVER acquires write locks on live catbird_push_prod!).
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?pq0010_commit}
\else
\set pq0010_commit 0
\endif
\if :{?expected_db}
\else
\set expected_db catbird_push_prod
\endif
\if :{?mls_service_did}
\else
\set mls_service_did 'did:web:chat.catbird.blue'
\endif
\if :{?allow_custom_mls_did}
\else
\set allow_custom_mls_did 0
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
SELECT set_config('pq0010.mls_service_did', :'mls_service_did', true);
SELECT set_config('pq0010.allow_custom_mls_did', :'allow_custom_mls_did', true);

DO $pq0010_nest_pre_guards$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_mls_did TEXT := current_setting('pq0010.mls_service_did');
  v_allow_custom BOOLEAN := current_setting('pq0010.allow_custom_mls_did') IN ('1', 'true', 'on', 'yes');
  v_required_protected CONSTANT TEXT[] := ARRAY[
    '_sqlx_migrations',
    'push_accounts',
    'user_devices',
    'push_preferences',
    'chat_muted_convos',
    'chat_notified_watermarks',
    'chat_poll_state',
    'chat_mute_sync_generations'
  ];
  v_tbl_name TEXT;
  v_cnt BIGINT;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 03-nest-push-clean-slate-wipe.sql on database %I (expected %I)', current_database(), v_expected_db);

  IF v_allow_custom THEN
    ASSERT v_mls_did ~ '^did:(web|plc):[a-z0-9._:%-]+$',
      format('Invalid custom mls_service_did %L', v_mls_did);
  ELSE
    ASSERT v_mls_did = 'did:web:chat.catbird.blue',
      format('Refusing unexpected mls_service_did %L (expected did:web:chat.catbird.blue)', v_mls_did);
  END IF;

  ASSERT to_regclass('public.push_gateway_keys') IS NOT NULL,
    'Expected public.push_gateway_keys in catbird_push_prod';
  ASSERT to_regnamespace('chat') IS NULL AND to_regclass('public.circles') IS NULL,
    'CRITICAL GUARD: Refusing to run nest push gateway cleanup against mls-ds or circle_appview database';

  -- Guard 1: Verify every mandatory protected Nest & Bluesky DM table exists.
  FOREACH v_tbl_name IN ARRAY v_required_protected LOOP
    ASSERT to_regclass(format('public.%I', v_tbl_name)) IS NOT NULL,
      format('CRITICAL GUARD: Missing expected protected Nest table public.%I', v_tbl_name);
  END LOOP;

  -- Guard 2: Refuse if ANY foreign key in the database references public.push_gateway_keys
  -- (guarantees DELETE FROM push_gateway_keys cannot cascade to any session, account, or device row).
  SELECT count(*) INTO v_cnt
    FROM pg_constraint
   WHERE contype = 'f'
     AND confrelid = 'public.push_gateway_keys'::regclass;
  ASSERT v_cnt = 0,
    format('CRITICAL SESSION GUARD: Found %s foreign key(s) referencing public.push_gateway_keys; refusing to run', v_cnt);

  -- Guard 3: Refuse if ANY non-internal trigger or non-SELECT rule exists on public.push_gateway_keys.
  SELECT count(*) INTO v_cnt
    FROM pg_trigger
   WHERE tgrelid = 'public.push_gateway_keys'::regclass
     AND NOT tgisinternal;
  ASSERT v_cnt = 0,
    format('CRITICAL SESSION GUARD: Found %s trigger(s) on public.push_gateway_keys; refusing to run', v_cnt);

  SELECT count(*) INTO v_cnt
    FROM pg_rewrite
   WHERE ev_class = 'public.push_gateway_keys'::regclass
     AND ev_type <> '1';
  ASSERT v_cnt = 0,
    format('CRITICAL SESSION GUARD: Found %s rewrite rule(s) on public.push_gateway_keys; refusing to run', v_cnt);
END
$pq0010_nest_pre_guards$;

\if :pq0010_commit
CREATE TEMP TABLE _pq0010_nest_protected_pre (
  bucket TEXT PRIMARY KEY,
  row_count BIGINT NOT NULL
) ON COMMIT DROP;

DO $pq0010_nest_snapshot$
DECLARE
  v_mls_did TEXT := current_setting('pq0010.mls_service_did');
  v_rec RECORD;
  v_cnt BIGINT;
BEGIN
  -- Guard 4: Snapshot EVERY non-system table in the database outside public.push_gateway_keys
  -- (including any session/oauth/token table if one ever exists) so post-check proves 0 mutations.
  FOR v_rec IN
    SELECT schemaname, tablename
      FROM pg_tables
     WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
       AND schemaname NOT LIKE 'pg_temp%'
       AND schemaname NOT LIKE 'pg_toast%'
       AND NOT (schemaname = 'public' AND tablename = 'push_gateway_keys')
     ORDER BY schemaname, tablename
  LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', v_rec.schemaname, v_rec.tablename) INTO v_cnt;
    INSERT INTO _pq0010_nest_protected_pre (bucket, row_count)
    VALUES (format('table:%s.%s', v_rec.schemaname, v_rec.tablename), v_cnt);
  END LOOP;

  -- Also snapshot active/unrevoked subsets and non-target push_gateway_keys rows.
  SELECT count(*) INTO v_cnt FROM public.push_accounts WHERE auth_revoked_at IS NULL;
  INSERT INTO _pq0010_nest_protected_pre VALUES ('subset:push_accounts_unrevoked', v_cnt);

  SELECT count(*) INTO v_cnt FROM public.user_devices WHERE is_active = TRUE;
  INSERT INTO _pq0010_nest_protected_pre VALUES ('subset:user_devices_active', v_cnt);

  SELECT count(*) INTO v_cnt
    FROM public.push_gateway_keys
   WHERE allowed_mls_service_did IS DISTINCT FROM v_mls_did;
  INSERT INTO _pq0010_nest_protected_pre VALUES ('subset:push_gateway_keys_non_target', v_cnt);

  SELECT count(*) INTO v_cnt
    FROM public.push_gateway_keys
   WHERE allowed_mls_service_did = v_mls_did;
  INSERT INTO _pq0010_nest_protected_pre VALUES ('target:push_gateway_keys_mls', v_cnt);
END
$pq0010_nest_snapshot$;

-- Scoped cleanup: ONLY MLS push gateway keys bound to the target MLS delivery service.
DELETE FROM public.push_gateway_keys
 WHERE allowed_mls_service_did = current_setting('pq0010.mls_service_did');

DO $pq0010_nest_post$
DECLARE
  v_mls_did TEXT := current_setting('pq0010.mls_service_did');
  v_rec RECORD;
  v_cnt BIGINT;
  v_schema TEXT;
  v_table TEXT;
BEGIN
  -- 1. Target MLS push gateway keys MUST now be 0.
  SELECT count(*) INTO v_cnt
    FROM public.push_gateway_keys
   WHERE allowed_mls_service_did = v_mls_did;
  ASSERT v_cnt = 0,
    format('Expected 0 remaining push_gateway_keys for %L, found %s', v_mls_did, v_cnt);

  -- 2. Every single protected table and subset MUST equal its exact pre-DELETE snapshot count.
  FOR v_rec IN
    SELECT bucket, row_count
      FROM _pq0010_nest_protected_pre
     WHERE bucket NOT LIKE 'target:%'
     ORDER BY bucket
  LOOP
    IF v_rec.bucket = 'subset:push_accounts_unrevoked' THEN
      SELECT count(*) INTO v_cnt FROM public.push_accounts WHERE auth_revoked_at IS NULL;
    ELSIF v_rec.bucket = 'subset:user_devices_active' THEN
      SELECT count(*) INTO v_cnt FROM public.user_devices WHERE is_active = TRUE;
    ELSIF v_rec.bucket = 'subset:push_gateway_keys_non_target' THEN
      SELECT count(*) INTO v_cnt
        FROM public.push_gateway_keys
       WHERE allowed_mls_service_did IS DISTINCT FROM v_mls_did;
    ELSIF v_rec.bucket LIKE 'table:%' THEN
      v_schema := split_part(substr(v_rec.bucket, 7), '.', 1);
      v_table := split_part(substr(v_rec.bucket, 7), '.', 2);
      EXECUTE format('SELECT count(*) FROM %I.%I', v_schema, v_table) INTO v_cnt;
    ELSE
      RAISE EXCEPTION 'Unknown protected bucket %', v_rec.bucket;
    END IF;

    ASSERT v_cnt = v_rec.row_count,
      format('CRITICAL SESSION/DM GUARD VIOLATION: %s changed from %s to %s — aborting transaction!',
             v_rec.bucket, v_rec.row_count, v_cnt);
  END LOOP;
END
$pq0010_nest_post$;

SELECT 'pre_push_gateway_keys_mls' AS check_name, row_count
  FROM _pq0010_nest_protected_pre
 WHERE bucket = 'target:push_gateway_keys_mls'
UNION ALL
SELECT 'post_push_gateway_keys_mls', count(*)
  FROM public.push_gateway_keys
 WHERE allowed_mls_service_did = current_setting('pq0010.mls_service_did')
UNION ALL
SELECT 'post_push_gateway_keys_other', count(*)
  FROM public.push_gateway_keys
 WHERE allowed_mls_service_did IS DISTINCT FROM current_setting('pq0010.mls_service_did')
UNION ALL
SELECT 'protected_push_accounts', count(*) FROM public.push_accounts
UNION ALL
SELECT 'protected_user_devices', count(*) FROM public.user_devices
UNION ALL
SELECT 'protected_chat_muted_convos', count(*) FROM public.chat_muted_convos
UNION ALL
SELECT 'protected_chat_notified_watermarks', count(*) FROM public.chat_notified_watermarks
UNION ALL
SELECT 'protected_chat_poll_state', count(*) FROM public.chat_poll_state
UNION ALL
SELECT 'protected_chat_mute_sync_generations', count(*) FROM public.chat_mute_sync_generations
UNION ALL
SELECT 'protected_sqlx_migrations', count(*) FROM public._sqlx_migrations;

COMMIT;
\else
SELECT 'dry_run_read_only_push_gateway_keys_mls_would_delete' AS check_name, count(*) AS row_count
  FROM public.push_gateway_keys
 WHERE allowed_mls_service_did = current_setting('pq0010.mls_service_did')
UNION ALL
SELECT 'dry_run_read_only_push_gateway_keys_other_preserved', count(*)
  FROM public.push_gateway_keys
 WHERE allowed_mls_service_did IS DISTINCT FROM current_setting('pq0010.mls_service_did')
UNION ALL
SELECT 'dry_run_read_only_protected_push_accounts', count(*) FROM public.push_accounts
UNION ALL
SELECT 'dry_run_read_only_protected_user_devices', count(*) FROM public.user_devices
UNION ALL
SELECT 'dry_run_read_only_protected_chat_muted_convos', count(*) FROM public.chat_muted_convos
UNION ALL
SELECT 'dry_run_read_only_protected_chat_notified_watermarks', count(*) FROM public.chat_notified_watermarks
UNION ALL
SELECT 'dry_run_read_only_protected_chat_poll_state', count(*) FROM public.chat_poll_state
UNION ALL
SELECT 'dry_run_read_only_protected_chat_mute_sync_generations', count(*) FROM public.chat_mute_sync_generations
UNION ALL
SELECT 'dry_run_read_only_protected_sqlx_migrations', count(*) FROM public._sqlx_migrations;

ROLLBACK;
\endif
