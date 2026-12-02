-- =============================================================================
-- 02-circle-appview-clean-slate-wipe.sql
--
-- Transactional Clean-Slate Circle AppView wipe on circle_appview.
--
-- Preserves (with hard pre == post ASSERTs):
--   * _sqlx_migrations
--   * auth_jti_nonce
--   * circle_identity_cursor
--   * circle_account_status
--   * oauth_sessions   <-- standalone Circle AppView OAuth sessions NEVER wiped
--   * moderation_account_labels
--
-- Clears (15 tables, RESTART IDENTITY, ONLY when -v pq0010_commit=1):
--   circles, circle_records, circle_likes, circle_keys, circle_member_cache,
--   circle_member_cache_meta, circle_repo_sync_state, circle_notifications,
--   circle_notify_registrations, circle_space_notify_tokens, circle_preferences,
--   circle_former_members, circle_rejections, circle_reports, circle_sweep_checkpoint
--
-- Pair with Gap 5 Swan / owner-PDS test Space deletion (purge_test_pds_spaces.py)
-- before restarting catbird-circle-appview so deleted test Circles do not re-index.
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK — NEVER acquires ACCESS EXCLUSIVE TRUNCATE locks on live tables!).
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?pq0010_commit}
\else
\set pq0010_commit 0
\endif
\if :{?expected_db}
\else
\set expected_db circle_appview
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

DO $pq0010_circle_pre_guards$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_kept CONSTANT TEXT[] := ARRAY[
    '_sqlx_migrations',
    'auth_jti_nonce',
    'circle_identity_cursor',
    'circle_account_status',
    'oauth_sessions',
    'moderation_account_labels'
  ];
  v_truncated CONSTANT TEXT[] := ARRAY[
    'circles',
    'circle_records',
    'circle_likes',
    'circle_keys',
    'circle_member_cache',
    'circle_member_cache_meta',
    'circle_repo_sync_state',
    'circle_notifications',
    'circle_notify_registrations',
    'circle_space_notify_tokens',
    'circle_preferences',
    'circle_former_members',
    'circle_rejections',
    'circle_reports',
    'circle_sweep_checkpoint'
  ];
  v_tbl TEXT;
  v_cnt BIGINT;
  v_extra RECORD;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 02-circle-appview-clean-slate-wipe.sql on database %I (expected %I)', current_database(), v_expected_db);
  ASSERT to_regnamespace('chat') IS NULL
     AND to_regclass('public.push_accounts') IS NULL
     AND to_regclass('public.user_devices') IS NULL
     AND to_regclass('public.push_gateway_keys') IS NULL,
    'CRITICAL GUARD: Refusing to run circle_appview wipe against nest or mls-ds database';

  FOREACH v_tbl IN ARRAY v_kept LOOP
    ASSERT to_regclass(format('public.%I', v_tbl)) IS NOT NULL,
      format('Expected kept table public.%I in circle_appview', v_tbl);
  END LOOP;

  FOREACH v_tbl IN ARRAY v_truncated LOOP
    ASSERT to_regclass(format('public.%I', v_tbl)) IS NOT NULL,
      format('Expected truncated table public.%I in circle_appview', v_tbl);
  END LOOP;

  -- Refuse if any inbound FK from a kept table references a truncated table.
  SELECT count(*) INTO v_cnt
    FROM pg_constraint
   WHERE contype = 'f'
     AND conrelid = ANY (ARRAY(SELECT format('public.%I', t)::regclass FROM unnest(v_kept) AS t))
     AND confrelid = ANY (ARRAY(SELECT format('public.%I', t)::regclass FROM unnest(v_truncated) AS t));
  ASSERT v_cnt = 0,
    'CRITICAL GUARD: Kept table in circle_appview has an unexpected FK referencing a truncated table';

  -- Verify exact schema surface (no unaccounted tables).
  FOR v_extra IN
    SELECT tablename
      FROM pg_tables
     WHERE schemaname = 'public'
       AND tablename <> ALL (v_kept)
       AND tablename <> ALL (v_truncated)
  LOOP
    RAISE EXCEPTION 'Unexpected public table % in circle_appview; update wipe classification before running', v_extra.tablename;
  END LOOP;
END
$pq0010_circle_pre_guards$;

\if :pq0010_commit
CREATE TEMP TABLE _pq0010_circle_kept_pre (
  tablename TEXT PRIMARY KEY,
  row_count BIGINT NOT NULL
) ON COMMIT DROP;

DO $pq0010_circle_snapshot$
DECLARE
  v_kept CONSTANT TEXT[] := ARRAY[
    '_sqlx_migrations',
    'auth_jti_nonce',
    'circle_identity_cursor',
    'circle_account_status',
    'oauth_sessions',
    'moderation_account_labels'
  ];
  v_tbl TEXT;
  v_cnt BIGINT;
BEGIN
  FOREACH v_tbl IN ARRAY v_kept LOOP
    EXECUTE format('SELECT count(*) FROM public.%I', v_tbl) INTO v_cnt;
    INSERT INTO _pq0010_circle_kept_pre (tablename, row_count) VALUES (v_tbl, v_cnt);
  END LOOP;
END
$pq0010_circle_snapshot$;

TRUNCATE
  public.circles,
  public.circle_records,
  public.circle_likes,
  public.circle_keys,
  public.circle_member_cache,
  public.circle_member_cache_meta,
  public.circle_repo_sync_state,
  public.circle_notifications,
  public.circle_notify_registrations,
  public.circle_space_notify_tokens,
  public.circle_preferences,
  public.circle_former_members,
  public.circle_rejections,
  public.circle_reports,
  public.circle_sweep_checkpoint
RESTART IDENTITY;

DO $pq0010_circle_post$
DECLARE
  v_truncated CONSTANT TEXT[] := ARRAY[
    'circles',
    'circle_records',
    'circle_likes',
    'circle_keys',
    'circle_member_cache',
    'circle_member_cache_meta',
    'circle_repo_sync_state',
    'circle_notifications',
    'circle_notify_registrations',
    'circle_space_notify_tokens',
    'circle_preferences',
    'circle_former_members',
    'circle_rejections',
    'circle_reports',
    'circle_sweep_checkpoint'
  ];
  v_tbl TEXT;
  v_cnt BIGINT;
  v_rec RECORD;
BEGIN
  FOREACH v_tbl IN ARRAY v_truncated LOOP
    EXECUTE format('SELECT count(*) FROM public.%I', v_tbl) INTO v_cnt;
    ASSERT v_cnt = 0,
      format('Post-wipe assertion failed: circle_appview.%I still has %s row(s)', v_tbl, v_cnt);
  END LOOP;

  FOR v_rec IN SELECT tablename, row_count FROM _pq0010_circle_kept_pre ORDER BY tablename LOOP
    EXECUTE format('SELECT count(*) FROM public.%I', v_rec.tablename) INTO v_cnt;
    ASSERT v_cnt = v_rec.row_count,
      format('CRITICAL GUARD: Kept table circle_appview.%I changed during wipe (pre=%s, post=%s)',
             v_rec.tablename, v_rec.row_count, v_cnt);
  END LOOP;
END
$pq0010_circle_post$;

SELECT 'circles' AS check_name, count(*) AS row_count FROM public.circles
UNION ALL SELECT 'circle_records', count(*) FROM public.circle_records
UNION ALL SELECT 'oauth_sessions_preserved', count(*) FROM public.oauth_sessions
UNION ALL SELECT 'circle_account_status_preserved', count(*) FROM public.circle_account_status
UNION ALL SELECT '_sqlx_migrations_preserved', count(*) FROM public._sqlx_migrations;

COMMIT;
\else
SELECT 'dry_run_read_only_circles_would_wipe' AS check_name, count(*) AS row_count FROM public.circles
UNION ALL SELECT 'dry_run_read_only_circle_records_would_wipe', count(*) FROM public.circle_records
UNION ALL SELECT 'dry_run_read_only_oauth_sessions_preserved', count(*) FROM public.oauth_sessions
UNION ALL SELECT 'dry_run_read_only_circle_account_status_preserved', count(*) FROM public.circle_account_status
UNION ALL SELECT 'dry_run_read_only_sqlx_migrations_preserved', count(*) FROM public._sqlx_migrations;

ROLLBACK;
\endif
