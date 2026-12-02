-- =============================================================================
-- 04-assert-pq0010-post-cutover.sql
--
-- Read-only post-cutover verification gate for catbird_mls after applying
-- 00-apply-pq0010-migration.sql and 01-mlsds-clean-slate-wipe.sql.
--
-- Unlike server/scripts/assert_clean_chat_empty.sql (which validates a brand-new
-- greenfield DB before any receipt signing key or service-auth replay row exists),
-- this read-only gate enforces:
--   1. Exact 159 clean migrations through 20261201000001 with verified SHA-384.
--   2. chat.protocol_capabilities()->>'cipherSuite' =
--      'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519' (0x0010).
--   3. All 4 infrastructure singletons valid and zeroed (retained_floor = 0,
--      legacy_receipt_count = 0, pending_bytes = 0, retained_bytes = 0).
--   4. Exact 100 chat tables + 1 chat view + 6 labyrinth tables; all 94 semantic
--      chat.* tables and all 6 labyrinth.* tables contain 0 rows, while allowing
--      preserved chat.direct_request_receipt_keys and chat.service_auth_admissions.
--   5. Every sequence in chat and labyrinth reset (last_value = 1, is_called = FALSE).
--   6. Zero lowercase UUIDv4 Clean Chat rows in public.{federation_outbox,
--      outbound_queue,federation_sync_state}.
-- =============================================================================
\set ON_ERROR_STOP on
\if :{?expected_db}
\else
\set expected_db catbird_mls
\endif
\if :{?allow_unbootstrapped}
\else
\set allow_unbootstrapped 0
\endif

BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL lock_timeout = '2s';
SET LOCAL plpgsql.check_asserts = on;

SELECT set_config('pq0010.expected_db', :'expected_db', true);
SELECT set_config('pq0010.allow_unbootstrapped', :'allow_unbootstrapped', true);

DO $assert_pq0010_post_cutover$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_allow_unbootstrapped BOOLEAN := current_setting('pq0010.allow_unbootstrapped') IN ('1', 'true', 'on', 'yes');
  v_expected_sha384 CONSTANT TEXT := 'faec94be0a67f41cfae4a3840be11180d83d571beca58241367547323d3efdec3661c5adcc70f9c674c724a5e560c377';
  v_uuid_pattern CONSTANT TEXT := '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
  v_kept_chat CONSTANT TEXT[] := ARRAY[
    'protocol_instances',
    'event_retention',
    'operation_claim_completeness_cutover',
    'direct_request_budget',
    'direct_request_receipt_keys',
    'service_auth_admissions'
  ];
  v_dirty_count BIGINT;
  v_mig_count BIGINT;
  v_max_version BIGINT;
  v_checksum BYTEA;
  v_suite TEXT;
  v_chat_tables BIGINT;
  v_chat_views BIGINT;
  v_lab_tables BIGINT;
  v_cnt BIGINT;
  v_singleton BOOLEAN;
  v_proto_ver TEXT;
  v_proto_id UUID;
  v_ret_id UUID;
  v_ret_floor BIGINT;
  v_legacy_cnt BIGINT;
  v_pending BIGINT;
  v_retained BIGINT;
  v_seq_last BIGINT;
  v_seq_called BOOLEAN;
  v_rec RECORD;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 04-assert-pq0010-post-cutover.sql on database %I (expected %I)', current_database(), v_expected_db);

  -- 1. Migration ledger & 0x0010 protocol capabilities
  SELECT count(*) INTO v_dirty_count FROM public._sqlx_migrations WHERE success IS DISTINCT FROM TRUE;
  ASSERT v_dirty_count = 0, format('_sqlx_migrations has %s dirty row(s)', v_dirty_count);

  SELECT count(*), max(version) INTO v_mig_count, v_max_version FROM public._sqlx_migrations;
  ASSERT v_mig_count = 159 AND v_max_version = 20261201000001,
    format('Expected 159 migrations at max 20261201000001, found count=%s max=%s', v_mig_count, v_max_version);

  SELECT checksum INTO STRICT v_checksum FROM public._sqlx_migrations WHERE version = 20261201000001;
  ASSERT v_checksum = decode(v_expected_sha384, 'hex'),
    'Migration 20261201000001 checksum mismatch';

  SELECT chat.protocol_capabilities()->>'cipherSuite' INTO STRICT v_suite;
  ASSERT v_suite = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
    format('Expected 0x0010 cipherSuite, got %L', v_suite);

  -- 2. Relation counts in chat & labyrinth
  SELECT count(*) INTO v_chat_tables
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'chat' AND c.relkind IN ('r', 'p') AND NOT c.relispartition;
  ASSERT v_chat_tables = 100, format('Expected 100 chat tables, found %s', v_chat_tables);

  SELECT count(*) INTO v_chat_views
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'chat' AND c.relkind = 'v';
  ASSERT v_chat_views = 1, format('Expected 1 chat view, found %s', v_chat_views);

  SELECT count(*) INTO v_lab_tables
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'labyrinth' AND c.relkind IN ('r', 'p') AND NOT c.relispartition;
  ASSERT v_lab_tables = 6, format('Expected 6 labyrinth tables, found %s', v_lab_tables);

  -- 3. Infrastructure singletons
  SELECT count(*) INTO v_cnt FROM chat.protocol_instances;
  IF v_cnt = 0 THEN
    ASSERT v_allow_unbootstrapped,
      'Expected 1 row in chat.protocol_instances on bootstrapped production database, found 0';
  ELSE
    ASSERT v_cnt = 1, format('Expected 1 protocol_instances row, found %s', v_cnt);
    SELECT singleton, protocol_version, protocol_instance_id
      INTO STRICT v_singleton, v_proto_ver, v_proto_id
      FROM chat.protocol_instances;
    ASSERT v_singleton IS TRUE AND v_proto_ver = '1' AND v_proto_id::TEXT ~ v_uuid_pattern,
      'Invalid chat.protocol_instances singleton state';

    SELECT protocol_instance_id, retained_floor
      INTO STRICT v_ret_id, v_ret_floor
      FROM chat.event_retention;
    ASSERT v_ret_id = v_proto_id AND v_ret_floor = 0,
      format('Invalid chat.event_retention state (instance=%s, floor=%s)', v_ret_id, v_ret_floor);
  END IF;

  SELECT singleton, legacy_receipt_count
    INTO STRICT v_singleton, v_legacy_cnt
    FROM chat.operation_claim_completeness_cutover;
  ASSERT v_singleton IS TRUE AND v_legacy_cnt = 0,
    'Invalid chat.operation_claim_completeness_cutover state';

  SELECT singleton, pending_bytes, retained_bytes
    INTO STRICT v_singleton, v_pending, v_retained
    FROM chat.direct_request_budget;
  ASSERT v_singleton IS TRUE AND v_pending = 0 AND v_retained = 0,
    format('Invalid chat.direct_request_budget state (pending=%s, retained=%s)', v_pending, v_retained);

  -- 4. All 94 semantic chat.* tables and 6 labyrinth.* tables must be empty
  FOR v_rec IN
    SELECT n.nspname AS schemaname, c.relname AS tablename
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p')
       AND NOT c.relispartition
       AND (
         (n.nspname = 'chat' AND c.relname <> ALL (v_kept_chat))
         OR n.nspname = 'labyrinth'
       )
     ORDER BY 1, 2
  LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', v_rec.schemaname, v_rec.tablename) INTO v_cnt;
    ASSERT v_cnt = 0,
      format('Semantic table %s.%s is non-empty (%s row(s))', v_rec.schemaname, v_rec.tablename, v_cnt);
  END LOOP;

  -- 5. Sequences reset
  FOR v_rec IN
    SELECT schemaname, sequencename
      FROM pg_sequences
     WHERE schemaname IN ('chat', 'labyrinth')
     ORDER BY 1, 2
  LOOP
    EXECUTE format('SELECT last_value, is_called FROM %I.%I', v_rec.schemaname, v_rec.sequencename)
      INTO v_seq_last, v_seq_called;
    ASSERT v_seq_last = 1 AND v_seq_called IS FALSE,
      format('Sequence %s.%s not reset (last_value=%s, is_called=%s)',
             v_rec.schemaname, v_rec.sequencename, v_seq_last, v_seq_called);
  END LOOP;

  -- 6. Zero lowercase UUIDv4 rows in public transport tables
  SELECT count(*) INTO v_cnt FROM public.federation_outbox WHERE conversation_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.federation_outbox has %s UUIDv4 row(s)', v_cnt);
  SELECT count(*) INTO v_cnt FROM public.outbound_queue WHERE convo_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.outbound_queue has %s UUIDv4 row(s)', v_cnt);
  SELECT count(*) INTO v_cnt FROM public.federation_sync_state WHERE convo_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.federation_sync_state has %s UUIDv4 row(s)', v_cnt);
END
$assert_pq0010_post_cutover$;

SELECT 'pq0010_post_cutover_gate' AS status, 'PASS' AS result;

ROLLBACK;
