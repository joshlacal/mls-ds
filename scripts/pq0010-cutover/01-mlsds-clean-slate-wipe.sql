-- =============================================================================
-- 01-mlsds-clean-slate-wipe.sql
--
-- Transactional Clean-Slate MLS & Labyrinth database wipe for OpenMLS 0.10 / 0x0010
-- cutover on catbird_mls.
--
-- Preserves:
--   * public._sqlx_migrations & all non-Clean-Chat public.* rows (ds_endpoints,
--     did_ds_mappings, auth_jti_nonce, federation_peers, etc.)
--   * chat.protocol_instances, chat.event_retention,
--     chat.operation_claim_completeness_cutover, chat.direct_request_budget (row kept,
--     pending_bytes & retained_bytes zeroed per Audit Gap 1)
--   * chat.direct_request_receipt_keys (server receipt public key, immutable trigger)
--   * chat.service_auth_admissions (JTI replay guard)
--   * moderation.account_labels
--
-- Clears (ONLY when -v pq0010_commit=1):
--   * All 94 semantic chat.* tables & all 6 labyrinth.* tables (RESTART IDENTITY)
--   * Standalone sequence chat.relationship_projection_revision_seq (Audit Gap 2)
--   * chat.direct_request_budget pending_bytes / retained_bytes -> 0 (Audit Gap 1)
--   * Lowercase UUIDv4 Clean Chat rows in public.{federation_outbox,outbound_queue,
--     federation_sync_state} (Audit Gap 3)
--
-- SAFETY DEFAULT: Defaults to pq0010_commit=0 (READ ONLY preflight
-- check + ROLLBACK — NEVER acquires ACCESS EXCLUSIVE TRUNCATE locks on live chat!).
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
\if :{?allow_unbootstrapped}
\else
\set allow_unbootstrapped 0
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
SELECT set_config('pq0010.allow_unbootstrapped', :'allow_unbootstrapped', true);

DO $pq0010_mls_pre_guards$
DECLARE
  v_expected_db TEXT := current_setting('pq0010.expected_db');
  v_allow_unbootstrapped BOOLEAN := current_setting('pq0010.allow_unbootstrapped') IN ('1', 'true', 'on', 'yes');
  v_retention_rows BIGINT;
  v_retained_floor BIGINT;
  v_updated_at TIMESTAMPTZ;
  v_chat_tables BIGINT;
  v_lab_tables BIGINT;
  v_legacy_receipt_count BIGINT;
BEGIN
  ASSERT current_database() = v_expected_db,
    format('Refusing to run 01-mlsds-clean-slate-wipe.sql on database %I (expected %I)', current_database(), v_expected_db);
  ASSERT to_regnamespace('chat') IS NOT NULL AND to_regnamespace('labyrinth') IS NOT NULL,
    'Expected chat and labyrinth schemas in catbird_mls';
  ASSERT to_regclass('public.push_accounts') IS NULL
     AND to_regclass('public.user_devices') IS NULL
     AND to_regclass('public.push_gateway_keys') IS NULL
     AND to_regclass('public.oauth_sessions') IS NULL
     AND to_regclass('public.circles') IS NULL,
    'CRITICAL GUARD: Refusing to run mls-ds wipe because session/push/circle tables exist in target database';

  SELECT count(*) INTO v_chat_tables
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'chat' AND c.relkind IN ('r', 'p') AND NOT c.relispartition;
  ASSERT v_chat_tables = 100,
    format('Expected 100 chat tables in catbird_mls, found %s', v_chat_tables);

  SELECT count(*) INTO v_lab_tables
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'labyrinth' AND c.relkind IN ('r', 'p') AND NOT c.relispartition;
  ASSERT v_lab_tables = 6,
    format('Expected 6 labyrinth tables in catbird_mls, found %s', v_lab_tables);

  ASSERT to_regclass('chat.relationship_projection_revision_seq') IS NOT NULL,
    'Expected standalone sequence chat.relationship_projection_revision_seq';

  -- Activation records this count permanently; wiping request rows cannot change it.
  SELECT legacy_receipt_count INTO STRICT v_legacy_receipt_count
    FROM chat.operation_claim_completeness_cutover WHERE singleton IS TRUE;
  IF v_legacy_receipt_count IS DISTINCT FROM 0 THEN
    RAISE EXCEPTION 'Pre-check failed: operation-claim activation preserved % legacy receipt-only rows',
      v_legacy_receipt_count;
  END IF;

  -- Audit Gap 2 pre-check: chat.event_retention has monotonic + immutability triggers;
  -- assert_clean_chat_empty.sql requires retained_floor = 0.
  SELECT count(*) INTO v_retention_rows FROM chat.event_retention;
  IF v_retention_rows = 0 THEN
    IF NOT v_allow_unbootstrapped THEN
      RAISE EXCEPTION 'Pre-check failed: chat.event_retention has 0 rows (set -v allow_unbootstrapped=1 only on unbootstrapped test schemas)';
    END IF;
  ELSIF v_retention_rows = 1 THEN
    SELECT retained_floor, updated_at
      INTO STRICT v_retained_floor, v_updated_at
      FROM chat.event_retention;
    IF v_retained_floor IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION
        'Pre-check failed: chat.event_retention.retained_floor = % (updated_at = %). Monotonic trigger forbids lowering retained_floor; handle retention deliberately before cutover.',
        v_retained_floor, v_updated_at;
    END IF;
  ELSE
    RAISE EXCEPTION 'Pre-check failed: chat.event_retention has % rows (expected singleton)', v_retention_rows;
  END IF;
END
$pq0010_mls_pre_guards$;

\if :pq0010_commit
CREATE TEMP TABLE _pq0010_mls_kept_pre (
  bucket TEXT PRIMARY KEY,
  row_count BIGINT NOT NULL
) ON COMMIT DROP;

DO $pq0010_mls_snapshot$
DECLARE
  v_uuid_pattern CONSTANT TEXT := '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
  v_tbl RECORD;
  v_cnt BIGINT;
BEGIN
  -- Snapshot kept tables so post-wipe assertions prove 0 rows lost in kept tables.
  FOR v_tbl IN
    SELECT schemaname, tablename
      FROM pg_tables
     WHERE (schemaname = 'chat' AND tablename IN (
              'protocol_instances',
              'event_retention',
              'operation_claim_completeness_cutover',
              'direct_request_budget',
              'direct_request_receipt_keys',
              'service_auth_admissions'
            ))
        OR (schemaname = 'moderation' AND tablename = 'account_labels')
        OR (schemaname = 'public' AND tablename NOT IN (
              'federation_outbox',
              'outbound_queue',
              'federation_sync_state'
            ) AND tablename NOT LIKE 'outbound_queue_%')
     ORDER BY schemaname, tablename
  LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I', v_tbl.schemaname, v_tbl.tablename) INTO v_cnt;
    INSERT INTO _pq0010_mls_kept_pre (bucket, row_count)
    VALUES (format('%s.%s', v_tbl.schemaname, v_tbl.tablename), v_cnt);
  END LOOP;

  -- Snapshot non-UUIDv4 rows in public federation transport tables.
  SELECT count(*) INTO v_cnt FROM public.federation_outbox WHERE conversation_id !~ v_uuid_pattern;
  INSERT INTO _pq0010_mls_kept_pre VALUES ('public.federation_outbox_non_uuidv4', v_cnt);

  SELECT count(*) INTO v_cnt FROM public.outbound_queue WHERE convo_id !~ v_uuid_pattern;
  INSERT INTO _pq0010_mls_kept_pre VALUES ('public.outbound_queue_non_uuidv4', v_cnt);

  SELECT count(*) INTO v_cnt FROM public.federation_sync_state WHERE convo_id !~ v_uuid_pattern;
  INSERT INTO _pq0010_mls_kept_pre VALUES ('public.federation_sync_state_non_uuidv4', v_cnt);
END
$pq0010_mls_snapshot$;

-- Audit Gap 2: TRUNCATE ... RESTART IDENTITY resets owned sequences
-- (chat.events_event_position_seq and labyrinth.recovery_share_events_id_seq).
TRUNCATE
  chat.account_deletion_operations,
  chat.application_intervals,
  chat.application_schedule_terminal_proofs,
  chat.application_send_order,
  chat.conversation_close_terminal_entries,
  chat.conversation_space_records,
  chat.conversation_space_subscribers,
  chat.conversation_space_syncers,
  chat.conversation_space_writers,
  chat.conversation_spaces,
  chat.conversations,
  chat.device_approvals,
  chat.device_entry_acks,
  chat.device_inventory_items,
  chat.device_inventory_sessions,
  chat.device_keys,
  chat.device_promotion_audit,
  chat.device_revocations,
  chat.devices,
  chat.direct_request_acceptance_claims,
  chat.direct_request_attempts,
  chat.direct_request_capabilities,
  chat.direct_request_decision_slots,
  chat.direct_request_device_deliveries,
  chat.direct_request_expiry_receipts,
  chat.direct_request_grants,
  chat.direct_request_key_publications,
  chat.direct_request_lifecycle,
  chat.direct_request_lifecycle_reserves,
  chat.direct_request_outbound_routes,
  chat.direct_request_pending_releases,
  chat.direct_request_publications,
  chat.direct_request_push_event_recipients,
  chat.direct_request_push_events,
  chat.direct_request_remote_leases,
  chat.direct_request_reservation_intents,
  chat.direct_request_reserved_remote_packages,
  chat.direct_request_retained_charges,
  chat.direct_request_retained_releases,
  chat.direct_request_retired_packages,
  chat.direct_request_selected_devices,
  chat.direct_request_transport_entries,
  chat.direct_request_transport_inbox,
  chat.direct_request_transport_wakes,
  chat.direct_request_welcome_outcomes,
  chat.direct_request_welcome_slots,
  chat.dpop_replays,
  chat.entries,
  chat.entry_recipients,
  chat.event_cursor_receipts,
  chat.event_recipients,
  chat.events,
  chat.federated_key_package_reservations,
  chat.federation_delivery_receipts,
  chat.generation_states,
  chat.generations,
  chat.group_key_package_exports,
  chat.group_transport_entry_recipients,
  chat.idempotency_records,
  chat.inventory_conversation_items,
  chat.inventory_page_receipts,
  chat.inventory_recovery_items,
  chat.inventory_sessions,
  chat.inventory_welcome_items,
  chat.key_package_reservations,
  chat.key_packages,
  chat.leaf_recovery_requests,
  chat.leave_requests,
  chat.managed_space_members,
  chat.member_devices,
  chat.message_sends,
  chat.metadata_snapshots,
  chat.operation_claims,
  chat.outbox,
  chat.participants,
  chat.principals,
  chat.push_gateway_bindings,
  chat.recovery_work_items,
  chat.relationship_projection_declarations,
  chat.relationship_projection_relationships,
  chat.relationship_projection_revision_allocations,
  chat.relationship_projection_snapshots,
  chat.remote_group_memberships,
  chat.remote_group_pending_welcomes,
  chat.remote_lifecycle_operation_replays,
  chat.remote_lifecycle_recovery_bindings,
  chat.reset_requests,
  chat.space_credential_jtis,
  chat.space_delegation_jtis,
  chat.subscription_tickets,
  chat.transitions,
  chat.welcome_bundles,
  chat.welcome_deliveries,
  chat.welcome_dispositions,
  labyrinth.account_erasure_operations,
  labyrinth.epoch_head_floors,
  labyrinth.epoch_heads,
  labyrinth.operations,
  labyrinth.recovery_share_events,
  labyrinth.recovery_shares
RESTART IDENTITY;

-- Audit Gap 2: Explicitly restart standalone sequence (not OWNED BY any table).
ALTER SEQUENCE chat.relationship_projection_revision_seq RESTART WITH 1;

-- Audit Gap 1: Zero singleton byte counters (live prod had retained_bytes = 11,220,620).
UPDATE chat.direct_request_budget
   SET pending_bytes = 0,
       retained_bytes = 0
 WHERE singleton = TRUE;

-- Audit Gap 3: Delete ONLY lowercase UUIDv4 Clean Chat rows in public transport tables.
DELETE FROM public.federation_outbox
 WHERE conversation_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';

DELETE FROM public.outbound_queue
 WHERE convo_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';

DELETE FROM public.federation_sync_state
 WHERE convo_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';

DO $pq0010_mls_post$
DECLARE
  v_uuid_pattern CONSTANT TEXT := '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
  v_kept_chat CONSTANT TEXT[] := ARRAY[
    'protocol_instances',
    'event_retention',
    'operation_claim_completeness_cutover',
    'direct_request_budget',
    'direct_request_receipt_keys',
    'service_auth_admissions'
  ];
  v_rec RECORD;
  v_cnt BIGINT;
  v_pre BIGINT;
  v_seq_last BIGINT;
  v_seq_called BOOLEAN;
  v_pending BIGINT;
  v_retained BIGINT;
BEGIN
  -- 1. Every non-kept table in chat and every table in labyrinth MUST have 0 rows
  --    (catches any newly added migration table that was omitted from TRUNCATE).
  FOR v_rec IN
    SELECT n.nspname AS schemaname, c.relname AS tablename
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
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
      format('Post-wipe assertion failed: %s.%s still has %s row(s)', v_rec.schemaname, v_rec.tablename, v_cnt);
  END LOOP;

  -- 2. Every sequence in chat and labyrinth MUST be restarted (last_value = 1, is_called = FALSE).
  FOR v_rec IN
    SELECT schemaname, sequencename
      FROM pg_sequences
     WHERE schemaname IN ('chat', 'labyrinth')
     ORDER BY 1, 2
  LOOP
    EXECUTE format('SELECT last_value, is_called FROM %I.%I', v_rec.schemaname, v_rec.sequencename)
      INTO v_seq_last, v_seq_called;
    ASSERT v_seq_last = 1 AND v_seq_called IS FALSE,
      format('Sequence %s.%s was not reset cleanly (last_value=%s, is_called=%s)',
             v_rec.schemaname, v_rec.sequencename, v_seq_last, v_seq_called);
  END LOOP;

  -- 3. Budget counters MUST be 0 when singleton row exists.
  SELECT count(*) INTO v_cnt FROM chat.direct_request_budget;
  IF v_cnt > 0 THEN
    SELECT pending_bytes, retained_bytes
      INTO STRICT v_pending, v_retained
      FROM chat.direct_request_budget
     WHERE singleton = TRUE;
    ASSERT v_pending = 0 AND v_retained = 0,
      format('direct_request_budget not zeroed (pending=%s, retained=%s)', v_pending, v_retained);
  END IF;

  -- 4. Zero lowercase UUIDv4 rows in public transport tables.
  SELECT count(*) INTO v_cnt FROM public.federation_outbox WHERE conversation_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.federation_outbox still has %s UUIDv4 row(s)', v_cnt);
  SELECT count(*) INTO v_cnt FROM public.outbound_queue WHERE convo_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.outbound_queue still has %s UUIDv4 row(s)', v_cnt);
  SELECT count(*) INTO v_cnt FROM public.federation_sync_state WHERE convo_id ~ v_uuid_pattern;
  ASSERT v_cnt = 0, format('public.federation_sync_state still has %s UUIDv4 row(s)', v_cnt);

  -- 5. All kept tables & non-UUIDv4 transport rows MUST match their exact pre-wipe counts.
  FOR v_rec IN SELECT bucket, row_count FROM _pq0010_mls_kept_pre ORDER BY bucket LOOP
    IF v_rec.bucket = 'public.federation_outbox_non_uuidv4' THEN
      SELECT count(*) INTO v_cnt FROM public.federation_outbox WHERE conversation_id !~ v_uuid_pattern;
    ELSIF v_rec.bucket = 'public.outbound_queue_non_uuidv4' THEN
      SELECT count(*) INTO v_cnt FROM public.outbound_queue WHERE convo_id !~ v_uuid_pattern;
    ELSIF v_rec.bucket = 'public.federation_sync_state_non_uuidv4' THEN
      SELECT count(*) INTO v_cnt FROM public.federation_sync_state WHERE convo_id !~ v_uuid_pattern;
    ELSE
      EXECUTE format('SELECT count(*) FROM %s',
        format('%I.%I', split_part(v_rec.bucket, '.', 1), split_part(v_rec.bucket, '.', 2))
      ) INTO v_cnt;
    END IF;
    v_pre := v_rec.row_count;
    ASSERT v_cnt = v_pre,
      format('Kept bucket %s changed during wipe: pre=%s, post=%s', v_rec.bucket, v_pre, v_cnt);
  END LOOP;
END
$pq0010_mls_post$;

SELECT 'chat.devices' AS check_name, count(*) AS val FROM chat.devices
UNION ALL SELECT 'chat.conversations', count(*) FROM chat.conversations
UNION ALL SELECT 'chat.key_packages', count(*) FROM chat.key_packages
UNION ALL SELECT 'labyrinth.epoch_heads', count(*) FROM labyrinth.epoch_heads
UNION ALL SELECT 'chat.protocol_instances', count(*) FROM chat.protocol_instances
UNION ALL SELECT 'chat.direct_request_receipt_keys_kept', count(*) FROM chat.direct_request_receipt_keys
UNION ALL SELECT 'chat.service_auth_admissions_kept', count(*) FROM chat.service_auth_admissions
UNION ALL SELECT 'chat.direct_request_budget_pending_bytes', COALESCE((SELECT pending_bytes FROM chat.direct_request_budget WHERE singleton = TRUE), 0)
UNION ALL SELECT 'chat.direct_request_budget_retained_bytes', COALESCE((SELECT retained_bytes FROM chat.direct_request_budget WHERE singleton = TRUE), 0);

COMMIT;
\else
SELECT 'dry_run_read_only_chat_devices_would_wipe' AS check_name, count(*) AS val FROM chat.devices
UNION ALL SELECT 'dry_run_read_only_chat_conversations_would_wipe', count(*) FROM chat.conversations
UNION ALL SELECT 'dry_run_read_only_chat_key_packages_would_wipe', count(*) FROM chat.key_packages
UNION ALL SELECT 'dry_run_read_only_labyrinth_epoch_heads_would_wipe', count(*) FROM labyrinth.epoch_heads
UNION ALL SELECT 'dry_run_read_only_direct_request_receipt_keys_kept', count(*) FROM chat.direct_request_receipt_keys
UNION ALL SELECT 'dry_run_read_only_service_auth_admissions_kept', count(*) FROM chat.service_auth_admissions
UNION ALL SELECT 'dry_run_read_only_budget_retained_bytes_would_zero', COALESCE((SELECT retained_bytes FROM chat.direct_request_budget WHERE singleton = TRUE), 0);

ROLLBACK;
\endif
