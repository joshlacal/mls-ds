-- Separate-transaction validation pass for constraints added NOT VALID in
-- 20261231000001..20261231000004. VALIDATE CONSTRAINT takes SHARE UPDATE
-- EXCLUSIVE so concurrent reads and writes are not blocked.

SET LOCAL lock_timeout = '5s';

-- From 20261231000001_channel_kind_and_moderator_role.sql
ALTER TABLE chat.conversations
    VALIDATE CONSTRAINT conversations_kind_check,
    VALIDATE CONSTRAINT conversations_kind_shape_check;

ALTER TABLE chat.participants
    VALIDATE CONSTRAINT participants_role_check;

ALTER TABLE chat.chat_invite_links
    VALIDATE CONSTRAINT chat_invite_links_uses_check;

-- From 20261231000002_channel_events.sql
ALTER TABLE chat.conversations
    VALIDATE CONSTRAINT conversations_channel_retention_days_check;

-- From 20261231000003_channel_scaling_v4.sql
ALTER TABLE chat.generation_states
    VALIDATE CONSTRAINT generation_states_leaf_count_check,
    VALIDATE CONSTRAINT generation_states_snapshot_hash_check,
    VALIDATE CONSTRAINT generation_states_tree_hash_check;

ALTER TABLE chat.welcome_bundles
    VALIDATE CONSTRAINT welcome_bundles_artifact_hash_check;

ALTER TABLE chat.welcome_deliveries
    VALIDATE CONSTRAINT welcome_deliveries_package_identity_fk;

ALTER TABLE chat.application_intervals
    VALIDATE CONSTRAINT application_intervals_id_check;

ALTER TABLE chat.dpop_replays
    VALIDATE CONSTRAINT dpop_replays_lxm_check;

-- From 20261231000004_channel_od1c_workspace_binding.sql
ALTER TABLE chat.generation_states
    VALIDATE CONSTRAINT generation_states_kind_check;

ALTER TABLE chat.transitions
    VALIDATE CONSTRAINT transitions_kind_check,
    VALIDATE CONSTRAINT transitions_actor_authority_check,
    VALIDATE CONSTRAINT transitions_kind_coordinate_shape_check;

ALTER TABLE chat.entries
    VALIDATE CONSTRAINT entries_kind_check;

ALTER TABLE chat.chat_join_requests
    VALIDATE CONSTRAINT chat_join_requests_invite_link_id_check;

ALTER TABLE chat.remote_join_requests
    VALIDATE CONSTRAINT remote_join_requests_id_check;

ALTER TABLE chat.leaf_recovery_requests
    VALIDATE CONSTRAINT leaf_recovery_requests_kind_shape_check;
