-- 20261225000001_chat_account_deletion_records.sql
-- Gives account deletion its own records in the chat schema.
--
-- blue.catbird.chat.deleteAccountData replaces blue.catbird.partridge.deleteAccountData.
-- partridge.operations only accepts blue.catbird.partridge.* names, and both that table and
-- partridge.account_erasure_operations go away when mls-ds stops hosting Partridge. Account
-- deletion has to outlive them, so its retry records and its run-once guard live here.
--
-- This migration only adds tables and copies the existing guard rows. It rewrites nothing.

-- A retry of a completed deletion gets the stored response. Rows expire after 7 days, like
-- partridge.operations.
CREATE TABLE chat.account_deletion_receipts (
    owner_did TEXT NOT NULL,
    operation_id BYTEA NOT NULL,
    endpoint_nsid TEXT NOT NULL,
    payload_sha256 BYTEA NOT NULL,
    actor_device_id UUID NOT NULL,
    response BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (owner_did, operation_id),
    CONSTRAINT account_deletion_receipts_did_check CHECK (chat.is_bare_did(owner_did)),
    CONSTRAINT account_deletion_receipts_id_check CHECK (octet_length(operation_id) = 16),
    CONSTRAINT account_deletion_receipts_nsid_check
        CHECK (endpoint_nsid = 'blue.catbird.chat.deleteAccountData'),
    CONSTRAINT account_deletion_receipts_payload_sha256_check
        CHECK (octet_length(payload_sha256) = 32),
    CONSTRAINT account_deletion_receipts_response_check
        CHECK (octet_length(response) BETWEEN 2 AND 65536)
);

CREATE INDEX account_deletion_receipts_created_at_idx
    ON chat.account_deletion_receipts (created_at);

-- Receipts expire. An erasure that was already applied must still never run a second time, so
-- its digest stays. The digest does not reveal the account.
CREATE TABLE chat.account_erasure_claims (
    operation_digest BYTEA PRIMARY KEY,
    cutoff TIMESTAMPTZ NOT NULL,
    CONSTRAINT account_erasure_claims_digest_check CHECK (octet_length(operation_digest) = 32)
);

INSERT INTO chat.account_erasure_claims (operation_digest, cutoff)
SELECT operation_digest, cutoff
  FROM partridge.account_erasure_operations;
