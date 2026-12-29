-- Migration: Persist incremental SpaceHost quota counters, writer/inventory LtHash state,
-- and GIN index on `chat.conversation_space_records (archived_seqs)`.
-- Additive forward migration (zero DROP TABLE).

ALTER TABLE chat.conversation_spaces
    ADD COLUMN IF NOT EXISTS record_count BIGINT NOT NULL DEFAULT 0
        CONSTRAINT conversation_spaces_record_count_check
        CHECK (record_count >= 0),
    ADD COLUMN IF NOT EXISTS total_bytes BIGINT NOT NULL DEFAULT 0
        CONSTRAINT conversation_spaces_total_bytes_check
        CHECK (total_bytes >= 0),
    ADD COLUMN IF NOT EXISTS inventory_lthash_state BYTEA
        CONSTRAINT conversation_spaces_inventory_lthash_state_check
        CHECK (inventory_lthash_state IS NULL OR octet_length(inventory_lthash_state) = 2048);

ALTER TABLE chat.conversation_space_writers
    ADD COLUMN IF NOT EXISTS record_count BIGINT NOT NULL DEFAULT 0
        CONSTRAINT conversation_space_writers_record_count_check
        CHECK (record_count >= 0),
    ADD COLUMN IF NOT EXISTS total_bytes BIGINT NOT NULL DEFAULT 0
        CONSTRAINT conversation_space_writers_total_bytes_check
        CHECK (total_bytes >= 0),
    ADD COLUMN IF NOT EXISTS lt_hash_state BYTEA
        CONSTRAINT conversation_space_writers_lt_hash_state_check
        CHECK (lt_hash_state IS NULL OR octet_length(lt_hash_state) = 2048);

UPDATE chat.conversation_spaces cs
   SET record_count = agg.record_count,
       total_bytes = agg.total_bytes
  FROM (
      SELECT space_uri,
             COUNT(*)::BIGINT AS record_count,
             COALESCE(SUM(octet_length(record_cbor)), 0)::BIGINT AS total_bytes
        FROM chat.conversation_space_records
       GROUP BY space_uri
  ) agg
 WHERE cs.space_uri = agg.space_uri;

UPDATE chat.conversation_space_writers w
   SET record_count = agg.record_count,
       total_bytes = agg.total_bytes
  FROM (
      SELECT space_uri,
             writer_did,
             COUNT(*)::BIGINT AS record_count,
             COALESCE(SUM(octet_length(record_cbor)), 0)::BIGINT AS total_bytes
        FROM chat.conversation_space_records
       GROUP BY space_uri, writer_did
  ) agg
 WHERE w.space_uri = agg.space_uri
   AND w.writer_did = agg.writer_did;

CREATE INDEX IF NOT EXISTS conversation_space_records_archived_seqs_gin_idx
    ON chat.conversation_space_records USING GIN (archived_seqs);
