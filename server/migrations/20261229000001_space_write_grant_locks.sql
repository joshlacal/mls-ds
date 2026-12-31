-- Extend Space grant withdrawal locking to cover managed-member write grants
-- (`can_write`) so write-only revocations and deletions acquire the conversation's
-- exclusive advisory grant lock before commit and serialize with in-transaction
-- SpaceHost writes (`notify_repo_update` and `put_record`).

CREATE OR REPLACE FUNCTION chat.lock_deleted_managed_grants() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    convo uuid;
BEGIN
    FOR convo IN SELECT DISTINCT s.conversation_id
        FROM removed_grants r JOIN chat.conversation_spaces s USING (space_uri)
        WHERE r.can_read OR r.can_write ORDER BY s.conversation_id
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(chat.space_grant_lock_key(convo));
    END LOOP;
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION chat.withdraw_lost_space_grants() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    reader text;
    convo uuid;
    affected_space text;
BEGIN
    IF TG_TABLE_NAME = 'participants' THEN
        IF NOT OLD.current_membership OR OLD.status <> 'active' THEN RETURN NULL; END IF;
        reader := OLD.user_did;
        convo := OLD.conversation_id;
    ELSE
        IF NOT OLD.can_read AND NOT OLD.can_write THEN RETURN NULL; END IF;
        reader := OLD.member_did;
        affected_space := OLD.space_uri;
        SELECT conversation_id INTO convo FROM chat.conversation_spaces WHERE space_uri = affected_space;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(chat.space_grant_lock_key(convo));
    -- Keep revoked_at for the existing post-commit notification machinery.
    -- Recording withdrawal here also prevents an old grant reviving on rejoin.
    UPDATE chat.space_credential_jtis j SET grant_withdrawn = true
    FROM chat.conversation_spaces s
    WHERE s.conversation_id = convo AND (affected_space IS NULL OR s.space_uri = affected_space)
      AND j.space_uri = s.space_uri AND j.writer_did = reader
      AND NOT j.grant_withdrawn AND j.revoked_at IS NULL
      AND NOT chat.space_has_read_grant(convo, s.space_uri, reader);
    RETURN NULL;
END
$$;

DROP TRIGGER space_reader_managed_grant_withdrawn ON chat.managed_space_members;

CREATE CONSTRAINT TRIGGER space_reader_managed_grant_withdrawn
AFTER UPDATE OF can_read, can_write, space_uri, member_did OR DELETE ON chat.managed_space_members
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION chat.withdraw_lost_space_grants();
