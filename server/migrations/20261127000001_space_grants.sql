-- A callback inherits the issuing reader's grant. Legacy registrations have no
-- attributable reader; leave them dormant until a verified reader renews.
ALTER TABLE chat.space_credential_jtis
    ADD COLUMN grant_withdrawn boolean NOT NULL DEFAULT false;

ALTER TABLE chat.conversation_space_subscribers
    ADD COLUMN grantee_did text,
    ADD COLUMN credential_jti text REFERENCES chat.space_credential_jtis(jti) ON DELETE CASCADE,
    DROP CONSTRAINT conversation_space_subscribers_pkey,
    ADD UNIQUE (space_uri, endpoint_url, token, grantee_did),
    ADD CHECK ((grantee_did IS NULL) = (credential_jti IS NULL));

CREATE FUNCTION chat.space_has_read_grant(target_conversation uuid, target_space text, reader text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM chat.participants
        WHERE conversation_id = target_conversation AND user_did = reader
          AND current_membership AND status = 'active'
    ) OR EXISTS (
        SELECT 1 FROM chat.managed_space_members
        WHERE space_uri = target_space AND member_did = reader AND can_read
    )
$$;

-- One lock per conversation avoids conflicting lock orders across different
-- readers in a membership batch. Ordinary issuance takes the shared mode.
CREATE FUNCTION chat.space_grant_lock_key(target_conversation uuid)
RETURNS bigint LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT pg_catalog.hashtextextended('chat.space.read:' || target_conversation::text, 0)
$$;

-- Account erasure deletes a reader's managed grants across multiple conversations
-- in one statement. Prelock those rooms in canonical order before deferred
-- withdrawal checks. Separate accounts may share several rooms.
CREATE FUNCTION chat.lock_deleted_managed_grants() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    convo uuid;
BEGIN
    FOR convo IN SELECT DISTINCT s.conversation_id
        FROM removed_grants r JOIN chat.conversation_spaces s USING (space_uri)
        WHERE r.can_read ORDER BY s.conversation_id
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(chat.space_grant_lock_key(convo));
    END LOOP;
    RETURN NULL;
END
$$;

CREATE TRIGGER space_managed_grant_delete_order
AFTER DELETE ON chat.managed_space_members
REFERENCING OLD TABLE AS removed_grants
FOR EACH STATEMENT EXECUTE FUNCTION chat.lock_deleted_managed_grants();

-- Run at transaction end so replacing a participant period or substituting a
-- managed grant within one transaction preserves uninterrupted access. The
-- final effective grant removal and credential issuance take the same lock.
CREATE FUNCTION chat.withdraw_lost_space_grants() RETURNS trigger LANGUAGE plpgsql AS $$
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
        IF NOT OLD.can_read THEN RETURN NULL; END IF;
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

CREATE CONSTRAINT TRIGGER space_reader_participant_withdrawn
AFTER UPDATE OF current_membership, status, conversation_id, user_did OR DELETE ON chat.participants
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION chat.withdraw_lost_space_grants();

CREATE CONSTRAINT TRIGGER space_reader_managed_grant_withdrawn
AFTER UPDATE OF can_read, space_uri, member_did OR DELETE ON chat.managed_space_members
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION chat.withdraw_lost_space_grants();

-- Old credentials have a verifiable grantee even when a callback does not.
UPDATE chat.space_credential_jtis j SET grant_withdrawn = true
FROM chat.conversation_spaces s
WHERE j.space_uri = s.space_uri AND j.revoked_at IS NULL
  AND NOT chat.space_has_read_grant(s.conversation_id, s.space_uri, j.writer_did);

CREATE VIEW chat.authorized_space_subscribers AS
SELECT sub.space_uri, sub.endpoint_url, sub.token, sub.grantee_did,
       LEAST(sub.expires_at, j.expires_at) AS expires_at
FROM chat.conversation_space_subscribers sub
JOIN chat.conversation_spaces s USING (space_uri)
JOIN chat.space_credential_jtis j
  ON j.jti = sub.credential_jti AND j.space_uri = sub.space_uri AND j.writer_did = sub.grantee_did
WHERE sub.confirmed AND NOT j.grant_withdrawn AND j.revoked_at IS NULL
  AND chat.space_has_read_grant(s.conversation_id, s.space_uri, sub.grantee_did);
