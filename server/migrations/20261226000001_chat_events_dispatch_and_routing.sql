-- 20261226000001_chat_events_dispatch_and_routing.sql
-- Adds structured conversation_id and welcome_id columns (with partial indexes)
-- to chat.events so visible_events filters by indexed UUID columns instead of
-- JSONB regex casts, and adds PostgreSQL LISTEN/NOTIFY triggers for the shared
-- per-device WebSocket dispatch coordinator.

ALTER TABLE chat.events
    ADD COLUMN conversation_id UUID,
    ADD COLUMN welcome_id UUID;

ALTER TABLE chat.events DISABLE TRIGGER events_immutable;

UPDATE chat.events
   SET conversation_id = CASE
           WHEN (convert_from(payload_bytes, 'UTF8')::jsonb->>'conversationId')
                ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
           THEN (convert_from(payload_bytes, 'UTF8')::jsonb->>'conversationId')::uuid
       END,
       welcome_id = CASE
           WHEN (convert_from(payload_bytes, 'UTF8')::jsonb->>'welcomeId')
                ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
           THEN (convert_from(payload_bytes, 'UTF8')::jsonb->>'welcomeId')::uuid
       END
 WHERE conversation_id IS NULL
   AND welcome_id IS NULL;

ALTER TABLE chat.events ENABLE TRIGGER events_immutable;

CREATE INDEX events_conversation_id_idx
    ON chat.events (conversation_id)
    WHERE conversation_id IS NOT NULL;

CREATE INDEX events_welcome_id_idx
    ON chat.events (welcome_id)
    WHERE welcome_id IS NOT NULL;

-- Fallback trigger for any direct SQL inserts that omit conversation_id /
-- welcome_id. Normal Rust writers supply the structured columns directly, so
-- the WHEN predicate skips this function on the hot path.
CREATE OR REPLACE FUNCTION chat.populate_event_routing_columns()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    payload_json jsonb;
    raw_conv text;
    raw_welcome text;
BEGIN
    BEGIN
        payload_json := pg_catalog.convert_from(NEW.payload_bytes, 'UTF8')::jsonb;
    EXCEPTION WHEN others THEN
        RETURN NEW;
    END;

    raw_conv := payload_json->>'conversationId';
    IF raw_conv IS NOT NULL
       AND raw_conv ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        NEW.conversation_id := raw_conv::uuid;
    END IF;

    raw_welcome := payload_json->>'welcomeId';
    IF raw_welcome IS NOT NULL
       AND raw_welcome ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        NEW.welcome_id := raw_welcome::uuid;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER events_populate_routing_columns
BEFORE INSERT ON chat.events
FOR EACH ROW
WHEN (NEW.conversation_id IS NULL AND NEW.welcome_id IS NULL AND NEW.event_kind <> 'watermark')
EXECUTE FUNCTION chat.populate_event_routing_columns();

-- Statement-level commit wakeup for durable event recipients.
CREATE OR REPLACE FUNCTION chat.notify_event_recipients_dispatch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    min_pos bigint;
BEGIN
    SELECT pg_catalog.min(event_position) INTO min_pos FROM new_rows;
    IF min_pos IS NOT NULL THEN
        PERFORM pg_catalog.pg_notify('chat_dispatch_events', min_pos::text);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER event_recipients_dispatch_notify
AFTER INSERT ON chat.event_recipients
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT
EXECUTE FUNCTION chat.notify_event_recipients_dispatch();

-- Device revocation / auth-generation / DPoP-binding change notification.
CREATE OR REPLACE FUNCTION chat.notify_device_dispatch_control()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM pg_catalog.pg_notify(
            'chat_dispatch_control',
            'd:' || OLD.user_did || '|' || OLD.device_id::text
        );
        RETURN OLD;
    END IF;

    IF OLD.status IS DISTINCT FROM NEW.status
       OR OLD.revoked_at IS DISTINCT FROM NEW.revoked_at
       OR OLD.auth_generation IS DISTINCT FROM NEW.auth_generation
       OR OLD.dpop_jkt IS DISTINCT FROM NEW.dpop_jkt THEN
        PERFORM pg_catalog.pg_notify(
            'chat_dispatch_control',
            'd:' || NEW.user_did || '|' || NEW.device_id::text
        );
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER devices_dispatch_control_notify
AFTER UPDATE OR DELETE ON chat.devices
FOR EACH ROW
EXECUTE FUNCTION chat.notify_device_dispatch_control();

-- Typing membership change notification when application intervals open or close.
CREATE OR REPLACE FUNCTION chat.notify_typing_membership_dispatch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.terminal_seq IS DISTINCT FROM NEW.terminal_seq THEN
        PERFORM pg_catalog.pg_notify(
            'chat_dispatch_control',
            't:' || NEW.recipient_did || '|' || NEW.recipient_device_id::text
        );
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER application_intervals_typing_dispatch_notify
AFTER INSERT OR UPDATE OF terminal_seq ON chat.application_intervals
FOR EACH ROW
EXECUTE FUNCTION chat.notify_typing_membership_dispatch();

-- Event retention floor change notification.
CREATE OR REPLACE FUNCTION chat.notify_event_retention_dispatch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM pg_catalog.pg_notify('chat_dispatch_control', 'p');
        RETURN OLD;
    END IF;
    PERFORM pg_catalog.pg_notify(
        'chat_dispatch_control',
        'r:' || COALESCE(NEW.retained_floor, 0)::text
    );
    RETURN NEW;
END;
$$;

CREATE TRIGGER event_retention_dispatch_notify
AFTER INSERT OR UPDATE OR DELETE ON chat.event_retention
FOR EACH ROW
EXECUTE FUNCTION chat.notify_event_retention_dispatch();

-- Protocol instance singleton change notification.
CREATE OR REPLACE FUNCTION chat.notify_protocol_instances_dispatch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    PERFORM pg_catalog.pg_notify('chat_dispatch_control', 'p');
    RETURN NULL;
END;
$$;

CREATE TRIGGER protocol_instances_dispatch_notify
AFTER INSERT OR UPDATE OR DELETE ON chat.protocol_instances
FOR EACH STATEMENT
EXECUTE FUNCTION chat.notify_protocol_instances_dispatch();
