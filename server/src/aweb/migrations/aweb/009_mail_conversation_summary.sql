-- Add participant-scoped mail activity and unread state. The native backfill
-- initializes existing rows in batches before readiness.
-- ALTER TABLE takes ACCESS EXCLUSIVE; the participant index scans the table.
ALTER TABLE {{tables.messages}} ADD COLUMN own_send boolean;

ALTER TABLE {{tables.conversation_participants}}
    ADD COLUMN last_message_at timestamptz,
    ADD COLUMN last_message_id uuid,
    ADD COLUMN unread_count integer NOT NULL DEFAULT 0 CHECK (unread_count >= 0);

CREATE INDEX idx_conversation_participants_mail_activity
    ON {{tables.conversation_participants}} (did, last_message_at DESC, conversation_id DESC)
    WHERE last_message_at IS NOT NULL;

CREATE TABLE {{tables.mail_unread_totals}} (
    did text PRIMARY KEY,
    unread_count integer NOT NULL DEFAULT 0 CHECK (unread_count >= 0)
);

-- Legacy mail has no participant row to mark the completion of its initial
-- count. The total row is the serialization point for that recipient.
ALTER TABLE {{tables.mail_unread_totals}}
    ADD COLUMN legacy_ready boolean NOT NULL DEFAULT false;

CREATE TABLE {{tables.mail_summary_backfill}} (
    singleton boolean PRIMARY KEY CHECK (singleton),
    message_after uuid,
    conversation_after uuid,
    legacy_after text,
    phase text NOT NULL DEFAULT 'own_sends'
        CHECK (phase IN ('own_sends', 'conversations', 'legacy', 'done'))
);
INSERT INTO {{tables.mail_summary_backfill}} (singleton) VALUES (true);

-- Old writers and rows without the recorded fact can use exact stored
-- agent IDs or the recipient's stored thread key. An alias or an unrelated
-- live member key cannot establish historical authorship.
CREATE FUNCTION {{tables.mail_summary_own_send}}(
    thread uuid, sender text, recipient text, sender_agent uuid, recipient_agent uuid
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN sender_agent IS NOT NULL AND recipient_agent IS NOT NULL
            THEN sender_agent = recipient_agent
        ELSE COALESCE(sender = recipient, false) OR EXISTS (
            SELECT 1 FROM {{tables.conversation_participants}} cp
            WHERE cp.conversation_id = thread AND cp.did = recipient
              AND NULLIF(cp.current_did_key, '') = sender
        )
    END
$$;

CREATE FUNCTION {{tables.mail_summary_classify_insert}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.own_send IS NULL THEN
        NEW.own_send := {{tables.mail_summary_own_send}}(
            NEW.conversation_id, NEW.from_did, NEW.to_did, NEW.from_agent_id, NEW.to_agent_id
        );
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_messages_classify_own_send
BEFORE INSERT ON {{tables.messages}} FOR EACH ROW
EXECUTE FUNCTION {{tables.mail_summary_classify_insert}}();

-- Match messaging/mail_attribution.py: the live key and recorded predecessor
-- evidence belong only to this exact participant in this conversation.
CREATE FUNCTION {{tables.mail_summary_identity_ids}}(
    thread uuid, participant text, current_key text
) RETURNS text[] LANGUAGE sql STABLE AS $$
    SELECT ARRAY(
        SELECT participant
        UNION ALL SELECT NULLIF(current_key, '') WHERE NULLIF(current_key, '') IS NOT NULL
        UNION ALL
        SELECT evidence.identifier
        FROM {{tables.conversation_participant_successions}} history
        JOIN {{tables.local_human_successions}} succession USING (predecessor_did)
        CROSS JOIN LATERAL (
            VALUES (succession.predecessor_did), (succession.predecessor_did_key)
        ) evidence(identifier)
        WHERE history.conversation_id = thread
          AND succession.successor_did = participant
          AND evidence.identifier IS NOT NULL
    )
$$;

CREATE FUNCTION {{tables.mail_summary_add_total}}(target text, delta integer)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF delta <> 0 THEN
        INSERT INTO {{tables.mail_unread_totals}} (did)
        VALUES (target) ON CONFLICT DO NOTHING;
        UPDATE {{tables.mail_unread_totals}}
        SET unread_count = unread_count + delta
        WHERE did = target;
    END IF;
END
$$;

-- Called for the initial backfill or when participant evidence changes. On
-- ordinary writes the message trigger applies only the new row's delta.
CREATE FUNCTION {{tables.mail_summary_refresh_participant}}(thread uuid, participant uuid)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    own record;
    latest record;
    identity_ids text[];
    current_unread integer;
BEGIN
    SELECT cp.* INTO own
    FROM {{tables.conversation_participants}} cp
    JOIN {{tables.conversations}} c USING (conversation_id)
    WHERE cp.conversation_id = thread AND cp.participant_id = participant
      AND c.conversation_type = 'mail'
    FOR NO KEY UPDATE OF cp;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT m.message_id, m.created_at INTO latest
    FROM {{tables.messages}} m
    WHERE m.conversation_id = own.conversation_id
    ORDER BY m.created_at DESC, m.message_id DESC LIMIT 1;
    IF latest.message_id IS NULL AND own.last_message_id IS NULL THEN
        RETURN;
    END IF;
    identity_ids := {{tables.mail_summary_identity_ids}}(
        own.conversation_id, own.did, own.current_did_key
    );
    SELECT COUNT(*)::integer INTO current_unread
    FROM {{tables.messages}} m
    WHERE m.conversation_id = own.conversation_id AND m.read_at IS NULL
      AND m.thread_state_notice IS NOT TRUE AND m.own_send IS NOT TRUE
      AND m.to_did = ANY(identity_ids) AND m.from_did <> ALL(identity_ids);
    UPDATE {{tables.conversation_participants}}
    SET last_message_at = latest.created_at, last_message_id = latest.message_id,
        unread_count = current_unread
    WHERE conversation_id = thread AND participant_id = participant;
    PERFORM {{tables.mail_summary_add_total}}(own.did, current_unread - own.unread_count);
END
$$;

-- Return true when this transaction included the entire legacy backlog,
-- including any change that just fired its trigger.
CREATE FUNCTION {{tables.mail_summary_initialize_legacy}}(target text)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    ready boolean;
    count_at_initialize integer;
BEGIN
    INSERT INTO {{tables.mail_unread_totals}} (did)
    VALUES (target) ON CONFLICT DO NOTHING;
    SELECT legacy_ready INTO ready
    FROM {{tables.mail_unread_totals}} WHERE did = target FOR UPDATE;
    IF ready THEN
        RETURN false;
    END IF;
    SELECT COUNT(*)::integer INTO count_at_initialize
    FROM {{tables.messages}} m
    WHERE m.conversation_id IS NULL AND m.to_did = target AND m.from_did <> target
      AND m.read_at IS NULL AND m.thread_state_notice IS NOT TRUE AND m.own_send IS NOT TRUE;
    UPDATE {{tables.mail_unread_totals}}
    SET legacy_ready = true, unread_count = unread_count + count_at_initialize
    WHERE did = target;
    RETURN true;
END
$$;

-- A statement may change several rows. On first initialization the rebuilt
-- count already includes every change in that statement.
CREATE FUNCTION {{tables.mail_summary_on_messages}}() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    transitions text;
    change record;
    locked_thread uuid;
    initialized_legacy text;
    refreshed uuid[] := '{}';
    own record;
    identity_ids text[];
    delta integer;
BEGIN
    IF TG_OP = 'INSERT' THEN
        transitions := '
            SELECT message_id, conversation_id, created_at, to_did, from_did,
                   false AS old_unread,
                   read_at IS NULL AND thread_state_notice IS NOT TRUE
                       AND own_send IS NOT TRUE AS new_unread
            FROM new_mail_rows';
    ELSIF TG_OP = 'DELETE' THEN
        transitions := '
            SELECT message_id, conversation_id, created_at, to_did, from_did,
                   read_at IS NULL AND thread_state_notice IS NOT TRUE
                       AND own_send IS NOT TRUE AS old_unread,
                   false AS new_unread
            FROM old_mail_rows';
    ELSE
        transitions := '
            SELECT n.message_id, n.conversation_id, n.created_at, n.to_did, n.from_did,
                   o.read_at IS NULL AND o.thread_state_notice IS NOT TRUE
                       AND o.own_send IS NOT TRUE AND o.conversation_id IS NOT DISTINCT FROM n.conversation_id AS old_unread,
                   n.read_at IS NULL AND n.thread_state_notice IS NOT TRUE
                       AND n.own_send IS NOT TRUE AS new_unread
            FROM old_mail_rows o JOIN new_mail_rows n USING (message_id)
            WHERE (n.read_at, n.thread_state_notice, n.own_send, n.conversation_id)
                  IS DISTINCT FROM (o.read_at, o.thread_state_notice, o.own_send, o.conversation_id)';
    END IF;

    FOR change IN EXECUTE transitions ||
        ' ORDER BY conversation_id NULLS FIRST, to_did, created_at, message_id'
    LOOP
        IF change.conversation_id IS NULL THEN
            IF change.to_did IS NOT NULL AND change.from_did <> change.to_did
               AND change.new_unread <> change.old_unread
               AND initialized_legacy IS DISTINCT FROM change.to_did THEN
                IF {{tables.mail_summary_initialize_legacy}}(change.to_did) THEN
                    initialized_legacy := change.to_did;
                ELSE
                    PERFORM {{tables.mail_summary_add_total}}(
                        change.to_did, change.new_unread::int - change.old_unread::int
                    );
                END IF;
            END IF;
            CONTINUE;
        END IF;

        IF locked_thread IS DISTINCT FROM change.conversation_id THEN
            -- Compatible with the message foreign key's KEY SHARE lock.
            -- Serialize with backfill before acquiring participant rows.
            PERFORM 1 FROM {{tables.conversations}}
            WHERE conversation_id = change.conversation_id AND conversation_type = 'mail'
            FOR NO KEY UPDATE;
            IF NOT FOUND THEN
                CONTINUE;
            END IF;
            locked_thread := change.conversation_id;
            refreshed := '{}';
        END IF;
        FOR own IN
            SELECT cp.* FROM {{tables.conversation_participants}} cp
            WHERE cp.conversation_id = locked_thread ORDER BY cp.participant_id
            FOR NO KEY UPDATE
        LOOP
            IF own.participant_id = ANY(refreshed) THEN
                CONTINUE;
            END IF;
            IF own.last_message_id IS NULL OR TG_OP = 'DELETE' THEN
                PERFORM {{tables.mail_summary_refresh_participant}}(locked_thread, own.participant_id);
                refreshed := array_append(refreshed, own.participant_id);
                CONTINUE;
            END IF;
            delta := 0;
            IF change.new_unread <> change.old_unread THEN
                identity_ids := {{tables.mail_summary_identity_ids}}(
                    locked_thread, own.did, own.current_did_key
                );
                IF change.to_did = ANY(identity_ids) AND change.from_did <> ALL(identity_ids) THEN
                    delta := change.new_unread::int - change.old_unread::int;
                END IF;
            END IF;
            IF TG_OP = 'INSERT' AND
               (change.created_at, change.message_id) > (own.last_message_at, own.last_message_id) THEN
                UPDATE {{tables.conversation_participants}}
                SET last_message_at = change.created_at, last_message_id = change.message_id,
                    unread_count = unread_count + delta
                WHERE conversation_id = locked_thread AND participant_id = own.participant_id;
            ELSIF delta <> 0 THEN
                UPDATE {{tables.conversation_participants}}
                SET unread_count = unread_count + delta
                WHERE conversation_id = locked_thread AND participant_id = own.participant_id;
            END IF;
            PERFORM {{tables.mail_summary_add_total}}(own.did, delta);
        END LOOP;
    END LOOP;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_messages_insert_mail_summary
AFTER INSERT ON {{tables.messages}}
REFERENCING NEW TABLE AS new_mail_rows
FOR EACH STATEMENT EXECUTE FUNCTION {{tables.mail_summary_on_messages}}();

CREATE TRIGGER trg_messages_update_mail_summary
AFTER UPDATE ON {{tables.messages}}
REFERENCING OLD TABLE AS old_mail_rows NEW TABLE AS new_mail_rows
FOR EACH STATEMENT EXECUTE FUNCTION {{tables.mail_summary_on_messages}}();

CREATE TRIGGER trg_messages_delete_mail_summary
AFTER DELETE ON {{tables.messages}}
REFERENCING OLD TABLE AS old_mail_rows
FOR EACH STATEMENT EXECUTE FUNCTION {{tables.mail_summary_on_messages}}();

-- Identity evidence may enter a thread through normal creation, federation,
-- or the native succession transaction. Drop the old contribution and
-- reattribute that thread against the resulting participant evidence.
CREATE FUNCTION {{tables.mail_summary_on_new_participants}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM {{tables.mail_summary_refresh_participant}}(p.conversation_id, p.participant_id)
    FROM new_participants p
    WHERE EXISTS (
        SELECT 1 FROM {{tables.messages}} m WHERE m.conversation_id = p.conversation_id
    )
    ORDER BY p.conversation_id, p.participant_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_participants_insert_mail_summary
AFTER INSERT ON {{tables.conversation_participants}}
REFERENCING NEW TABLE AS new_participants
FOR EACH STATEMENT EXECUTE FUNCTION {{tables.mail_summary_on_new_participants}}();

CREATE FUNCTION {{tables.mail_summary_on_participant}}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM {{tables.mail_summary_add_total}}(OLD.did, -OLD.unread_count);
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.did IS DISTINCT FROM OLD.did THEN
        PERFORM {{tables.mail_summary_add_total}}(OLD.did, -OLD.unread_count);
        UPDATE {{tables.conversation_participants}} SET unread_count = 0
        WHERE conversation_id = NEW.conversation_id AND participant_id = NEW.participant_id;
    END IF;
    PERFORM {{tables.mail_summary_refresh_participant}}(NEW.conversation_id, NEW.participant_id);
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_participants_delete_mail_summary
AFTER DELETE ON {{tables.conversation_participants}}
FOR EACH ROW EXECUTE FUNCTION {{tables.mail_summary_on_participant}}();

CREATE TRIGGER trg_participants_reattribute_mail_summary
AFTER UPDATE OF did, current_did_key ON {{tables.conversation_participants}}
FOR EACH ROW WHEN (
    NEW.did IS DISTINCT FROM OLD.did OR NEW.current_did_key IS DISTINCT FROM OLD.current_did_key
)
EXECUTE FUNCTION {{tables.mail_summary_on_participant}}();
