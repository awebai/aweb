-- Typed thread lines (aweb-aegq.4.11.3). thread_line_key is set at storage
-- from the signed thread_line field of a quiet line (thread_lines.py): such a
-- mail does not enter unread and is not the thread's last line. Released
-- clients send no field, so no stored row has one and nothing is backfilled.
-- ALTER TABLE takes ACCESS EXCLUSIVE; the added column is metadata only.
ALTER TABLE {{tables.messages}} ADD COLUMN thread_line_key text;

-- The newest quiet line of each key whose newest line holds, per thread.
CREATE TABLE {{tables.conversation_thread_lines}} (
    conversation_id uuid NOT NULL,
    key text NOT NULL,
    message_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (conversation_id, key)
);

-- Migration 009's functions, with a quiet line out of unread and out of the
-- last line. A thread whose every mail is a quiet line keeps its newest mail
-- as its last line, so that it is still listed.
CREATE OR REPLACE FUNCTION {{tables.mail_summary_refresh_participant}}(thread uuid, participant uuid)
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
    ORDER BY m.thread_line_key IS NULL DESC, m.created_at DESC, m.message_id DESC LIMIT 1;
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
      AND m.thread_line_key IS NULL
      AND m.to_did = ANY(identity_ids) AND m.from_did <> ALL(identity_ids);
    UPDATE {{tables.conversation_participants}}
    SET last_message_at = latest.created_at, last_message_id = latest.message_id,
        unread_count = current_unread
    WHERE conversation_id = thread AND participant_id = participant;
    PERFORM {{tables.mail_summary_add_total}}(own.did, current_unread - own.unread_count);
END
$$;

CREATE OR REPLACE FUNCTION {{tables.mail_summary_on_messages}}() RETURNS trigger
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
                   thread_line_key IS NOT NULL AS quiet,
                   false AS old_unread,
                   read_at IS NULL AND thread_state_notice IS NOT TRUE
                       AND own_send IS NOT TRUE AND thread_line_key IS NULL AS new_unread
            FROM new_mail_rows';
    ELSIF TG_OP = 'DELETE' THEN
        transitions := '
            SELECT message_id, conversation_id, created_at, to_did, from_did,
                   thread_line_key IS NOT NULL AS quiet,
                   read_at IS NULL AND thread_state_notice IS NOT TRUE
                       AND own_send IS NOT TRUE AND thread_line_key IS NULL AS old_unread,
                   false AS new_unread
            FROM old_mail_rows';
    ELSE
        transitions := '
            SELECT n.message_id, n.conversation_id, n.created_at, n.to_did, n.from_did,
                   n.thread_line_key IS NOT NULL AS quiet,
                   o.read_at IS NULL AND o.thread_state_notice IS NOT TRUE
                       AND o.own_send IS NOT TRUE AND o.thread_line_key IS NULL
                       AND o.conversation_id IS NOT DISTINCT FROM n.conversation_id AS old_unread,
                   n.read_at IS NULL AND n.thread_state_notice IS NOT TRUE
                       AND n.own_send IS NOT TRUE AND n.thread_line_key IS NULL AS new_unread
            FROM old_mail_rows o JOIN new_mail_rows n USING (message_id)
            WHERE (n.read_at, n.thread_state_notice, n.own_send, n.conversation_id, n.thread_line_key)
                  IS DISTINCT FROM (o.read_at, o.thread_state_notice, o.own_send, o.conversation_id, o.thread_line_key)';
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
            IF TG_OP = 'INSERT' AND NOT change.quiet AND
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
