-- 059_chat_read_watermark.sql
-- Each chat participant keeps its read state as a watermark plus the exact
-- reads above it, so pending, the session list and mark-read cost what is
-- pending for the reader rather than its whole history (aweb-aeby).
--
-- This supersedes 011's rule that unread state must not be inferred from a
-- timestamp or ordering watermark. That rule came from a client's range mark
-- covering messages it had never been shown. 048 since numbers every message
-- under the session row's lock, so a reader that has seen number n has seen
-- every committed number up to n. A watermark that only advances across a
-- contiguous run of read incoming messages is then the exact read set,
-- stored compactly, not an inference.
--
-- Per participant row:
-- - read_through_seq: every incoming message with seq <= it is read. Above
--   it, chat_message_reads holds the exact reads. A message is read iff its
--   seq <= read_through_seq or it has an exact row.
-- - last_incoming_seq: the highest seq of a message from another participant.
--   It exceeds read_through_seq iff the reader has an unread message there,
--   because read_through_seq stops just below the first unread one.
-- - last_activity: when the session last had a message, or its creation time.
-- - wait_deadline: when the session's wait ends, each hang_on message
--   extending it by 300 s (chat.py HANG_ON_EXTENSION_SECONDS). A wait is never
--   cleared, only expires.
--
-- The ALTER TABLEs take ACCESS EXCLUSIVE. Take it on every table first, in
-- the order writers reach them (session, message, participant, receipt,
-- read), so nothing is written between the backfill and the triggers.
-- Sends, reads, history, pending and streams wait for this transaction. It
-- writes each participant row three times and each exact read once, and
-- builds three indexes: well under a second at tens of thousands of rows,
-- and in proportion beyond that.
LOCK TABLE {{tables.chat_sessions}}, {{tables.chat_messages}}, {{tables.chat_participants}},
    {{tables.chat_read_receipts}}, {{tables.chat_message_reads}}
    IN ACCESS EXCLUSIVE MODE;

ALTER TABLE {{tables.chat_participants}}
    ADD COLUMN read_through_seq BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN last_incoming_seq BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN last_activity TIMESTAMPTZ,
    ADD COLUMN wait_deadline TIMESTAMPTZ;

UPDATE {{tables.chat_participants}} participant
SET last_incoming_seq = COALESCE((
        SELECT MAX(message.seq)
        FROM {{tables.chat_messages}} message
        WHERE message.session_id = participant.session_id
          AND message.from_did <> participant.did
          AND message.from_did IS DISTINCT FROM NULLIF(participant.current_did_key, '')
    ), 0),
    last_activity = COALESCE((
        SELECT MAX(message.created_at)
        FROM {{tables.chat_messages}} message
        WHERE message.session_id = participant.session_id
    ), (
        SELECT session.created_at
        FROM {{tables.chat_sessions}} session
        WHERE session.session_id = participant.session_id
    ));

-- Just below the first incoming message the reader has not read, or the
-- session's last number when there is none.
UPDATE {{tables.chat_participants}} participant
SET read_through_seq = COALESCE((
        SELECT MIN(message.seq) - 1
        FROM {{tables.chat_messages}} message
        WHERE message.session_id = participant.session_id
          AND message.from_did <> participant.did
          AND message.from_did IS DISTINCT FROM NULLIF(participant.current_did_key, '')
          AND NOT EXISTS (
              SELECT 1 FROM {{tables.chat_message_reads}} exact
              WHERE exact.session_id = message.session_id
                AND exact.did = participant.did
                AND exact.message_id = message.message_id
          )
    ), (
        SELECT session.last_seq
        FROM {{tables.chat_sessions}} session
        WHERE session.session_id = participant.session_id
    ));

-- When the session's wait ends, as pending has always computed it: its start,
-- plus its seconds, plus 300 s for each hang_on message since it began. NULL
-- when the session has no wait.
CREATE FUNCTION aweb.chat_wait_deadline(wait_session UUID)
RETURNS TIMESTAMPTZ
LANGUAGE sql
STABLE
AS $$
    SELECT session.wait_started_at + ((
        session.wait_seconds + 300 * (
            SELECT COUNT(*)
            FROM {{tables.chat_messages}} message
            WHERE message.session_id = session.session_id
              AND message.hang_on
              AND message.created_at >= session.wait_started_at
        )
    ) * INTERVAL '1 second')
    FROM {{tables.chat_sessions}} session
    WHERE session.session_id = wait_session
      AND session.wait_started_at IS NOT NULL
      AND session.wait_seconds IS NOT NULL
$$;

UPDATE {{tables.chat_participants}} participant
SET wait_deadline = aweb.chat_wait_deadline(participant.session_id);

-- The watermark now holds every read at or below it.
DELETE FROM {{tables.chat_message_reads}} exact
USING {{tables.chat_messages}} message, {{tables.chat_participants}} participant
WHERE message.session_id = exact.session_id
  AND message.message_id = exact.message_id
  AND participant.session_id = exact.session_id
  AND participant.did = exact.did
  AND message.seq <= participant.read_through_seq;

ALTER TABLE {{tables.chat_participants}}
    ALTER COLUMN last_activity SET NOT NULL;

CREATE INDEX idx_chat_participants_unread
    ON {{tables.chat_participants}} (did)
    WHERE last_incoming_seq > read_through_seq;

CREATE INDEX idx_chat_participants_activity
    ON {{tables.chat_participants}} (did, last_activity DESC);

CREATE INDEX idx_chat_participants_wait
    ON {{tables.chat_participants}} (did, wait_deadline)
    WHERE wait_deadline IS NOT NULL;

-- A participant joining a session that has history starts with it unread, as
-- before: nothing marks it read for them.
CREATE FUNCTION aweb.init_chat_participant_read_state()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.last_incoming_seq := COALESCE((
        SELECT MAX(message.seq)
        FROM {{tables.chat_messages}} message
        WHERE message.session_id = NEW.session_id
          AND message.from_did <> NEW.did
          AND message.from_did IS DISTINCT FROM NULLIF(NEW.current_did_key, '')
    ), 0);
    NEW.last_activity := COALESCE((
        SELECT MAX(message.created_at)
        FROM {{tables.chat_messages}} message
        WHERE message.session_id = NEW.session_id
    ), (
        SELECT session.created_at
        FROM {{tables.chat_sessions}} session
        WHERE session.session_id = NEW.session_id
    ), NOW());
    NEW.wait_deadline := aweb.chat_wait_deadline(NEW.session_id);
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_chat_participants_init_read_state
    BEFORE INSERT ON {{tables.chat_participants}}
    FOR EACH ROW
    EXECUTE FUNCTION aweb.init_chat_participant_read_state();

-- Runs after 048's numbering trigger has taken the session row lock, so the
-- participant rows are always locked after the session row.
CREATE FUNCTION aweb.advance_chat_participant_state()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE {{tables.chat_participants}} participant
    SET last_activity = GREATEST(participant.last_activity, NEW.created_at),
        last_incoming_seq = CASE
            WHEN NEW.from_did <> participant.did
             AND NEW.from_did IS DISTINCT FROM NULLIF(participant.current_did_key, '')
            THEN GREATEST(participant.last_incoming_seq, NEW.seq)
            ELSE participant.last_incoming_seq
        END,
        wait_deadline = CASE
            WHEN NEW.hang_on AND participant.wait_deadline IS NOT NULL
            THEN participant.wait_deadline + INTERVAL '300 seconds'
            ELSE participant.wait_deadline
        END
    WHERE participant.session_id = NEW.session_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_chat_messages_advance_participant_state
    AFTER INSERT ON {{tables.chat_messages}}
    FOR EACH ROW
    EXECUTE FUNCTION aweb.advance_chat_participant_state();

-- A wait started or changed on the session reaches every participant. The
-- session row is locked first, then the participants, as a send locks them.
CREATE FUNCTION aweb.record_chat_wait_deadline()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE {{tables.chat_participants}}
    SET wait_deadline = aweb.chat_wait_deadline(NEW.session_id)
    WHERE session_id = NEW.session_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_chat_sessions_record_wait_deadline
    AFTER UPDATE OF wait_started_at, wait_seconds ON {{tables.chat_sessions}}
    FOR EACH ROW
    WHEN (NEW.wait_started_at IS DISTINCT FROM OLD.wait_started_at
          OR NEW.wait_seconds IS DISTINCT FROM OLD.wait_seconds)
    EXECUTE FUNCTION aweb.record_chat_wait_deadline();
