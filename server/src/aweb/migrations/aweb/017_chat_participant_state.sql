-- Chat state per participant per session, maintained on write (aweb-aegq.4.10).
--
-- One row per (session, participant DID) holds the participant's read
-- watermark, its unread count, the session's latest message and, while a
-- wait is running in the session, when that wait expires. Pending, the
-- session list and the unread history read a page of these rows instead of
-- counting each session's history on every read.
--
-- Triggers keep the rows exact for every writer: a participant's row is made
-- when it joins and dropped when it leaves; a message updates every
-- participant's row; marking messages read decrements the reader's count and
-- moves its watermark over the read prefix; a wait started or cleared on the
-- session sets or clears the expiry.
--
-- Unread means what it meant before: messages from anyone other than the
-- participant's DID or its current DID key that the participant has not
-- read. A message is read when its seq is at or below read_through_seq or
-- when a mark for it exists in chat_message_reads. Exact-id reads still store
-- their marks; a read up to a message moves the watermark and stores none.
--
-- Sessions that existed before this migration have no rows yet and keep
-- chat_state_version NULL until the native migrator backfills them in bounded
-- batches (aweb.migrations.chat_participant_state); readiness waits for it.
-- New sessions are created at version 1.
CREATE TABLE {{tables.chat_participant_state}} (
    session_id uuid NOT NULL
        REFERENCES {{tables.chat_sessions}} (session_id) ON DELETE CASCADE,
    did text NOT NULL,
    read_through_seq bigint NOT NULL DEFAULT 0,
    unread_count integer NOT NULL DEFAULT 0,
    last_message_at timestamp with time zone NOT NULL,
    last_message_seq bigint,
    wait_expires_at timestamp with time zone,
    PRIMARY KEY (session_id, did)
);

-- A participant's sessions by latest activity, read backwards for newest first.
CREATE INDEX idx_chat_participant_state_activity
    ON {{tables.chat_participant_state}} (did, last_message_at, session_id);
CREATE INDEX idx_chat_participant_state_unread
    ON {{tables.chat_participant_state}} (did, last_message_at, session_id)
    WHERE unread_count > 0;
CREATE INDEX idx_chat_participant_state_waiting
    ON {{tables.chat_participant_state}} (did, wait_expires_at)
    WHERE wait_expires_at IS NOT NULL;

ALTER TABLE {{tables.chat_sessions}} ADD COLUMN chat_state_version smallint;
ALTER TABLE {{tables.chat_sessions}} ALTER COLUMN chat_state_version SET DEFAULT 1;
CREATE INDEX idx_chat_sessions_unbackfilled_state
    ON {{tables.chat_sessions}} (session_id)
    WHERE chat_state_version IS NULL;

-- When the session's running wait expires: its start, its length and 300
-- seconds (HANG_ON_EXTENSION_SECONDS) for each hang-on message since it began.
CREATE FUNCTION {{tables.chat_session_wait_expiry}}(p_session_id uuid)
    RETURNS timestamp with time zone
    LANGUAGE sql STABLE
    AS $$
    SELECT s.wait_started_at + ((s.wait_seconds + 300 * (
        SELECT count(*)
        FROM {{tables.chat_messages}} m
        WHERE m.session_id = s.session_id
          AND m.hang_on
          AND m.created_at >= s.wait_started_at
    )) * INTERVAL '1 second')
    FROM {{tables.chat_sessions}} s
    WHERE s.session_id = p_session_id
      AND s.wait_started_at IS NOT NULL
      AND s.wait_seconds IS NOT NULL
$$;

-- Moves the participant's watermark over its read prefix: with nothing
-- unread, to the session's latest message; otherwise to just below the first
-- incoming message still unread.
CREATE FUNCTION {{tables.chat_participant_state_advance}}(p_session_id uuid, p_did text)
    RETURNS void
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_unread integer;
    v_through bigint;
    v_next bigint;
    v_key text;
BEGIN
    SELECT unread_count, read_through_seq INTO v_unread, v_through
    FROM {{tables.chat_participant_state}}
    WHERE session_id = p_session_id AND did = p_did
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF v_unread = 0 THEN
        SELECT max(m.seq) INTO v_next
        FROM {{tables.chat_messages}} m
        WHERE m.session_id = p_session_id;
    ELSE
        SELECT NULLIF(p.current_did_key, '') INTO v_key
        FROM {{tables.chat_participants}} p
        WHERE p.session_id = p_session_id AND p.did = p_did;
        SELECT m.seq - 1 INTO v_next
        FROM {{tables.chat_messages}} m
        WHERE m.session_id = p_session_id
          AND m.seq > v_through
          AND m.from_did <> p_did
          AND m.from_did IS DISTINCT FROM v_key
          -- Probe each message's mark by primary key: the participant may
          -- hold many marks, and only messages above the watermark matter.
          AND (
              SELECT 1 FROM {{tables.chat_message_reads}} mr
              WHERE mr.session_id = m.session_id
                AND mr.did = p_did
                AND mr.message_id = m.message_id
              LIMIT 1
          ) IS NULL
        ORDER BY m.seq
        LIMIT 1;
    END IF;
    IF v_next IS NULL OR v_next <= v_through THEN
        RETURN;
    END IF;
    UPDATE {{tables.chat_participant_state}}
    SET read_through_seq = v_next
    WHERE session_id = p_session_id AND did = p_did;
END
$$;

-- Makes the participant's row from the session's history, when it has none.
CREATE FUNCTION {{tables.chat_participant_state_init}}(p_session_id uuid, p_did text)
    RETURNS void
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_key text;
    v_unread integer;
    v_first_unread bigint;
    v_through bigint;
    v_last_at timestamp with time zone;
    v_last_seq bigint;
BEGIN
    -- A message takes the session row for its seq: holding it here means the
    -- history read below and the messages that update the row do not overlap.
    PERFORM 1 FROM {{tables.chat_sessions}}
    WHERE session_id = p_session_id
    FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT NULLIF(p.current_did_key, '') INTO v_key
    FROM {{tables.chat_participants}} p
    WHERE p.session_id = p_session_id AND p.did = p_did;
    SELECT count(*)::integer, min(m.seq) INTO v_unread, v_first_unread
    FROM {{tables.chat_messages}} m
    WHERE m.session_id = p_session_id
      AND m.from_did <> p_did
      AND m.from_did IS DISTINCT FROM v_key
      AND NOT EXISTS (
          SELECT 1 FROM {{tables.chat_message_reads}} mr
          WHERE mr.session_id = m.session_id
            AND mr.did = p_did
            AND mr.message_id = m.message_id
      );
    SELECT m.created_at, m.seq INTO v_last_at, v_last_seq
    FROM {{tables.chat_messages}} m
    WHERE m.session_id = p_session_id
    ORDER BY m.created_at DESC, m.seq DESC
    LIMIT 1;
    IF v_first_unread IS NOT NULL THEN
        v_through := v_first_unread - 1;
    ELSE
        SELECT COALESCE(max(m.seq), 0) INTO v_through
        FROM {{tables.chat_messages}} m
        WHERE m.session_id = p_session_id;
    END IF;
    INSERT INTO {{tables.chat_participant_state}} (
        session_id, did, read_through_seq, unread_count,
        last_message_at, last_message_seq, wait_expires_at
    )
    SELECT p_session_id, p_did, v_through, v_unread,
           COALESCE(v_last_at, s.created_at), v_last_seq,
           {{tables.chat_session_wait_expiry}}(p_session_id)
    FROM {{tables.chat_sessions}} s
    WHERE s.session_id = p_session_id
    ON CONFLICT (session_id, did) DO NOTHING;
END
$$;

CREATE FUNCTION {{tables.chat_participant_state_on_participant}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.did IS NOT NULL THEN
        DELETE FROM {{tables.chat_participant_state}}
        WHERE session_id = OLD.session_id AND did = OLD.did;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.did IS NOT NULL THEN
        PERFORM {{tables.chat_participant_state_init}}(NEW.session_id, NEW.did);
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION {{tables.chat_participant_state_on_message}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE {{tables.chat_participant_state}} ps
    SET unread_count = ps.unread_count + CASE WHEN own.is_own THEN 0 ELSE 1 END,
        read_through_seq = CASE
            WHEN own.is_own AND ps.unread_count = 0
                THEN GREATEST(ps.read_through_seq, NEW.seq)
            ELSE ps.read_through_seq END,
        last_message_at = CASE
            WHEN ps.last_message_seq IS NULL OR NEW.created_at >= ps.last_message_at
                THEN NEW.created_at
            ELSE ps.last_message_at END,
        last_message_seq = CASE
            WHEN ps.last_message_seq IS NULL OR NEW.created_at >= ps.last_message_at
                THEN NEW.seq
            ELSE ps.last_message_seq END,
        wait_expires_at = CASE
            WHEN NEW.hang_on AND ps.wait_expires_at IS NOT NULL
                THEN ps.wait_expires_at + INTERVAL '300 seconds'
            ELSE ps.wait_expires_at END
    FROM (
        SELECT p.did,
               (NEW.from_did = p.did
                OR NEW.from_did = NULLIF(p.current_did_key, '')) AS is_own
        FROM {{tables.chat_participants}} p
        WHERE p.session_id = NEW.session_id AND p.did IS NOT NULL
    ) own
    WHERE ps.session_id = NEW.session_id AND ps.did = own.did;
    RETURN NULL;
END
$$;

CREATE FUNCTION {{tables.chat_participant_state_on_reads_added}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_reader record;
    v_through bigint;
    v_newly_read integer;
BEGIN
    FOR v_reader IN
        SELECT DISTINCT added.session_id, added.did FROM added_reads added
    LOOP
        SELECT read_through_seq INTO v_through
        FROM {{tables.chat_participant_state}}
        WHERE session_id = v_reader.session_id AND did = v_reader.did
        FOR UPDATE;
        CONTINUE WHEN NOT FOUND;
        SELECT count(*)::integer INTO v_newly_read
        FROM added_reads added
        JOIN {{tables.chat_messages}} m
          ON m.session_id = added.session_id AND m.message_id = added.message_id
        JOIN {{tables.chat_participants}} p
          ON p.session_id = added.session_id AND p.did = added.did
        WHERE added.session_id = v_reader.session_id
          AND added.did = v_reader.did
          AND m.seq > v_through
          AND m.from_did <> p.did
          AND m.from_did IS DISTINCT FROM NULLIF(p.current_did_key, '');
        IF v_newly_read > 0 THEN
            UPDATE {{tables.chat_participant_state}}
            SET unread_count = GREATEST(0, unread_count - v_newly_read)
            WHERE session_id = v_reader.session_id AND did = v_reader.did;
        END IF;
        PERFORM {{tables.chat_participant_state_advance}}(v_reader.session_id, v_reader.did);
    END LOOP;
    RETURN NULL;
END
$$;

CREATE FUNCTION {{tables.chat_participant_state_on_reads_removed}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- A mark removed above the watermark makes its message unread again; at
    -- or below it the message stays read.
    UPDATE {{tables.chat_participant_state}} ps
    SET unread_count = ps.unread_count + unmarked.n
    FROM (
        SELECT removed.session_id, removed.did, count(*)::integer AS n
        FROM removed_reads removed
        JOIN {{tables.chat_participant_state}} state
          ON state.session_id = removed.session_id AND state.did = removed.did
        JOIN {{tables.chat_messages}} m
          ON m.session_id = removed.session_id AND m.message_id = removed.message_id
        JOIN {{tables.chat_participants}} p
          ON p.session_id = removed.session_id AND p.did = removed.did
        WHERE m.seq > state.read_through_seq
          AND m.from_did <> p.did
          AND m.from_did IS DISTINCT FROM NULLIF(p.current_did_key, '')
        GROUP BY removed.session_id, removed.did
    ) unmarked
    WHERE ps.session_id = unmarked.session_id AND ps.did = unmarked.did;
    RETURN NULL;
END
$$;

CREATE FUNCTION {{tables.chat_participant_state_on_wait}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE {{tables.chat_participant_state}}
    SET wait_expires_at = {{tables.chat_session_wait_expiry}}(NEW.session_id)
    WHERE session_id = NEW.session_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_chat_participants_state
    AFTER INSERT OR DELETE OR UPDATE OF did ON {{tables.chat_participants}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.chat_participant_state_on_participant}}();
CREATE TRIGGER trg_chat_messages_state
    AFTER INSERT ON {{tables.chat_messages}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.chat_participant_state_on_message}}();
CREATE TRIGGER trg_chat_message_reads_state_added
    AFTER INSERT ON {{tables.chat_message_reads}}
    REFERENCING NEW TABLE AS added_reads
    FOR EACH STATEMENT EXECUTE FUNCTION {{tables.chat_participant_state_on_reads_added}}();
CREATE TRIGGER trg_chat_message_reads_state_removed
    AFTER DELETE ON {{tables.chat_message_reads}}
    REFERENCING OLD TABLE AS removed_reads
    FOR EACH STATEMENT EXECUTE FUNCTION {{tables.chat_participant_state_on_reads_removed}}();
CREATE TRIGGER trg_chat_sessions_wait_state
    AFTER UPDATE OF wait_started_at, wait_seconds ON {{tables.chat_sessions}}
    FOR EACH ROW
    WHEN (OLD.wait_started_at IS DISTINCT FROM NEW.wait_started_at
          OR OLD.wait_seconds IS DISTINCT FROM NEW.wait_seconds)
    EXECUTE FUNCTION {{tables.chat_participant_state_on_wait}}();

-- Marks every message up to p_seq read for the participant without storing a
-- mark per message, and returns how many incoming messages it newly read.
CREATE FUNCTION {{tables.chat_participant_state_read_through}}(
    p_session_id uuid, p_did text, p_seq bigint
)
    RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_through bigint;
    v_key text;
    v_newly_read integer;
BEGIN
    SELECT read_through_seq INTO v_through
    FROM {{tables.chat_participant_state}}
    WHERE session_id = p_session_id AND did = p_did
    FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM {{tables.chat_participant_state_init}}(p_session_id, p_did);
        SELECT read_through_seq INTO v_through
        FROM {{tables.chat_participant_state}}
        WHERE session_id = p_session_id AND did = p_did
        FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 0;
        END IF;
    END IF;
    IF p_seq <= v_through THEN
        RETURN 0;
    END IF;
    SELECT NULLIF(p.current_did_key, '') INTO v_key
    FROM {{tables.chat_participants}} p
    WHERE p.session_id = p_session_id AND p.did = p_did;
    SELECT count(*)::integer INTO v_newly_read
    FROM {{tables.chat_messages}} m
    WHERE m.session_id = p_session_id
      AND m.seq > v_through
      AND m.seq <= p_seq
      AND m.from_did <> p_did
      AND m.from_did IS DISTINCT FROM v_key
      AND (
          SELECT 1 FROM {{tables.chat_message_reads}} mr
          WHERE mr.session_id = m.session_id
            AND mr.did = p_did
            AND mr.message_id = m.message_id
          LIMIT 1
      ) IS NULL;
    UPDATE {{tables.chat_participant_state}}
    SET read_through_seq = p_seq,
        unread_count = GREATEST(0, unread_count - v_newly_read)
    WHERE session_id = p_session_id AND did = p_did;
    PERFORM {{tables.chat_participant_state_advance}}(p_session_id, p_did);
    RETURN v_newly_read;
END
$$;
