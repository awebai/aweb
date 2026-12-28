-- What waits in a thread of a person and an agent (docs/mail-and-chat.md): the
-- newest mail of each fact and sender (aweb/messaging/thread_newest.py). detail
-- is the act of a message, or the message that a receipt answers. A fact of the
-- thread itself has '' as its sender.
CREATE TABLE {{tables.conversation_newest_mail}} (
    conversation_id uuid NOT NULL,
    fact text NOT NULL,
    sender_did text NOT NULL,
    message_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    detail text,
    PRIMARY KEY (conversation_id, fact, sender_did)
);
-- The mail of a thread that nobody has folded into its pointers and facts. The
-- database counts each mail, and only a server that knows them all takes it
-- back to 0, so mail of an older server is seen while a new version is deployed.
-- A stored thread starts at 0: no new server is ready before the backfill.
ALTER TABLE {{tables.conversations}} ADD COLUMN unfolded_mail integer NOT NULL DEFAULT 0;
CREATE FUNCTION {{tables.count_unfolded_mail}}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE {{tables.conversations}} c
    SET unfolded_mail = c.unfolded_mail + stored.mails
    FROM (
        SELECT conversation_id, COUNT(*)::integer AS mails FROM new_mail_rows
        WHERE conversation_id IS NOT NULL GROUP BY conversation_id
    ) stored
    WHERE c.conversation_id = stored.conversation_id AND c.conversation_type = 'mail';
    RETURN NULL;
END
$$;
CREATE TRIGGER trg_messages_insert_unfolded_mail
AFTER INSERT ON {{tables.messages}}
REFERENCING NEW TABLE AS new_mail_rows
FOR EACH STATEMENT EXECUTE FUNCTION {{tables.count_unfolded_mail}}();
-- The stored threads get theirs in the backfill that migration 033 starts.
UPDATE {{tables.mail_thread_state_backfill}} SET done = false, conversation_after = NULL;
