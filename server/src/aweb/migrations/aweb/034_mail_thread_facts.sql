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
-- The stored threads get theirs in the backfill that migration 033 starts.
UPDATE {{tables.mail_thread_state_backfill}} SET done = false, conversation_after = NULL;
