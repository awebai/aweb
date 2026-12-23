-- Pointers to the mails that hold a mail thread's state (aweb-aegq.4.11.1):
-- its current question, the mail that closed it, and the resolve that holds.
-- The conversation summary carries those mails' stored signed bytes and each
-- participant decides the state from them. state_opaque is set once the
-- thread holds mail the server cannot read. The native backfill fills
-- existing threads in batches before readiness.
-- ALTER TABLE takes ACCESS EXCLUSIVE; every added column is metadata only.
ALTER TABLE {{tables.conversations}}
    ADD COLUMN state_question_message_id uuid,
    ADD COLUMN state_answer_message_id uuid,
    ADD COLUMN state_resolve_message_id uuid,
    ADD COLUMN state_opaque boolean NOT NULL DEFAULT false;

CREATE TABLE {{tables.mail_thread_state_backfill}} (
    singleton boolean PRIMARY KEY CHECK (singleton),
    conversation_after uuid,
    done boolean NOT NULL DEFAULT false
);
INSERT INTO {{tables.mail_thread_state_backfill}} (singleton) VALUES (true);
