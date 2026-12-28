-- What waits in a thread of a person and an agent (docs/mail-and-chat.md): the
-- newest mail of each such fact is one more key beside the thread's lines.
-- detail is the act of the person's mail, or the message a receipt answers.
-- ALTER TABLE takes ACCESS EXCLUSIVE; the added column is metadata only.
-- The stored threads get theirs in the backfill that migration 033 starts.
ALTER TABLE {{tables.conversation_thread_lines}} ADD COLUMN detail text;
UPDATE {{tables.mail_thread_state_backfill}} SET done = false, conversation_after = NULL;
