-- Bound both lock acquisition and the entire ordinary CREATE INDEX statement.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

-- A reader's whole mailbox by recipient, newest first. idx_messages_inbox
-- covers only unread mail, so inbox pages that include read mail had no
-- recipient index and read every message (aweb-aebs.13).
CREATE INDEX idx_messages_recipient
    ON {{tables.messages}} (to_did, created_at);
