-- Retain the last possible Redis listener expiry per participant's session.
-- The explicit send wait still owns wait_expires_at and the pending page.
ALTER TABLE {{tables.chat_participant_state}}
    ADD COLUMN listener_expires_at timestamptz;
