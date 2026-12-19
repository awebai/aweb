-- Existing rows have no classification. The native migrator verifies only
-- unread candidates using their retained signatures and participant evidence.
ALTER TABLE {{tables.messages}} ADD COLUMN thread_state_notice boolean;
ALTER TABLE {{tables.messages}} ALTER COLUMN thread_state_notice SET DEFAULT false;

CREATE INDEX idx_messages_unclassified_state_notice ON {{tables.messages}} (message_id)
WHERE thread_state_notice IS NULL AND read_at IS NULL
  AND body IN ('Resolved.', 'Reopened.')
  AND conversation_id IS NOT NULL AND signature IS NOT NULL
  AND signed_payload IS NOT NULL AND content_mode = 'legacy_plaintext_v1';
