-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_messages_legacy_sender_page}};

CREATE INDEX CONCURRENTLY idx_messages_legacy_sender_page
    ON {{tables.messages}} (from_did, created_at DESC, message_id DESC)
    WHERE conversation_id IS NULL;
