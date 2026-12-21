-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_messages_inbox_message_order}};

CREATE INDEX CONCURRENTLY idx_messages_inbox_message_order
    ON {{tables.messages}} (to_did, created_at DESC, message_id DESC)
    WHERE read_at IS NULL;
