-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_messages_conversation_message_order}};

CREATE INDEX CONCURRENTLY idx_messages_conversation_message_order
    ON {{tables.messages}} (conversation_id, created_at, message_id)
    WHERE conversation_id IS NOT NULL;
