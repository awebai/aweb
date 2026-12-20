-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_messages_legacy_peer_unread}};

CREATE INDEX CONCURRENTLY idx_messages_legacy_peer_unread
    ON {{tables.messages}} (to_did, from_did)
    WHERE conversation_id IS NULL AND read_at IS NULL;
