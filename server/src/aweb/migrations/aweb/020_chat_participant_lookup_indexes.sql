-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- The session lookup by participant (aweb-aegq.4.10.1) reads a participant's
-- sessions by key: did has its index; these serve the did:key matched through
-- current_did_key, and the address, compared without case.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_chat_participants_current_did_key}};

CREATE INDEX CONCURRENTLY idx_chat_participants_current_did_key
    ON {{tables.chat_participants}} (current_did_key)
    WHERE current_did_key IS NOT NULL;

DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_chat_participants_address_lower}};

CREATE INDEX CONCURRENTLY idx_chat_participants_address_lower
    ON {{tables.chat_participants}} (lower(address))
    WHERE address IS NOT NULL;
