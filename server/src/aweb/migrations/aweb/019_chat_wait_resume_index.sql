-- pgdbm:no-transaction
-- Retry an unreceipted concurrent build by dropping its possible invalid index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_chat_participant_state_wait_resume}};

CREATE INDEX CONCURRENTLY idx_chat_participant_state_wait_resume
    ON {{tables.chat_participant_state}} (
        did, GREATEST(wait_expires_at, listener_expires_at), session_id
    )
    WHERE GREATEST(wait_expires_at, listener_expires_at) IS NOT NULL;
