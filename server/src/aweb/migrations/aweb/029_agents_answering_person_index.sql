-- pgdbm:no-transaction
-- A person's own agents, across the teams this server serves, in page order.
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_agents_answering_person_live}};

CREATE INDEX CONCURRENTLY idx_agents_answering_person_live
    ON {{tables.agents}} (answers_to_did_aw, agent_id)
    WHERE deleted_at IS NULL AND answers_to_did_aw IS NOT NULL;
