-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- Identity lookups on agents (aweb-aegq.4.24). The projection refresh clears
-- another key's verification of a did:aw, and the human succession lookup
-- reads a verified did:aw, retired rows included: idx_agents_did_aw serves
-- only live rows. The liveness reads select by live DID, the verified did:aw
-- or else the did:key (identity_binding.verified_key_sql); the expression
-- below is that one, as mail_routing writes it, so the planner matches it.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_agents_verified_did_aw}};

CREATE INDEX CONCURRENTLY idx_agents_verified_did_aw
    ON {{tables.agents}} (did_aw)
    WHERE did_aw_verified_key IS NOT NULL;

DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_agents_live_did}};

CREATE INDEX CONCURRENTLY idx_agents_live_did
    ON {{tables.agents}} ((COALESCE(
        CASE WHEN NULLIF(did_key, '') IS NOT NULL AND did_aw_verified_key = did_key
             THEN NULLIF(did_aw, '') END,
        did_key)));
