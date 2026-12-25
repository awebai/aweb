-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- The revocations that changed after a position (routes/teams.py;
-- docs/awid-sot.md, revocations).
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_revocation_position}};

CREATE INDEX CONCURRENTLY idx_team_certificates_revocation_position
    ON {{tables.team_certificates}} (revoked_domain, revoked_team_name, revocation_position, id)
    WHERE revocation_position IS NOT NULL;
