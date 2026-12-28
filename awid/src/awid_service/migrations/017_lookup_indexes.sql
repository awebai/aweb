-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent builds do not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- What selected an identity's key: every certificate that it issued, superseded
-- ones too (routes/did.py, a new key's time).
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_id_certificates_issued}};

CREATE INDEX CONCURRENTLY idx_id_certificates_issued
    ON {{tables.id_certificates}} (parent_id);

-- The pages of a domain's teams, and of a team's certificates
-- (routes/teams.py), in their own order.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_teams_domain_created}};

CREATE INDEX CONCURRENTLY idx_teams_domain_created
    ON {{tables.teams}} (domain, created_at, team_uuid)
    WHERE deleted_at IS NULL;

DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_team_issued}};

CREATE INDEX CONCURRENTLY idx_team_certificates_team_issued
    ON {{tables.team_certificates}} (team_uuid, issued_at, id);
