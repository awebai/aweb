-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent builds do not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- One member's certificates in a team: the revoked ones of its name, the live
-- ones of the present team, and the one that names another
-- (010_team_certificates_replaces.sql; routes/teams.py).
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_member_revoked}};

CREATE INDEX CONCURRENTLY idx_team_certificates_member_revoked
    ON {{tables.team_certificates}} (
        revoked_domain, revoked_team_name,
        {{tables.team_member_identity}}(member_did_aw, member_did_key), issued_at
    )
    WHERE revoked_at IS NOT NULL;

DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_member_live}};

CREATE INDEX CONCURRENTLY idx_team_certificates_member_live
    ON {{tables.team_certificates}} (
        team_uuid, {{tables.team_member_identity}}(member_did_aw, member_did_key), issued_at
    )
    WHERE revoked_at IS NULL;

DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_replaces}};

CREATE INDEX CONCURRENTLY idx_team_certificates_replaces
    ON {{tables.team_certificates}} (team_uuid, replaces)
    WHERE replaces IS NOT NULL;
