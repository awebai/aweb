-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- Revoking an ID ends the live team certificates bound to each ID it affects
-- (aweb-adyx.43.9; docs/awid-sot.md:1470-1477). id_revocation.py's
-- ended_members update finds them by member_did_aw, without scanning rosters.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_member_did_aw_live}};

CREATE INDEX CONCURRENTLY idx_team_certificates_member_did_aw_live
    ON {{tables.team_certificates}} (member_did_aw)
    WHERE revoked_at IS NULL
      AND NOT standing_handle_ended
      AND member_did_aw IS NOT NULL;
