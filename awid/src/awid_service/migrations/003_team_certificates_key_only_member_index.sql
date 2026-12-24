-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- Revoking an ID ends the live key-only team certificates (no member_did_aw)
-- of every key in the did:aw log of each ID it affects (aweb-adyx.51;
-- docs/id-certificates.md, "Revocation authority and cascade").
-- id_revocation.py's ended_key_members update finds them by member_did_key,
-- without scanning rosters.
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_team_certificates_key_only_member_live}};

CREATE INDEX CONCURRENTLY idx_team_certificates_key_only_member_live
    ON {{tables.team_certificates}} (member_did_key)
    WHERE revoked_at IS NULL
      AND NOT standing_handle_ended
      AND standing_handle IS NOT NULL
      AND (member_did_aw IS NULL OR member_did_aw = '');
