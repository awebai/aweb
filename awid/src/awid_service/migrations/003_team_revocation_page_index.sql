-- The revocations list pages a team name's whole history by (revoked_at, id).
-- revoked_domain and revoked_team_name, written by the revocation-scope
-- trigger on every revoked row, span every team ever created under the
-- name. Ending the index in the page order lets each page read only its own
-- rows.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

CREATE INDEX idx_team_certificates_revocation_page
    ON {{tables.team_certificates}} (revoked_domain, revoked_team_name, revoked_at, id)
    WHERE revoked_at IS NOT NULL;
