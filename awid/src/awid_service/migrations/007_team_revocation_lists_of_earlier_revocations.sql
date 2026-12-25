-- The lists that had revocations before 006 start at position 0: whoever has
-- read one whole goes on from there.
INSERT INTO {{tables.team_revocation_lists}} (domain, team_name, position)
SELECT DISTINCT revoked_domain, revoked_team_name, 0
FROM {{tables.team_certificates}}
WHERE revoked_at IS NOT NULL
ON CONFLICT (domain, team_name) DO NOTHING;
