-- Revocation survives deletion and recreation under the same domain and name.
-- Copy the immutable scope onto revoked rows so the first timestamp is an
-- exact indexed lookup even when the name has a long history.
ALTER TABLE {{tables.team_certificates}}
    ADD COLUMN revoked_domain TEXT,
    ADD COLUMN revoked_team_name TEXT;

UPDATE {{tables.team_certificates}} AS certificate
SET revoked_domain = team.domain, revoked_team_name = team.name
FROM {{tables.teams}} AS team
WHERE team.team_uuid = certificate.team_uuid AND certificate.revoked_at IS NOT NULL;

ALTER TABLE {{tables.team_certificates}}
    ADD CONSTRAINT chk_team_certificate_revocation_scope CHECK (
        revoked_at IS NULL OR (revoked_domain IS NOT NULL AND revoked_team_name IS NOT NULL)
    );

CREATE INDEX idx_team_certificates_first_revocation
    ON {{tables.team_certificates}} (revoked_domain, revoked_team_name, certificate_id, revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE FUNCTION {{tables.set_team_certificate_revocation_scope}}()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    SELECT domain, name INTO STRICT NEW.revoked_domain, NEW.revoked_team_name
    FROM {{tables.teams}}
    WHERE team_uuid = NEW.team_uuid;
    RETURN NEW;
END;
$$;

CREATE TRIGGER set_team_certificate_revocation_scope
    BEFORE INSERT OR UPDATE OF revoked_at, team_uuid ON {{tables.team_certificates}}
    FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION {{tables.set_team_certificate_revocation_scope}}();

-- STABLE keeps the read in the calling statement's committed snapshot.
CREATE FUNCTION {{tables.first_team_certificate_revocation}}(TEXT, TEXT, TEXT)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE
SET search_path = pg_catalog
AS $$
    SELECT revoked_at
    FROM {{tables.team_certificates}}
    WHERE revoked_domain = $1 AND revoked_team_name = $2
      AND certificate_id = $3 AND revoked_at IS NOT NULL
    ORDER BY revoked_at
    LIMIT 1
$$;
