-- Which certificate a member's own next one takes the place of, and what the
-- list of revocations says of it (docs/awid-sot.md, "Team certificates").

-- The certificate that this one was registered in place of, where its
-- registration named one.
ALTER TABLE {{tables.team_certificates}} ADD COLUMN replaces text;

-- One member of a team: a permanent ID or, without one, a key.
CREATE FUNCTION {{tables.team_member_identity}}(member_did_aw text, member_did_key text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT COALESCE(NULLIF(member_did_aw, ''), member_did_key) $$;

-- The member's next certificate after a revoked one, under the same team name;
-- else the one that was registered in its place. Never itself, registered again
-- in a team that was made anew. Read, never stored, so
-- certificates from before this migration have it too.
CREATE FUNCTION {{tables.team_certificate_replaced_by}}(replaced uuid) RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog'
    AS $$
    SELECT COALESCE(
        (
            SELECT next.certificate_id
            FROM (
                (
                    SELECT later.certificate_id, later.issued_at
                    FROM {{tables.team_certificates}} later
                    WHERE later.revoked_at IS NOT NULL
                      AND later.revoked_domain = old.revoked_domain
                      AND later.revoked_team_name = old.revoked_team_name
                      AND {{tables.team_member_identity}}(later.member_did_aw, later.member_did_key)
                          = {{tables.team_member_identity}}(old.member_did_aw, old.member_did_key)
                      AND later.issued_at > old.issued_at
                      AND later.certificate_id <> old.certificate_id
                    ORDER BY later.issued_at
                    LIMIT 1
                )
                UNION ALL
                (
                    SELECT live.certificate_id, live.issued_at
                    FROM {{tables.teams}} t
                    JOIN {{tables.team_certificates}} live ON live.team_uuid = t.team_uuid
                    WHERE t.domain = old.revoked_domain
                      AND t.name = old.revoked_team_name
                      AND t.deleted_at IS NULL
                      AND live.revoked_at IS NULL
                      AND {{tables.team_member_identity}}(live.member_did_aw, live.member_did_key)
                          = {{tables.team_member_identity}}(old.member_did_aw, old.member_did_key)
                      AND live.issued_at > old.issued_at
                      AND live.certificate_id <> old.certificate_id
                    ORDER BY live.issued_at
                    LIMIT 1
                )
            ) next
            ORDER BY next.issued_at
            LIMIT 1
        ),
        (
            SELECT named.certificate_id
            FROM {{tables.team_certificates}} named
            WHERE named.team_uuid = old.team_uuid
              AND named.replaces = old.certificate_id
            LIMIT 1
        )
    )
    FROM {{tables.team_certificates}} old
    WHERE old.id = replaced
$$;

-- A member's new certificate changes what the list says of their last revoked
-- one, so that one takes a new position: a reader that has read past it hears
-- of the change. In a trigger, as the revocation's own position is, so every
-- writer does it, a process of the release before this migration included.
CREATE FUNCTION {{tables.renew_replaced_revocation_position}}() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
    last_revoked record;
    taken bigint;
BEGIN
    SELECT c.id, c.revoked_domain, c.revoked_team_name INTO last_revoked
    FROM {{tables.teams}} t
    JOIN {{tables.team_certificates}} c
      ON c.revoked_domain = t.domain AND c.revoked_team_name = t.name
    WHERE t.team_uuid = NEW.team_uuid
      AND c.revoked_at IS NOT NULL
      AND {{tables.team_member_identity}}(c.member_did_aw, c.member_did_key)
          = {{tables.team_member_identity}}(NEW.member_did_aw, NEW.member_did_key)
      AND c.id <> NEW.id
    ORDER BY c.issued_at DESC
    LIMIT 1;
    IF FOUND THEN
        taken := {{tables.take_team_revocation_position}}(
            last_revoked.revoked_domain, last_revoked.revoked_team_name
        );
        UPDATE {{tables.team_certificates}} SET revocation_position = taken
        WHERE id = last_revoked.id AND revocation_position IS DISTINCT FROM taken;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER renew_replaced_revocation_position
    AFTER INSERT ON {{tables.team_certificates}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.renew_replaced_revocation_position}}();
