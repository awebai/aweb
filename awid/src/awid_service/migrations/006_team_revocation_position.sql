-- A position in each team name's list of revocations, so that a reader asks
-- for what changed instead of the whole list (docs/awid-sot.md, revocations).
-- revoked_at cannot serve: it is the writing transaction's start, so a
-- revocation that waited on a lock commits with an older time than one
-- already read.
CREATE TABLE {{tables.team_revocation_lists}} (
    domain text NOT NULL,
    team_name text NOT NULL,
    list_id uuid NOT NULL DEFAULT gen_random_uuid(),
    position bigint NOT NULL,
    PRIMARY KEY (domain, team_name)
);

-- Null for a certificate revoked before this migration: it comes before
-- every position.
ALTER TABLE {{tables.team_certificates}} ADD COLUMN revocation_position bigint;

-- The position of this transaction's changes to one list: the next one, taken
-- at the first change. The list's row stays locked until the commit, so
-- positions become visible in order and none comes late. The changes of one
-- transaction become visible together and share its position; a step for each
-- would leave a dead version of the list's row for each, and a key change of
-- a large team would take time that grows with the square of its members.
CREATE FUNCTION {{tables.take_team_revocation_position}}(list_domain text, list_team_name text) RETURNS bigint
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
DECLARE
    list text := list_domain || '/' || list_team_name || ' ';
    held text := current_setting('awid.team_revocation_position', true);
    taken bigint;
BEGIN
    IF starts_with(held, list) THEN
        RETURN substr(held, length(list) + 1)::bigint;
    END IF;
    INSERT INTO {{tables.team_revocation_lists}} AS lists (domain, team_name, position)
    VALUES (list_domain, list_team_name, 1)
    ON CONFLICT (domain, team_name) DO UPDATE SET position = lists.position + 1
    RETURNING lists.position INTO STRICT taken;
    PERFORM set_config('awid.team_revocation_position', list || taken, true);
    RETURN taken;
END;
$$;

-- The trigger that records a revocation's domain and name also gives it its
-- position, so every writer has one, a process of the release before this
-- migration included.
CREATE OR REPLACE FUNCTION {{tables.set_team_certificate_revocation_scope}}() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
BEGIN
    SELECT domain, name INTO STRICT NEW.revoked_domain, NEW.revoked_team_name
    FROM {{tables.teams}}
    WHERE team_uuid = NEW.team_uuid;
    NEW.revocation_position := {{tables.take_team_revocation_position}}(
        NEW.revoked_domain, NEW.revoked_team_name
    );
    RETURN NEW;
END;
$$;
