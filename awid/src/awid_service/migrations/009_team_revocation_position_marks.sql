-- A random mark for each position of a list of revocations. A database that
-- loses its newest writes, by a restore or a switch to a copy without them,
-- takes the same positions again for other changes; the mark tells the two
-- apart, and a reader of the lost one gets the whole list
-- (docs/awid-sot.md, revocations).
CREATE TABLE {{tables.team_revocation_positions}} (
    list_id uuid NOT NULL,
    position bigint NOT NULL,
    mark uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (list_id, position)
);

-- A list keeps the marks of its newest 10,000 positions: a reader further
-- behind reads the whole list, which is not much more than what it missed.
CREATE FUNCTION {{tables.mark_team_revocation_position}}() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
BEGIN
    INSERT INTO {{tables.team_revocation_positions}} (list_id, position)
    VALUES (NEW.list_id, NEW.position);
    DELETE FROM {{tables.team_revocation_positions}}
    WHERE list_id = NEW.list_id AND position <= NEW.position - 10000;
    RETURN NULL;
END;
$$;

-- On the list, and not in the function that takes the position: a writer that
-- is already in that function, and waits for this migration, has the trigger
-- when it goes on. Creating it waits for the writers in progress, so the
-- positions below are the last ones without a mark.
CREATE TRIGGER mark_team_revocation_position
    AFTER INSERT OR UPDATE OF position ON {{tables.team_revocation_lists}}
    FOR EACH ROW EXECUTE FUNCTION {{tables.mark_team_revocation_position}}();

-- Where each list stands now. A reader of an earlier position gets the whole
-- list once.
INSERT INTO {{tables.team_revocation_positions}} (list_id, position)
SELECT list_id, position FROM {{tables.team_revocation_lists}};
