-- As in 009, and a position that already has a mark gets a new one: after a
-- restore of single tables the marks can be ahead of their list, and a
-- revocation must not fail on that.
CREATE OR REPLACE FUNCTION {{tables.mark_team_revocation_position}}() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
BEGIN
    INSERT INTO {{tables.team_revocation_positions}} (list_id, position)
    VALUES (NEW.list_id, NEW.position)
    ON CONFLICT (list_id, position) DO UPDATE SET mark = EXCLUDED.mark;
    DELETE FROM {{tables.team_revocation_positions}}
    WHERE list_id = NEW.list_id AND position <= NEW.position - 10000;
    RETURN NULL;
END;
$$;
