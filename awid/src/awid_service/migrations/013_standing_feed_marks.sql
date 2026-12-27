-- A random mark and the time for each end in the registry's feed. A database
-- that loses its newest writes, by a restore or a switch to a copy without
-- them, takes the same positions again for other ends; a server that names
-- the mark of its position hears when the registry has another history
-- (docs/awid-sot.md, "Registry revocation feed").
-- By defaults, so that every writer gives them, a process of the release
-- before this migration included. An end from before it has the migration's
-- time, and so counts as a recent one for the first hour.
ALTER TABLE {{tables.standing_feed_entries}}
    ADD COLUMN mark uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN appended_at timestamp with time zone NOT NULL DEFAULT clock_timestamp();
