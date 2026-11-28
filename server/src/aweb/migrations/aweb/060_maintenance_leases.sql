-- 060_maintenance_leases.sql
-- One row per periodic maintenance stage. A process runs the stage only after
-- it moves expires_at forward from a passed value, so the serving processes
-- of one deployment run the stage once per interval between them.

CREATE TABLE IF NOT EXISTS {{tables.maintenance_leases}} (
    name TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
