-- 067_drop_reservations.sql
-- Drop the reservations (resource locks). No index or other table references
-- them.

DROP TABLE IF EXISTS {{tables.reservations}};
