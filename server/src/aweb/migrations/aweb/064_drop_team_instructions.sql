-- 064_drop_team_instructions.sql
-- Drop the versioned team instructions documents. No other table references
-- them.

DROP TABLE IF EXISTS {{tables.team_instructions}};
