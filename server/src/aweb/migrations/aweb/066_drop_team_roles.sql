-- 066_drop_team_roles.sql
-- Drop the versioned team roles documents and the role each agent and
-- workspace carried. No index or other table references them.

DROP TABLE IF EXISTS {{tables.team_roles}};
ALTER TABLE {{tables.agents}} DROP COLUMN IF EXISTS role;
ALTER TABLE {{tables.workspaces}} DROP COLUMN IF EXISTS role;
