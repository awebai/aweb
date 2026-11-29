-- Alias suggestion asks whether a live alias in a team holds a candidate
-- prefix. name_prefix stores aweb.alias_allocator.extract_name_prefix(alias),
-- written by the application in the statement that writes the alias; nothing
-- here computes it. Equality on it is bytewise (COLLATE "C"). A row whose key
-- is still NULL makes its team's suggestion unavailable, never free, until
-- `aweb backfill-alias-prefixes --apply` keys it.
-- Bound both lock acquisition and each ordinary statement.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE {{tables.agents}} ADD COLUMN name_prefix TEXT COLLATE "C";
ALTER TABLE {{tables.workspaces}} ADD COLUMN name_prefix TEXT COLLATE "C";

CREATE INDEX idx_agents_active_name_prefix
    ON {{tables.agents}} (team_id, name_prefix)
    WHERE deleted_at IS NULL;

CREATE INDEX idx_workspaces_active_name_prefix
    ON {{tables.workspaces}} (team_id, name_prefix)
    WHERE deleted_at IS NULL;

CREATE INDEX idx_agents_unkeyed_name_prefix
    ON {{tables.agents}} (team_id)
    WHERE name_prefix IS NULL AND deleted_at IS NULL;

CREATE INDEX idx_workspaces_unkeyed_name_prefix
    ON {{tables.workspaces}} (team_id)
    WHERE name_prefix IS NULL AND deleted_at IS NULL;

-- The backfill's batch read: every unkeyed row, deleted ones included, in key
-- order, without walking rows already keyed.
CREATE INDEX idx_agents_unkeyed_name_prefix_rows
    ON {{tables.agents}} (agent_id)
    WHERE name_prefix IS NULL;

CREATE INDEX idx_workspaces_unkeyed_name_prefix_rows
    ON {{tables.workspaces}} (workspace_id)
    WHERE name_prefix IS NULL;

-- One row, written when a backfill pass leaves no NULL key in either table.
CREATE TABLE {{tables.alias_prefix_backfill}} (
    id           SMALLINT PRIMARY KEY CHECK (id = 1),
    completed_at TIMESTAMPTZ NOT NULL
);
