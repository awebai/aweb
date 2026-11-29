-- Alias suggestion asks whether any live alias in a team holds a candidate
-- prefix, compared lowercased. These indexes answer that with a range read on
-- each table instead of a scan of the team's aliases.
-- Bound both lock acquisition and each ordinary CREATE INDEX statement.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

CREATE INDEX idx_agents_active_alias_prefix
    ON {{tables.agents}} (team_id, lower(alias) text_pattern_ops)
    WHERE deleted_at IS NULL;

CREATE INDEX idx_workspaces_active_alias_prefix
    ON {{tables.workspaces}} (team_id, lower(alias) text_pattern_ops)
    WHERE deleted_at IS NULL;
