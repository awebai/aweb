-- Include archived rows and match the selection order for one team and key.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

CREATE INDEX idx_agents_member_projection_key
    ON {{tables.agents}} (did_key, team_id, (deleted_at IS NOT NULL), created_at DESC);
