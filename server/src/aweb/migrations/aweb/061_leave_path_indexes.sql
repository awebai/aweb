-- An agent's leave reads its workspaces and the chat waits it started, and the
-- roster and workspace activity read each workspace's grant liveness. Each
-- filters on a column no index led, so each read scanned its whole table.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

-- Live, removed and all of one agent's workspaces.
CREATE INDEX idx_workspaces_agent
    ON {{tables.workspaces}} (agent_id);

-- Only sessions with an open wait: small however long chat history grows.
CREATE INDEX idx_chat_sessions_wait_started_by
    ON {{tables.chat_sessions}} (wait_started_by)
    WHERE wait_started_by IS NOT NULL;

CREATE INDEX idx_identity_grant_liveness_workspace
    ON {{tables.identity_grant_liveness}} (workspace_id);
