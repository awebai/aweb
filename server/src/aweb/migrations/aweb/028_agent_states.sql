-- What a computer says of its agents (docs/agent-state.md). A computer's row
-- changes with every report, so nothing but its key is indexed: each sign of
-- life is an update in place.
CREATE TABLE {{tables.machines}} (
    machine_id text PRIMARY KEY CHECK (machine_id LIKE 'did:aw:%'),
    did_key text NOT NULL,
    -- The person it answers to, as its registry said at checked_at.
    person_id text NOT NULL,
    checked_at timestamp with time zone NOT NULL,
    -- The last report taken: when the computer made it, when it came, and
    -- within how many seconds the next was asked for.
    made_at timestamp with time zone NOT NULL,
    heard_at timestamp with time zone NOT NULL,
    next_within integer NOT NULL CHECK (next_within > 0)
) WITH (fillfactor = 50);
CREATE TABLE {{tables.agent_states}} (
    -- An agent's did:key, or the ID of a permanent agent's grant.
    subject text PRIMARY KEY,
    machine_id text NOT NULL REFERENCES {{tables.machines}}(machine_id) ON DELETE CASCADE,
    -- NULL: the agent runs, and nothing says whether it works.
    state text CHECK (state IN ('needs-you', 'lost', 'failed', 'stopped', 'working', 'idle')),
    state_at timestamp with time zone NOT NULL
) WITH (fillfactor = 70);
CREATE INDEX idx_agent_states_machine ON {{tables.agent_states}} (machine_id);
-- The computer that started an agent, by the agent's verified ID chain.
ALTER TABLE {{tables.agents}} ADD COLUMN answers_to_machine_id text;
-- The computer that a permanent agent's run says it is on.
ALTER TABLE {{tables.identity_session_grants}} ADD COLUMN machine_id text;
