-- The last request each agent's machine made of the holder of its team's key,
-- and the holder's answer; and what that holder calls itself.
CREATE TABLE {{tables.team_admission_requests}} (
    team_id text NOT NULL REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE,
    agent_did_key text NOT NULL,
    request_sha256 text NOT NULL,
    request text NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    answer text,
    PRIMARY KEY (team_id, agent_did_key)
);
ALTER TABLE {{tables.teams}} ADD COLUMN key_holder_name text;
