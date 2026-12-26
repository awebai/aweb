-- What a computer says of the organization's automations that it runs, and of
-- each run (docs/automation-runs.md). Neither goes with the computer's own row:
-- the history is the team's.
CREATE TABLE {{tables.automations}} (
    machine_id text NOT NULL,
    team_id text NOT NULL REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE,
    name text NOT NULL,
    -- The person that the service has verified for the computer.
    person_id text NOT NULL,
    -- when, soul, soul_description, harness, owner and commit, as reported.
    definition jsonb NOT NULL,
    -- Since when its computer reports it no more, and since when that person
    -- is no member of the team.
    gone_at timestamp with time zone,
    left_at timestamp with time zone,
    reported_at timestamp with time zone NOT NULL,
    last_run_at timestamp with time zone,
    runs_total integer NOT NULL DEFAULT 0,
    PRIMARY KEY (machine_id, team_id, name)
);
CREATE INDEX idx_automations_team ON {{tables.automations}} (team_id, name);
-- The teams of which its person was found to be no member since checked_at.
ALTER TABLE {{tables.machines}} ADD COLUMN not_member_of text[] NOT NULL DEFAULT '{}';
CREATE TABLE {{tables.automation_runs}} (
    machine_id text NOT NULL,
    team_id text NOT NULL,
    automation text NOT NULL,
    run_id text NOT NULL,
    -- As in agent_states, and that agent's row; NULL for a start that failed.
    subject text,
    agent_id uuid,
    failure text,
    cause jsonb NOT NULL,
    started_at timestamp with time zone NOT NULL,
    -- What was last said of the agent, kept when agent_states has it no more,
    -- and since when its computer has no such agent.
    state text,
    state_at timestamp with time zone,
    agent_gone_at timestamp with time zone,
    PRIMARY KEY (machine_id, team_id, automation, run_id),
    FOREIGN KEY (machine_id, team_id, automation)
        REFERENCES {{tables.automations}} (machine_id, team_id, name) ON DELETE CASCADE,
    CHECK ((subject IS NULL) = (failure IS NOT NULL))
);
CREATE INDEX idx_automation_runs_newest ON {{tables.automation_runs}}
    (machine_id, team_id, automation, started_at DESC, run_id);
CREATE INDEX idx_automation_runs_subject ON {{tables.automation_runs}} (subject)
    WHERE subject IS NOT NULL;
