-- Whether a computer tells a team of its automations at all, which is a line of
-- its own in the organization's file (docs/automation-runs.md, "Who decides").
CREATE TABLE {{tables.automation_reports}} (
    machine_id text NOT NULL REFERENCES {{tables.machines}}(machine_id) ON DELETE CASCADE,
    team_id text NOT NULL REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE,
    reported boolean NOT NULL,
    PRIMARY KEY (machine_id, team_id)
);
CREATE INDEX idx_automation_reports_team ON {{tables.automation_reports}} (team_id);
