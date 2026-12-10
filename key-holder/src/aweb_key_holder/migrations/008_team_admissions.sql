CREATE TABLE team_admissions (
    team TEXT NOT NULL,
    member_did_key TEXT NOT NULL,
    name TEXT NOT NULL,
    machine TEXT NOT NULL,
    person TEXT NOT NULL,
    certificate TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (team, member_did_key)
);

PRAGMA user_version = 8;
