-- The IDs whose claim of an agent's address this holder countersigned, kept
-- before it signs (docs/human-approval-architecture.md, "The key holder"): it
-- issues no person's ID for any of them.
CREATE TABLE agent_claims (did_aw TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT;

PRAGMA user_version = 10;
