-- A person who loses a computer ends it and takes its agents out of their
-- teams (aweb-aemf). An agent's team certificate does not say which computer
-- issued its ID, so the member's row keeps, beside the person its verified ID
-- chain answers to (025), the ID directly under that person in the chain: the
-- computer the agent runs on, for every agent that computer started, at any
-- depth. The computer's own row, and an agent the person issued themselves,
-- name their own ID. NULL: no verified chain has shown it yet.
ALTER TABLE {{tables.agents}} ADD COLUMN issued_through_id text;
ALTER TABLE {{tables.agents}} ADD CONSTRAINT agents_issued_through_person
    CHECK (issued_through_id IS NULL OR answers_to_did_aw IS NOT NULL) NOT VALID;
ALTER TABLE {{tables.agents}} VALIDATE CONSTRAINT agents_issued_through_person;
