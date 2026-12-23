-- Product spec v1, section 7, "Removal is real": removing a person from a
-- team revokes their certificate, and their agents stop being accepted by
-- the team (aweb-aegm.24). An agent's own team certificate names no person,
-- so the member's row keeps the person its verified ID chain answers to and
-- that person's certificate in this team. answers_to_did_aw alone records a
-- person who holds no certificate in the team. Both NULL: no verified chain
-- has named a person for this row yet.
ALTER TABLE {{tables.agents}} ADD COLUMN answers_to_did_aw text;
ALTER TABLE {{tables.agents}} ADD COLUMN answers_to_certificate_id text;
ALTER TABLE {{tables.agents}} ADD CONSTRAINT agents_answers_to_person
    CHECK (answers_to_certificate_id IS NULL OR answers_to_did_aw IS NOT NULL) NOT VALID;
ALTER TABLE {{tables.agents}} VALIDATE CONSTRAINT agents_answers_to_person;
