-- Fence in-flight certificate registrations across a real controller key change,
-- including a change away from and back to the same key.
ALTER TABLE {{tables.teams}}
    ADD COLUMN key_tenure BIGINT NOT NULL DEFAULT 0 CHECK (key_tenure >= 0);
