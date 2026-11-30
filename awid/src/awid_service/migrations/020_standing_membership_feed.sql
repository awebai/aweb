-- New credentials have an opaque handle. Rows without a handle are
-- ineligible for standing, and issuance leaves them unchanged.
-- A retained old-key credential can have an ended handle without a revoke.
ALTER TABLE {{tables.team_certificates}}
    ADD COLUMN standing_handle BYTEA UNIQUE CHECK (octet_length(standing_handle) = 16),
    ADD COLUMN standing_handle_ended BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE {{tables.standing_feed_head}} (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    position BIGINT NOT NULL CHECK (position >= 0)
);

INSERT INTO {{tables.standing_feed_head}} (singleton, position)
VALUES (TRUE, 0);

CREATE TABLE {{tables.standing_feed_entries}} (
    position BIGINT PRIMARY KEY CHECK (position > 0),
    handle BYTEA NOT NULL CHECK (octet_length(handle) = 16)
);
