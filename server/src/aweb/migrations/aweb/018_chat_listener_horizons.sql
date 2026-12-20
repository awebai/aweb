-- Wait opens must proceed while send transactions hold session and participant
-- rows. The horizon is a time-limited hint with no foreign key to those rows.
CREATE TABLE {{tables.chat_listener_horizons}} (
    did text NOT NULL,
    session_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (did, session_id)
);

CREATE INDEX idx_chat_listener_horizons_resume
    ON {{tables.chat_listener_horizons}} (did, expires_at, session_id);
CREATE INDEX idx_chat_listener_horizons_expiry
    ON {{tables.chat_listener_horizons}} (expires_at);
