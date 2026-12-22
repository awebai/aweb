-- docs/trust-model.md, "Identity Key Loss": the namespace controller's signed
-- announcement that an address now belongs to a replacement identity. The
-- service keeps the latest one for each address and new key, and returns it on
-- messages from that key so contacts can verify the replacement.
CREATE TABLE {{tables.replacement_announcements}} (
    address TEXT NOT NULL,
    new_did TEXT NOT NULL,
    old_did TEXT NOT NULL,
    controller_did TEXT NOT NULL,
    announced_at TEXT NOT NULL,
    controller_signature TEXT NOT NULL,
    stored_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (address, new_did)
);
