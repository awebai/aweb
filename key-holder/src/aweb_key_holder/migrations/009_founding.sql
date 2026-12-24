-- The organisation's founding through this holder
-- (docs/human-approval-architecture.md, "The key holder"): the one founder
-- the operator named, and the ID certificate signed for them, so a retry
-- answers the same bytes and nobody else founds it.
CREATE TABLE founding (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    person TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    certificate TEXT
) STRICT;

PRAGMA user_version = 9;
