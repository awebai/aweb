-- The organisation's founding through this holder
-- (docs/human-approval-architecture.md, "The key holder"): the one founder
-- the operator named, and the ID certificate signed for them, so a retry
-- answers the same bytes and nobody else founds it. name, registering and
-- address are the founder's one address, as an invitation's row keeps them.
-- closed is set once the holder has seen the organisation's record published:
-- a founding does not open again when a registry has lost it.
CREATE TABLE founding (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    person TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    certificate TEXT,
    name TEXT,
    registering TEXT,
    address TEXT,
    closed INTEGER NOT NULL DEFAULT 0 CHECK (closed IN (0, 1))
) STRICT;

PRAGMA user_version = 9;
