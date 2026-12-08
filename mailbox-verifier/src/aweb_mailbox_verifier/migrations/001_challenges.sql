CREATE TABLE statement_key (
    did_key TEXT NOT NULL,
    seed BLOB NOT NULL CHECK(length(seed) = 32)
);
CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    address TEXT NOT NULL,
    request BLOB NOT NULL,
    subject_key TEXT NOT NULL,
    code_hash BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    tries INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open', 'consumed', 'exhausted')),
    statement BLOB,
    statement_expires_at INTEGER,
    CHECK((state = 'consumed') = (statement IS NOT NULL)),
    CHECK((statement IS NULL) = (statement_expires_at IS NULL))
);
CREATE TABLE events (
    kind TEXT NOT NULL CHECK(kind IN ('mail', 'wrong_code')),
    address TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    client TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX events_by_kind_and_time ON events(kind, at);
PRAGMA user_version = 1;
