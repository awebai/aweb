CREATE TABLE issuance_invitations (
    invitation_id TEXT PRIMARY KEY,
    recipient TEXT NOT NULL,
    policy TEXT NOT NULL CHECK(policy IN ('verified_email', 'independent_comparison')),
    verifier TEXT,
    verifier_key TEXT,
    inviter TEXT NOT NULL,
    inviter_key TEXT NOT NULL,
    inviter_chain TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    void INTEGER NOT NULL DEFAULT 0 CHECK(void IN (0, 1)),
    request BLOB,
    response BLOB,
    CHECK((policy = 'verified_email') = (verifier IS NOT NULL AND verifier_key IS NOT NULL)),
    CHECK(response IS NULL OR request IS NOT NULL)
);

PRAGMA user_version = 7;
