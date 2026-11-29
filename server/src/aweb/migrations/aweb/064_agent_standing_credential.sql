-- The positive local row for member standing: the exact live-checked
-- credential and the registry selected for its domain at connect, with the
-- identity evidence verified at that connect (key, address, chain and
-- nearest human) and the registry that issued it. Rows without the
-- credential binding are not standing evidence until a live connect.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE {{tables.agents}}
    ADD COLUMN standing_certificate_sha256 TEXT
        CHECK (standing_certificate_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN standing_issuer TEXT,
    ADD COLUMN standing_did_aw TEXT,
    ADD COLUMN standing_address TEXT,
    ADD COLUMN standing_identity_issuer TEXT,
    ADD COLUMN standing_id_chain JSONB,
    ADD COLUMN standing_id_chain_result JSONB,
    ADD CONSTRAINT agents_standing_credential_complete
        CHECK ((standing_certificate_sha256 IS NULL) = (standing_issuer IS NULL)),
    ADD CONSTRAINT agents_standing_identity_bound
        CHECK (standing_certificate_sha256 IS NOT NULL
               OR (standing_did_aw IS NULL AND standing_address IS NULL
                   AND standing_identity_issuer IS NULL AND standing_id_chain IS NULL
                   AND standing_id_chain_result IS NULL));
