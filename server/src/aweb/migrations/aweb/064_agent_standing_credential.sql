-- The positive local row for member standing: the exact live-checked
-- credential and the registry selected for its domain at connect.
-- Rows without both are not standing evidence until a live connect.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE {{tables.agents}}
    ADD COLUMN standing_certificate_sha256 TEXT
        CHECK (standing_certificate_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN standing_issuer TEXT,
    ADD CONSTRAINT agents_standing_credential_complete
        CHECK ((standing_certificate_sha256 IS NULL) = (standing_issuer IS NULL));
