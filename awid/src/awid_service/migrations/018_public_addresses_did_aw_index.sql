-- Cover DID address pages and the foreign-key check, which also sees deleted rows.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

CREATE INDEX idx_public_addresses_did_aw ON {{tables.public_addresses}} (did_aw);
