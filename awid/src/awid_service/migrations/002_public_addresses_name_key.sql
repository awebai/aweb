-- Each address stores the key under which its name occupies the namespace,
-- awid.address_names.address_name_key(name), written in Python with the row.
-- PostgreSQL's lower() follows the collation provider and btrim() strips
-- spaces only, so no SQL expression computes the same key. There is no
-- default: a registry that already holds addresses refuses this migration.
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';

ALTER TABLE {{tables.public_addresses}}
    ADD COLUMN name_key TEXT COLLATE "C" NOT NULL;

CREATE INDEX idx_public_addresses_namespace_name_key_active
    ON {{tables.public_addresses}} (namespace_id, name_key)
    WHERE deleted_at IS NULL;
