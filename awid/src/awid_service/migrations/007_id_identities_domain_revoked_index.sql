-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- A domain's current root lists its revoked IDs, newest first (id_listing.py;
-- docs/id-certificates.md, "Listing a domain's IDs").
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_id_identities_domain_revoked}};

CREATE INDEX CONCURRENTLY idx_id_identities_domain_revoked
    ON {{tables.id_identities}} (domain, revoked_at DESC, id DESC)
    WHERE revoked_at IS NOT NULL;
