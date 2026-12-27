-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- A domain's current root lists its ID certificates, newest first (id_listing.py;
-- docs/id-certificates.md, "Listing a domain's IDs").
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_id_certificates_domain_registered}};

CREATE INDEX CONCURRENTLY idx_id_certificates_domain_registered
    ON {{tables.id_certificates}} (domain, registered_at DESC, certificate_id DESC);
