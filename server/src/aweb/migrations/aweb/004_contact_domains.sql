CREATE TABLE {{tables.contact_domains}} (
    owner_did TEXT NOT NULL,
    domain TEXT NOT NULL,
    registry_origin TEXT NOT NULL,
    namespace_id TEXT NOT NULL,
    consent_epoch BIGINT NOT NULL CHECK (consent_epoch > 0),
    consent_controller TEXT NOT NULL,
    consent_epoch_registered_at TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (owner_did, domain)
);
