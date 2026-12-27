-- An address records who holds its identity's signing key: the identity
-- itself (self) or a hosted custodian (hosted_custodial). Readers report mail
-- signed by a custodially held key as verified_custodial (docs/awid-sot.md,
-- "Addresses"; docs/trust-model.md). Every address written before this
-- migration was written without a custody statement and reads as self.
ALTER TABLE {{tables.public_addresses}}
    ADD COLUMN identity_custody text NOT NULL DEFAULT 'self'
    CONSTRAINT chk_public_addresses_identity_custody
    CHECK (identity_custody = ANY (ARRAY['self'::text, 'hosted_custodial'::text]));
