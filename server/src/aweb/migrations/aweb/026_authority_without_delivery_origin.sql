-- An address whose namespace names no delivery origin has an identity and a
-- current key all the same, and a send to it may be for a resident here
-- (docs/identity-messaging-contract.md, "Continuations": locality is
-- residence of the exact DID). The shared authority row holds such an address
-- with an empty origin; every lookup that needs a route refuses it.
ALTER TABLE {{tables.federation_address_authority_cohorts}}
    DROP CONSTRAINT federation_address_authority_authoritative_delivery_origi_check;
ALTER TABLE {{tables.federation_address_authority_cohorts}}
    ADD CONSTRAINT federation_address_authority_delivery_origin_trimmed
    CHECK (btrim(authoritative_delivery_origin) = authoritative_delivery_origin) NOT VALID;
ALTER TABLE {{tables.federation_address_authority_cohorts}}
    VALIDATE CONSTRAINT federation_address_authority_delivery_origin_trimmed;
