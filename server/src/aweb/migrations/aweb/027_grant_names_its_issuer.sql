-- A session grant ends with the certificate that issued it (docs/identity.md,
-- "Session grants"). A grant minted before the issuer was recorded cannot be
-- checked against one and kept working after its issuer's certificate was
-- gone. Those grants end here, and every grant names its issuer from now on.
DELETE FROM {{tables.identity_session_grants}}
    WHERE issued_by_certificate_id IS NULL OR BTRIM(issued_by_certificate_id) = '';
ALTER TABLE {{tables.identity_session_grants}}
    ALTER COLUMN issued_by_certificate_id SET NOT NULL;
ALTER TABLE {{tables.identity_session_grants}}
    ADD CONSTRAINT identity_session_grants_issuer_check
    CHECK (BTRIM(issued_by_certificate_id) <> '');
