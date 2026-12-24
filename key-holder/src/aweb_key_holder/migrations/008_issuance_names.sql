-- A person's address at issuance (docs/id-certificates.md): the invitation
-- fixes a name, records the team certificate that authorised it, and keeps the
-- address once the registry holds it. `registering` is the one name an
-- address registration has begun for, until the registry refuses it or the
-- address is kept. An invitation made before this had no name and no recorded
-- authority, so an open one is void.
ALTER TABLE issuance_invitations ADD COLUMN name TEXT;
ALTER TABLE issuance_invitations ADD COLUMN authorising_team TEXT;
ALTER TABLE issuance_invitations ADD COLUMN inviter_certificate TEXT;
ALTER TABLE issuance_invitations ADD COLUMN address TEXT;
ALTER TABLE issuance_invitations ADD COLUMN registering TEXT;
UPDATE issuance_invitations SET void = 1 WHERE response IS NULL;

PRAGMA user_version = 8;
