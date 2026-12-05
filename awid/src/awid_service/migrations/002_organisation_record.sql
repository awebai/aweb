-- The applied signed organisation record (docs/awid-sot.md, "Organisation record wire").
ALTER TABLE {{tables.dns_namespaces}} ADD COLUMN organisation_record jsonb;
