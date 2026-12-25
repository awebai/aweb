-- The key exact DNS names for the domain, while it is not the stored
-- controller. Reading DNS records it and never changes the controller
-- (docs/id-certificates.md, "Namespace continuity and replacement"); while it is
-- set, no write that the stored controller signs is taken.
ALTER TABLE {{tables.dns_namespaces}} ADD COLUMN dns_controller_did text;
