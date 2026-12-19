## Fixed

- **Cross-registry mail and chat addressing (`aweb mail send --to-address`,
  `aweb chat`)**: when sending to an address whose domain is not held by the
  caller's own pinned registry (404), the client now discovers the recipient
  domain's registry via strict external-registry verification
  (`StrictFederationExternalResolver`), binds `to_did` and `to_stable_id` in
  the signed payload before sending, and refuses before sending with a plain
  error naming the address and the registries asked when no registry holds the
  address.
