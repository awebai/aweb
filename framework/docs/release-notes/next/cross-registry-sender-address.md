## Fixed

- **A mail to another organisation signs the sender's team address
  (`aweb mail send --to <domain>/<name>`)**: a team member with no address of
  its own now signs `<team domain>/<alias>` in the signed payload's `from`
  when the recipient's address is in another namespace. This is the name the
  service gives the sender, and the service refused a federated mail that
  signed the did:key there (`Federation signed_payload from does not match`).
  A mail inside the team's own namespace signs the same bytes as before.
- Not changed: a member with no did:aw still cannot open a conversation on
  another server; the receiving service answers `local_sender_route_mismatch`.
  Such a first mail needs a sender with a did:aw and a published address.
