## Changed

- **A start on an owner's act that a hosted team's service refuses leaves
  no home** (`aweb.messaging` retire). When a machine starts an agent on its
  owner's signed act (`oats spawn --owner-act`) in a hosted team and the
  service does not admit the seat, the start's rollback used to keep the
  home (`seat_admission_unsettled`), and the owner's next start of that
  name was refused `E_INSTANCE_NAME_TAKEN`. Retire now asks the seat's own
  record whether it was admitted (`aweb id team accept-invitation
  --outcome`, which sends nothing): `not_admitted` removes the home, and
  the invitation file the start wrote for the seat;
  `admitted` releases the member through the team's service; anything else
  keeps the home as before. A seat that no act started, and every team that
  is not hosted, retire exactly as before. Needs a client that has
  `--outcome`; with an older one the answer is an error and the home is
  kept. See [Retire](../aweb-messaging.md#retire).
