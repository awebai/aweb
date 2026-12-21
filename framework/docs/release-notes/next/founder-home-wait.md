## Fixed

- **A seat's start no longer fails when its founder home is busy for a
  moment** (`aweb.messaging`). The founder's guarded admission
  (`aweb id team add-member --founder-home`) waits up to 15 seconds for a
  founder home that another run holds, such as a person's signer while it
  opens. Before, one try refused, and the start stopped with
  `seat_binding_unavailable`. See
  [A team whose key is held elsewhere](../aweb-messaging.md#a-team-whose-key-is-held-elsewhere).
