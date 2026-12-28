## Fixed

- **A seat's start no longer fails when its founder home is busy for a
  moment** (`aweb.messaging`). The founder's guarded admission
  (`aweb id team add-member --founder-home`) waits up to 15 seconds for a
  founder home that another run holds, as a person's signed read does for
  moments. Before, one try refused, and the start stopped with
  `seat_binding_unavailable`. See
  [A team whose key is held elsewhere](../aweb-messaging.md#a-team-whose-key-is-held-elsewhere).
- **`aweb retire` settles a founder home's admission that did not end.** A
  start that stopped with its admission `intended` left a home that every
  retire kept (`seat_admission_unsettled`). Retire now runs the same
  admission again, which answers from the founder home's record of that
  attempt, and removes the member it names. It runs only a request that is
  the bytes the receipt pins. An answer that does not settle it keeps the
  home. See [Retire](../aweb-messaging.md#retire).
