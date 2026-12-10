## Added

- **`aweb retire <instance>` ends an agent.** Its wake registration is removed
  and its membership of the team revoked, and then its home is removed. Before,
  retiring a started agent always stopped with `seat_steps_unreconciled`. See
  [Retire](../aweb-messaging.md#retire).
