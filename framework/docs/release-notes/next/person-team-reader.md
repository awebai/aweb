## Added

- **A seat's team can be read by the bound person** (`aweb.messaging`).
  `team_reader_home` is now optional. Without it, the start reads the
  team's signed server record as the enrollment's person, a member of the
  team, through their selected sign-in (`id team show-server --human`),
  and the binding names `reader_home: null`. This is the read for a hosted
  team that only the person, not the machine, belongs to. See
  [the start's steps](../aweb-messaging.md).
