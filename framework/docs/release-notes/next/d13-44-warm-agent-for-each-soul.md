## Added

- **`warm-coordinator` of a team in `aweb-org.yaml` takes a list of souls.**
  `warm-coordinator: <soul>` stays valid. With `[<soul>, <soul>]`,
  `aweb coordinators` keeps one agent of each soul running for the person's
  next message. Each is one of the team's `souls:`, named one time, and no two
  have the same last name. The definition that the kernel reads has the team's
  `warmCoordinators`, every soul in the file's order, beside `warmCoordinator`,
  the first or `null`. `aweb org check` answers for each of them, with the same
  two keys on the team's row
  ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)). A
  file with a list is refused as a whole by an earlier aweb: write a list only
  when every machine and every running agent has this release.
- **`aweb.threads` says what the warm agent of a soul does,** under "The warm
  agent". The task of such an agent, which the client writes, says only that it
  is one, so an organisation that gives its souls other thread rules says it in
  those.
