## Added

- **`aweb-org.yaml` names the soul of a team's warm coordinator.** A team takes
  `warm-coordinator: <soul>`, one of its `souls:`: the coordinator that
  `aweb coordinators` keeps running for the person's next message. The kernel
  starts nothing by it: the definition that it reads has the team's
  `warmCoordinator`, the soul's name or `null`. `aweb org check` reads that soul
  with the others, from this host's cache only: it fails when its `soul.yaml`
  does not say `threads: { topLevel: true }`, and says "Not checked" when this
  host has not read it
  ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)). A
  file with the key is refused as a whole by an earlier aweb: add it only when
  every machine that reads the file runs this release.
