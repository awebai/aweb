## Added

- **A spawn's rollback marker names the spawn and says whether it sent a
  launch.** The marker a failed spawn's rollback leaves in a home it keeps
  (`.oats-rollback-incomplete.json`; `rollbackIncomplete` in the status row
  and in a retire plan's `facts`) gains `spawn`: `idempotencyKey`, the
  `--idempotency-key` the spawn was given or `null`, and
  `launchDispatched`, `true` once the spawn had sent a launch to tmux or a
  session provider, whatever came of it. A caller that started the spawn
  can tell a home its own start left from one another start left under the
  same name, and a home that cannot have run from one that may have.
  `cleanup.launched` is not that word: it is `false` on paths where a launch
  was answered. A marker written otherwise has no `spawn`. Nothing reads
  the field in the kernel, and no other field changes. See
  [Hooks](../capabilities.md).
