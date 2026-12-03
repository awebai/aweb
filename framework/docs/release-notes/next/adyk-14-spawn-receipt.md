## Added

- **A spawn hook may publish its receipt while it runs** (aweb-adyk.14,
  feature `hook-receipt`). A capability that declares `"spawnReceipt": true`
  has its spawn hook run in a process group of its own, handed fd 3 for
  frames `{"seq": n, "receipt": {…}}` and fd 4 for the kernel's acks. Each
  frame replaces the capability's meta, is written into the home's marker
  durably (file fsync, rename, directory fsync) and only then acknowledged,
  so a spawn killed at any point leaves the retire hook the receipt the
  marker holds: the last acknowledged one, or one frame ahead of it. A
  refused frame, a failed write, the time limit or a group member left
  behind is a required failure with `contract: "receipt"`, its group ended
  and the committed receipt kept. A kernel that cannot read its own process
  scope, and a home on a session provider, refuse such a capability with
  `E_CAPABILITY_INCOMPATIBLE` before any hook. Hooks that do not opt in run
  as before. See
  [The spawn receipt](../capabilities.md#the-spawn-receipt).
