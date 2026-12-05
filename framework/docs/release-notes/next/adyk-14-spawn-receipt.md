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
  and the receipt the marker holds kept. A group that survives SIGTERM and
  SIGKILL is never taken as stopped: nothing is undone, and the home keeps
  the group's record and the receipt. A kernel that cannot read its own
  process scope, and a home on a session provider, refuse such a capability
  with `E_CAPABILITY_INCOMPATIBLE` before any hook, `details.why`
  `process-scope` or `placement`. Hooks that do not opt in run as before.
  See [The spawn receipt](../capabilities.md#the-spawn-receipt).
- **A home that bears a spawn receipt is written durably for its whole life.**
  Its capability row records `spawnReceipt: true`, and every write of its
  marker and its record is synced, decided by their writers from the rows:
  the commit point removes the marker only once the record is durable, and a
  retire's lineage repair never writes such a record in place. An
  `oats instance upgrade` of such a home, and its undo, keep the row and swap
  the record durably, never leaving the home without one. Every other
  home is written as before. A retire of such a home refuses a recorded group
  whose leader is gone and that still has members, as it refuses one it
  cannot read.
