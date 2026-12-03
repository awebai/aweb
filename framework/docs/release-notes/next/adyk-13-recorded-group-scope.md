## Fixed

- **A recorded process group is signalled only in the boot and process
  scope that recorded it** (aweb-adyk.13). A recovery ends a process group
  a killed command left (a spawn's worktree hook, an extra tree's hook, a
  worktree git step, a provider's command) by its recorded leader pid and
  start time. Those name a process only in the boot and PID namespace that
  read them: after a reboot, on a home moved or restored to another host,
  or in another PID namespace, a coincidence of pid and start time could
  end an unrelated process group with SIGTERM and SIGKILL. Every such
  record now carries its scope (`hookScope`, `gitScope`, and `scope` in a
  provider call's group record): on Linux the kernel's boot id and the PID
  namespace, on macOS the boot session id. A record from another scope,
  one with no scope (written by an earlier kernel), or one read where this
  host's scope cannot be read, is never signalled: the recovery refuses
  with `E_LIFECYCLE_BUSY`, keeps the record, and says the group "was not
  recorded in this boot and process scope"; end it by hand where it ran.
  A home left by a killed spawn or worktree add under an earlier kernel
  therefore needs that check by hand once
  ([capabilities.md](../capabilities.md)).
