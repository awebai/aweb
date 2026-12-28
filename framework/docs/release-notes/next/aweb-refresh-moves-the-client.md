## Changed

- **`aweb refresh` moves an agent's mail client to the running build's.**
  `aweb.messaging` now declares an upgrade hook. In an organisation directory,
  `instance upgrade --members` names the running build's client in the
  module's settings, and the hook checks that this client is there with its
  digest, runs, and reads the seat (`who --json`). The apply sets
  `AWEB_STANDING_CLIENT` for the next start. The seat, its binding, its
  receipt, its threads and its wake registration do not change. When a check
  fails, the module and the old client are kept, with the reason, and the rest
  applies. The plan's moving entry shows the change in `settings`, and
  `aweb refresh --plan` prints it under the module
  ([Upgrading](../upgrading.md#the-agents-client-moves-with-awebmessaging)).
- **The upgrade hook contract changes in two ways.** First: a hook gets the
  settings after the move in `OATS_SETTINGS` and the direction in
  `OATS_UPGRADE_DIRECTION`, and its apply may answer an optional `env`, only
  for names that its module's own launch contribution holds; any other name is
  refused, naming the module and the name, and the move rolls back whole, as
  for a hook that refused. Second: on an undo to a copy with
  no upgrade hook, the hook of the copy that it leaves runs; it must answer
  that it handles the undo, or the undo is refused whole
  ([The upgrade event](../capabilities.md#the-upgrade-event)).
- **A move keeps a spawn hook's launch environment.** A moving module with a
  spawn hook and no launch hook kept nothing of the launch environment that
  its spawn hook had contributed. It now keeps it, on the move and on its
  undo.
- **`aweb refresh` plans once more after a check that fails in the apply.**
  When the framework rolled the move back whole for one module's check, the
  refresh plans again; when that plan keeps the module, the rest applies.
  A retire after a move runs the client that the move set.
