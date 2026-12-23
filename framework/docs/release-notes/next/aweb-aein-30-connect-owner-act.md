## Changed

- **On an owner's act the seat's connect names the act**
  (`aweb.messaging`). A start given `--owner-act` passes the act's file to
  the seat's `team connect` as it does to its `accept-invitation`
  (`--owner-act`), so a connect the team's server refuses because the
  seat's name is held leaves its code for the machine that handed the act.
  A start on no act passes nothing more. It needs a client whose guarded
  `team connect` takes `--owner-act`: an older client refuses the flag and
  such a start fails at its connect. See
  [the start's steps](../aweb-messaging.md).
