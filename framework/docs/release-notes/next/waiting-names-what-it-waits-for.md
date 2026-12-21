## Changed

- **The stream bridge keeps what a waiting thread waits for**
  (`aweb.messaging`). When the gate sends a thread's `waiting` line again at
  the end of a turn, it sends its second line too, `on: <kind>:<id>`, from
  the thread's state (`state.on`). The gate's notice names
  `aweb mail state waiting --on`, and so do the bridge's rules for the
  agent. See [The stream form](../aweb-messaging.md#the-stream-form).
