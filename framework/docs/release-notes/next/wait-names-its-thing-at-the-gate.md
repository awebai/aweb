## Changed

- **The stream bridge never leaves a thread with a wait that names nothing**
  (`aweb.messaging`). At the end of a turn, the gate passes a waiting thread
  only when its `waiting` line names what it waits for (`state.on`, in the
  client's forms), and only such a line is sent again. A wait that names
  nothing (an old bare `state: waiting`) is no state now: the agent gets the
  gate's one extra turn to name it, and after that turn the bridge sends
  `state: idle`. When the client refuses the line that the gate sends again
  (exit 2: an old `on: agent:<the agent itself>`, say), that is no state
  too, unless the thread is resolved or a question is open in it. Before,
  the gate sent an old bare wait again, which `aweb mail send` now refuses,
  so the thread lost its waiting state. See
  [The stream form](../aweb-messaging.md#the-stream-form). An agent that
  runs gets it with a refresh.
