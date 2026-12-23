- `aweb mail resolve` is refused, in a thread with the person, while its
  matter is open, and nothing is sent: `open_children` when a thread that the
  client sees and is not resolved names it as its parent, then, when the
  thread names no Task (`task: ` slug), `open_points` when the list that the
  app's pin shows has an item that is not done (the client reads the list as
  the app does; the shared cases are `docs/vectors/points-v1.json`).
  `--json` lists the children
  or the points beside the error. A `dropped: ` or `moved: ` line of the
  agent that is newer than the person's newest message lets the resolve
  pass. `aweb mail resolve --dropped "<why>"` sends that line and then
  resolves (`dropped_reason_invalid` for an empty reason, more than one line
  or more than 120 characters). `dropped: ` is a thread line, and the thread
  state gives the newest one as `dropped`, or `null`.
