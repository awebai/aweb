<<<<<<< HEAD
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
=======
- Behaviour change: in a thread with the person, an agent's `aweb mail resolve` is refused while the thread's matter is open, before the resolve is sent (exit 2, nothing sent): a thread under it that is not resolved (`open_children`), or, when the thread names no Task, a point of the list that the app's pin shows that is not done (`open_points`); `--json` lists what is open beside the error. `aweb mail resolve <id> --dropped "<why>"` first sends the line `dropped: <why>` and then resolves; a newer `dropped: ` or `moved: ` line of the thread's agent than the person's newest message lets the resolve pass. The person's own resolve and a thread between two agents are not checked. A released client sends such a resolve without a check; this client refuses it. See `docs/mail-and-chat.md`, "A resolve while its matter is open" (aweb-aegn.10).
>>>>>>> origin/one-organisation
