## Fixed

- **A viewer loses no `C-b` when keys arrive in one piece, on tmux 3.4 and
  later** (#1502). tmux before 3.7 took keys that a slow line held back and
  then gave at once for a paste: of `x`, `C-b` and `c`, the agent read `xc`.
  A detach key and `Shift+PageUp` went to the agent in the same way. Every
  viewer, the Desktop's too, now sets `assume-paste-time 0` on its own
  session. On tmux before 3.4 nothing changes: there tmux does not read the
  marks of a paste, and needs its guess
  ([Execution targets](../execution-targets.md)).
- **The Desktop's session resume leaves no file behind** when the Desktop ends
  in the moment after it started the sweep: the files that take the sweep's
  output have no name on disk any more when it starts.
