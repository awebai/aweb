## Changed

- **`status` says when an agent's program has ended.** An agent whose Claude,
  Codex or pi ended on its own read `idle`, like one that was stopped, while
  nobody answered what was sent to it. It now reads `ENDED`, with one line under
  it that says so and how to start it again. The JSON is as before
  (`sessionEnd: "exited"`).
