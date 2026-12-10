## Added

- **`status --json` says what a Claude agent is doing without oats.core's
  hooks:** `activity` is `working` or `idle`, and `waitingOnYou` is set while
  it waits for a person, with the producer `claude`. They are read from what
  Claude Code says of itself while it runs. Plain `status` shows the wait on
  its `!` line. An interrupted turn no longer reads `working`
