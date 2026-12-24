- `aweb mail sync` prints `{"type":"replay"}` before a catch-up that starts
  again from nothing or goes back, since what follows can be mail that the
  program has: at a start with no `--since`, with one that is not a cursor of
  this person and team, or with one that holds nothing or is of a client that
  did not know quiet lines, and when the person's stream of mail changes skipped
  changes after its own cursor. The next `synced` line ends it. Before, only
  stderr said some of this.
