- `aweb mail sync` now answers each send that it took also when a signal ends
  it. The mail that it is sending at a SIGTERM gets its `sent` line, or
  `unknown_outcome` when the service gives no answer in 2 seconds, and a send
  that waits is answered `not_sent`. Before, the process ended at once in the
  middle of the send, with exit status 143 and no line, so the program could not
  tell whether the mail went.
