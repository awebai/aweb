## Fixed

- **An example of `memory help` runs with the agent's own soul in it, or with
  `--soul` left out** (`aweb.memory`). The examples are the session reader's
  own, and they may have `--soul <soul>`, which `memory sql` refused with only
  its usage. It now takes `--soul` with the agent's own soul, which changes
  nothing: the query holds to that soul in each case. Another soul is still
  refused, and the message says what to write. The last line of `memory help`
  says to leave `--soul` out ([The session reader](../session-reader.md)).
