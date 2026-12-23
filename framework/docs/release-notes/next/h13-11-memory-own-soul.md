## Changed

- **`memory sql` holds to the agent's own soul in code** (`aweb.memory`
  0.2.0). The command adds `--soul <soul>` to every query, with the soul of the
  agent's own record, so the tables have only the sessions of agents of that
  soul; the agent's text no longer asks for a `WHERE soul = …`.
  `memory sql --any-soul "<SELECT …>"` leaves it out, and the reader then gives
  what its own guard allows. `memory sql` refuses another soul in `--soul`, and
  `memory help` says all this in a line under the reader's own help. The start
  card does not change. **A session reader must now take `--soul` on `sql`** (the contract
  stays version 1): one that does not take it answers an agent only with
  `--any-soul`. Update the reader first
  ([The session reader](../session-reader.md)).
