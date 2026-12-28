- `aweb refresh --when-quiet` restarts an agent at most once in 24 hours when its
  client is its only old part. Each build of aweb is another client, so each merge
  made every quiet agent restart again after an hour. `aweb refresh AGENT` still
  brings a new client at once.
