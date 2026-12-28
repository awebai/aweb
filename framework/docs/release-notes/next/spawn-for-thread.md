## Added

- **`aweb spawn --for-thread <conversation_id> --thread-title <title>`**
  prepends a parent-thread block at the top of the spawned agent's task (naming
  the parent thread ID, the exact `--subject "<title>" --parent <conversation_id>`
  command, and the rule not to open a thread with the person without `--parent`),
  and sends the `starting: <name> | <title>` quiet line in `<conversation_id>`
  with that same title once the spawn succeeds. `--thread-title` is required
  with `--for-thread` and refused without it. Unknown flags under `--for-thread`
  are refused before calling the framework, a failed spawn sends nothing, and
  `--preview` shows the block and the line it would send without sending
  anything. Without `--for-thread`, `aweb spawn` behaves unchanged.
