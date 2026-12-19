## Added

- **`--parent <conversation_id|none>` on `aweb mail send` and `aweb mail
  ask`** gives a thread its parent thread, as the `parent: <conversation_id>`
  line that `docs/aweb-threads.md`, "The parent of a thread", defines. On a
  thread that exists, `aweb mail send --conversation-id <id> --parent <parent>`
  with no body sets it, and `--parent none` clears it. `aweb mail show --json`
  and `aweb mail threads --state --json` give the parent as
  `parent_conversation_id` of the thread. See `docs/mail-and-chat.md`.
