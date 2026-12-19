## Fixed

- **`aweb mail send --parent <id>` / `aweb mail ask --parent <id>` (opening a
  new thread)**: the client now sends `parent: <id>` first as the opening mail
  with the subject, and then sends the message or question into that
  conversation, so a child thread never appears at the top level before moving
  under its parent. Output (`message_id`, `conversation_id`, text and `--json`)
  is unchanged. If the second send fails, the error names the `conversation_id`
  and instructs the caller to continue with `--conversation-id <id>` instead of
  re-running the opening command.
