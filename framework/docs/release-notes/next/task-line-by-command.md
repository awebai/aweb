## Added

- **The thread's task line by command.** `aweb mail send` and `aweb mail ask`
  take `--task <slug|none>`, which sends the thread's `task: ` line beside
  the mail, after the parent line: a new thread with `--parent` gets the
  parent line, the task line, then the mail; with no parent the mail opens
  it and the task line follows; in a thread that exists the lines come
  before the mail, and `mail send --conversation-id <id> --task <slug>` with
  no body sends the line alone. A value of another form is refused
  `task_invalid` (exit 2, nothing sent). `--json` names the lines that went
  in `lines_sent`. Under `--message-id` the task line has an ID derived from
  the mail's, so a retry writes it once
  (the aweb repository's `docs/mail-and-chat.md`, "Questions in a thread").
- **`aweb mail state working --conversation-id <id>`** sends `state: working`,
  for work that no mail of the person started; it takes no note and no
  `--on`.
- **`aweb spawn --for-thread <id> --thread-title <title> --for-task <slug>`.**
  The Task goes into the new agent's `## Parent thread` block, whose command
  opens its thread with `--parent <id> --task <slug>`. The framework's record
  of the tie does not change: it gets the title tie without `--for-task`.

## Changed

- **An agent's mail that writes a command's line by hand is refused**
  (exit 2, nothing sent), in `aweb mail send`, `reply` and `ask`, when its
  first line is `task: ` (`task_line_by_hand`: use `--task`), `parent: `
  (`parent_line_by_hand`: use `--parent`), `state: working`
  (`working_line_by_hand`: use `aweb mail state working`) or `state: read`
  (`read_line_by_hand`: the stream bridge's alone). Only the first line
  counts, so an `agent: ` line with its `task: ` line goes; the person's
  mail is never refused. The stream bridge's own working and read lines go
  (`aweb.messaging`): a bridge that runs with an older client is not
  changed, and an agent that runs gets the new bridge with a refresh. See
  [The stream form](../aweb-messaging.md#the-stream-form).
