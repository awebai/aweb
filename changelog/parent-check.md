- A parent line whose evidence cannot be got now no longer reads as "no
  parent" with nothing to say why. Beside `thread.parent_conversation_id`,
  every output of the thread state (`aweb mail show --json`, `aweb mail
  threads --state --json`, and the answers of ask, answer, withdraw, resolve
  and reopen) has `parent_source_id`, the last verified parent line, whether
  it set or cleared the parent, and `parent_check` (`message_id`, `status`
  `unavailable`) for a newer line whose evidence could not be got; both are
  absent when they have no value. The parent and its source stay, a later
  verified line removes the check, and the text says so under the parent.
  `thread.unknown`, the questions and the thread's acts are untouched. A
  mismatch of the sender or the responsible person leaves the line as
  ordinary mail.
