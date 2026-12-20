- A parent line whose sender cannot be checked now no longer reads as "no
  parent" with nothing to say why. The thread keeps its last verified parent,
  and the new `thread.parent_unchecked` (`message_id`, `reason`) of
  `aweb mail show --json` and `aweb mail threads --state --json` names the
  line, with the HTTP status of the failed read when there is one; the text
  says so under the parent. `thread.unknown`, the questions and the thread's
  acts are untouched. A definite answer that the sender is not the agent
  leaves the line as ordinary mail.
