- A parent line whose sender cannot be verified now no longer reads as "no
  parent" with nothing to say why. The thread keeps its last verified parent,
  and the new `thread.parent_unverified` (`message_id`, `status`
  `verification_stale`, and `http_status` when the failed read was an HTTP
  answer; `null` when nothing is pending) names the line in every output of
  the thread state (`aweb mail show --json`, `aweb mail threads --state
  --json`, and the answers of ask, answer, withdraw, resolve and reopen); the
  text says so under the parent. `thread.unknown`, the questions and the
  thread's acts are untouched. A definite answer that the sender is not the
  agent leaves the line as ordinary mail.
