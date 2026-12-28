## Fixed

- **`aweb mail show --json` / `aweb mail threads --state --json`**: a parent
  line whose evidence cannot be got now (DNS, the registry's route, its
  refusal or its rate limit) no longer reads as "no parent" with nothing to
  say why. Beside `parent_conversation_id`, the `thread` object of every
  output of the thread state has `parent_source_id`, the last verified
  parent line, whether it set or cleared the parent, and `parent_check`
  (`message_id`, `status` `unavailable`) for a newer line whose evidence
  could not be got. Both are absent when they have no value; the parent and
  its source stay, a later verified line removes the check, and the text
  says so under the parent. `thread.unknown`, the questions and the thread's
  acts are untouched. A person's list of many child threads of one agent
  asks the registry once for each exact status request, not once for each
  thread. See `docs/aweb-threads.md`.
- **`aweb mail send --parent` / `aweb mail ask --parent`**: when the agent's
  check of itself cannot be made now, nothing is sent, and the command exits
  75 with `parent_check_unavailable`, apart from the definite
  `parent_requires_agent` (exit 2): run the same command again.
- **`aweb mail show --json` / `aweb mail threads --state --json`**: a parent
  that the client drops because it would close a loop now has `parent_check`
  with the status `cycle`, naming the dropped line, and keeps its
  `parent_source_id`. No parent and no `parent_check` is a verified clear;
  any `parent_check` is not a clear.
