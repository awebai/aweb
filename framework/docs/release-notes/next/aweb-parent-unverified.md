## Fixed

- **`aweb mail show --json` / `aweb mail threads --state --json`**: a parent
  line whose sender cannot be checked now (DNS, the registry's route, its
  refusal or its rate limit) no longer reads as "no parent" with nothing to
  say why. The thread keeps its last verified parent, or none, and the
  `thread` object of every output of the thread state has
  `parent_unchecked` (`message_id`, and `reason`: `registry_limited` or
  `registry_unreachable`); the text says so under the parent. `thread.unknown`, the questions and the thread's
  acts are untouched. A person's list of many child threads of one agent
  asks the registry once for each exact status request, not once for each
  thread. See `docs/aweb-threads.md`.
