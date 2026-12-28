- `aweb mail state waiting` names what the thread waits for:
  `--on thread:<conversation_id>`, `agent:<name>` or `task:<slug>`, and the
  note is optional. The line's second line is `on: <kind>:<id>`. It refuses,
  before any send, a waiting line with no `--on` or with `--on task:none`
  (`waiting_names_nothing`), another form (`waiting_on_invalid`), the thread
  itself (`waiting_on_itself`), the person (`waiting_on_person`: ask a
  question instead; `person_check_unavailable`, exit 75, when `aweb who`
  cannot tell the person now), and `idle` with `--on` (`idle_names_nothing`). The
  thread state (`mail show --json`, `mail threads --state --json`) gives
  `state.on`, or `null` (also for `on: task:none`).
