## Changed

- **A Codex row says whether it works.** `activity` on `oats status --json`
  and `oats server roster --json` rows was always `null` for a Codex home. It
  now reads `"working"` or `"idle"` from Codex's own rollout, the conversation
  a resume continues: its last `task_started`, or its last `task_complete` or
  `turn_aborted`, since the row's `startedAt`. A rollout with no turn event to
  read is `null`, never `"idle"`. A helper Codex runs in the home (`codex exec`,
  Codex serving MCP, a subagent) is never the agent's conversation, for its
  row or its resume. No hook is installed in the Codex home.
