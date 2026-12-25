## Changed

- **A Codex agent comes back in its own conversation.** `session start
  --resume`, `--continue` and the machine sweep `session resume` now resume a
  Codex home with Codex's own `codex resume <id>`, the launch's options kept
  and the notice as its prompt, instead of a fresh start with reason
  `resume-unproven`. The conversation is the home's newest Codex rollout
  (cwd the home, since the home was made, never a helper's: `codex exec`,
  Codex serving MCP or a subagent), found as Claude's and pi's are.
  Only Antigravity still starts fresh (`resume-unproven`).
