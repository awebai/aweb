## Changed

- **A Codex home goes on in its last conversation.** `oats start --resume`
  and `--continue` bring a Codex home back with `codex resume <id>`, as they
  do for Claude Code and pi. Before, a lost Codex home started a fresh
  conversation (`resume-unproven`) and `--continue` was refused. Antigravity
  still starts a fresh one
  ([execution-targets.md](../execution-targets.md)).
