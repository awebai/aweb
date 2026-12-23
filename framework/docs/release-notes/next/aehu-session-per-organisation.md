## Fixed

- **A second organisation on one machine can start its first agent.** All
  organisations' directories put their agents in one tmux session,
  `aweb-agents`, but each directory names its own agents. A second
  directory's `aweb spawn aweb-agent` was refused with `tmux window
  "aweb-agent-1" already exists`. Each directory now has a session of its
  own: `aweb-agents-` and 8 hex digits of the SHA-256 of its real path. An
  agent already running keeps the session it was started in. See
  [`aweb-org.yaml`](../workspaces.md#aweb-orgyaml-an-organisations-directory).
