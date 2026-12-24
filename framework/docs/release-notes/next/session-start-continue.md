## Added

- **`oats start <instance> --continue`** / **`oats session start --continue --home <abs>`**
  starts a stopped local tmux home with its last recorded conversation (`--session <id>` for pi,
  `--resume <id>` for Claude and `claude-stream`), without changing `--resume`'s
  `E_RESUME_NOT_LOST` contract for lost-session recovery. Refuses with `E_CONTINUE_UNAVAILABLE`
  (and starts nothing) when no conversation is recorded, the harness is unproven, or the home runs
  on a session provider; `error.details.reason` says which. Keeps `E_LAUNCH_ENV_CHANGED` so a changed launch environment is never
  silently applied to a continued conversation.
