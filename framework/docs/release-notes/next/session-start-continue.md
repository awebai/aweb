## Added

- **`oats start <instance> --continue`** starts a stopped agent again in its own last
  conversation (Claude and pi, in tmux). Until now a stopped agent always began a new
  conversation: `--resume` is only for a session that was lost. When there is no conversation to
  continue, it is refused `E_CONTINUE_UNAVAILABLE` and starts nothing. `oats session start
  --continue --home <abs>` is the same by home.
