- `aweb mail resolve <id> --dropped "<why>"` on a thread that is resolved
  already sends the `dropped: <why>` line, and says so; the thread stays
  resolved, with no second resolve. The same command again sends no second
  line. Before, it printed the thread's state, sent nothing and exited 0.
