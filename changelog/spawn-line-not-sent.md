- `aweb spawn --for-thread` says clearly when its agent line (`--doing`) or its
  starting line (`--thread-title`) was not sent into the thread, for example when
  the service refuses it (404) because the agent that spawns is not in that
  thread. One line on stderr has the code `thread_line_not_sent`, says that the
  new agent runs and that its tie to the thread holds, and gives the reason;
  `--json` adds `warning: {code, message}` with the same words. The spawn still
  succeeds (exit 0) and does not try again.
