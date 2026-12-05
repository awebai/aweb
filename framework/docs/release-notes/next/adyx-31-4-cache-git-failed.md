## Fixed

- **An offline read no longer reports a cache git could not read as a missing
  commit** (aweb-adyx.31.4). When git fails on this host's cache (an exit status
  other than "no such commit", a signal, git that cannot start, or output over
  its budget), an offline read, including org check's read-only one, answers
  `E_REMOTE_UNREADABLE` with reason `git-failed` and the exit status, signal or
  start error, instead of `not-cached`; a read the command cancelled answers
  reason `unknown` with `cancelled: true`. The reason comes from git's exit,
  not its wording. An online read still fetches and repairs the cache as
  before.
