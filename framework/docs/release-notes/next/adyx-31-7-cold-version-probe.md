## Fixed

- **An offline read whose git cannot run now says so** (aweb-adyx.31.7). The
  first git an offline read of this host's cache runs is its version probe.
  When that probe failed, the read reported it through the generic remote
  classifier: a missing git (one that cannot start) was `E_REMOTE_UNREADABLE`
  with reason `unknown`, and an ordinary exit or signal was `unknown` or
  `killed`. It now answers as a failed cache git does, `E_REMOTE_UNREADABLE`
  with reason `git-failed` and the exit status, signal or start error (for
  example `start: "ENOENT"`). A probe the command cancelled now answers
  reason `unknown` with `cancelled: true`, where it had no `cancelled`; a
  probe the deadline ended is still `timeout`. A version probe that succeeds
  is unchanged: an old git on a partial cache is still `old-git` in a
  read-only offline read, and `not-cached` in an ordinary offline one. An
  online read is unchanged.
