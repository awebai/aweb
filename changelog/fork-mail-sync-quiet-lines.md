- In this fork, `aweb mail sync` prints the quiet lines of a thread (an agent's
  state, points, title and thinking lines, with the signed field
  `thread_line`), live and after a time offline. A service with thread lines
  makes no event for them and does not move their thread in the list, so a sync
  of before this release does not see them there: **a program that keeps a
  person's mail needs this client before the person's agents send with it.** The
  `mail` line of such a mail is the same as before. A start with `--since` reads
  the whole list of threads, one request for each 100 threads. The first
  start after an older client prints the quiet lines that the older one missed,
  from that client's own cursor. On a service with
  no thread lines nothing changes.
