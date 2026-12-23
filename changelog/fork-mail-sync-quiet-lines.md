- In this fork, `aweb mail sync` prints the quiet thread lines (an agent's
  state, points, title or thinking, signed with `thread_line`), which no event
  says on a service that has them. Live, they come from the person's passive
  stream of mail changes, as a resolve does. After a time offline, the
  catch-up reads the list of threads to its end, one request for each 100
  threads, and then each thread whose newest quiet line is newer than the
  cursor, or whose agent works. On a service with no thread lines nothing
  changes.
