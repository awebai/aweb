## Fixed

- **`aweb mail threads` lists unread threads fast.** To leave an agent's
  lines out of each row's unread count and last line, it read each thread
  with unread mail whole, and checked each mail's sender with a fresh read
  of the team roster: about 0.5 s for each row on a local service, 2.7 s on
  the hosted one (100 unread rows of the person: 271 s). It now walks the
  unread inbox once, and reads a thread's newest mails only when its last
  line looks like a line; a thread that the walk cannot settle is read
  whole, as before. It reads the newest mails of 8 threads at a time; these
  reads check no sender, and a whole read stays one at a time. The rows are
  the same. On a local service, 100 unread threads of 10 mails: 57.5 s
  before, 0.39 s after when the threads end with a message, and 1.1 s when
  each ends with a line (5.9 s with one thread at a time).

## Changed

- **The identity check of a team member's mail keeps one roster read for
  10 seconds.** The `aweb` client checked each mail from a team member
  against a fresh read of the whole team roster. It now keeps one fresh
  read for 10 seconds, per team and per identity, and checks that run at
  the same time share it. A member removed from the roster reads as a
  member for at most those 10 seconds. A sender that the kept read does not
  list makes the client read the roster again at once, and a failed read is
  never kept: it is `verification_stale`, as before. `aw` (`cli/go/awid`)
  is unchanged.
