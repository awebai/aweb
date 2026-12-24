- `aweb mail sync` answers each send that it took also when it ends. After
  stdin EOF it still sends what it took. At SIGTERM a send that waits is
  `not_sent`, and the mail that it is sending has 2 seconds for the service's
  answer, and is `unknown_outcome` without one. The process also ends with the
  process that started it.
