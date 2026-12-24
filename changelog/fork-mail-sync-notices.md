- In this fork, `aweb mail sync` prints an agent's resolve and reopen of a
  thread at once. A thread-state notice is never unread, so no event says
  it; the sync now also follows the person's passive stream of mail changes,
  and for a verified resolve or reopen notice prints the notice's `mail` line
  and then the thread's `thread` line with `thread`, the state that
  `aweb mail threads --state --json` prints (its parent fields too). A hint
  for any other mail waits up to 300 ms for the event stream and is then
  read once, and prints its line. When the service refuses that stream for
  good, one `error` line with the code `notices_stopped` and no `id` says so,
  and the rest of the sync goes on.
