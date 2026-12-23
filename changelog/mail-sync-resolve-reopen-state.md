- `aweb mail sync` prints an agent's resolve and reopen of a thread at once,
  with the thread's state. After the `mail` line of a verified resolve or
  reopen notice, it prints the thread's `thread` line again with `thread`,
  the state that `aweb mail threads --state --json` prints (its parent fields
  too). A notice that fails its check stays a `withheld` line with no state.
