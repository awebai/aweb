- `aweb mail sync` prints an agent's resolve and reopen of a thread at once,
  with the thread's state. After the `mail` line of a verified resolve or
  reopen notice, it prints the thread's `thread` line again with `thread`,
  the state that `aweb mail threads --state --json` prints (its parent fields
  too). While a state that it cannot read is owed, `synced` lines have no
  `cursor`, so a start from the last cursor gets the notice again; the
  process reads it again before each `synced` line and in each catch-up,
  and gives it up after 10 minutes. A notice that fails its check stays a
  `withheld` line with no state.
- `aweb mail sync` says when the service refuses its stream of mail changes
  for good, rather than ending as if it failed: one last `error` line with
  code `changes_refused` and the HTTP `status` (or the `reason` of a closed
  stream), and exit code 77; nothing is printed after it. A `withheld` line of a resolve or reopen notice
  whose check found no contradiction (`unverified`, `verified_legacy`) has
  `"notice": true`; one whose signature fails or whose signer is not the
  named sender never has it.
