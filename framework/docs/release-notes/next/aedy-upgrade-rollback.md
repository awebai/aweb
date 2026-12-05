## Fixed

- **A retry after a rollback that could not finish rolls back, and never
  completes the move over a mixed home** (aweb-aedy). An upgrade's rollback
  now records its direction in the staging's journal and its progress row by
  row, and the upgrade's receipt records `rollback` checkpoints (intent, rows,
  history, baseline, completed). A retry with the same `--idempotency-key`
  finishes the rollback from the first step not recorded. It used to resume
  forward over stale phases and answer `complete` while restored module and
  skill roots stayed old. The staging is removed, and seen to be gone, before
  the receipt. The journal is `api: 2`, which an older kernel refuses to resume.
  See [the Desktop CLI API](../desktop-cli-api.md).

## Changed

- **Rollback answers say whether the home was rolled back whole.** A failed
  upgrade whose rollback completes keeps its error and adds
  `details.rolledBack: true`. A retry that completes a rollback answers
  `E_MATERIALIZE_HOME`, `details.why: "rollback"`, `rolledBack: true`. A
  retained rollback carries `rolledBack: false`. An absent `rolledBack` means
  false.
- **A partial upgrade left by an earlier kernel with no effect outside the
  home is rolled back by a retry,** instead of being resumed forward. One with
  a hook that succeeded, or whose outcome is uncertain, is finished forward as
  before.
