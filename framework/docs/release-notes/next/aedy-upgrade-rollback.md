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
- **A home file that is not the move's own is never taken for its
  replacement** (aweb-aedy). An upgrade killed between a row's rename into the
  home and its checkpoint left the row `backed`, and a rollback moved whatever
  was there out of the home, so someone else's file put there in between was
  lost. The journal now records each row's replacement digest before the
  rename, over every entry a rollback would move (paths, types, permission
  bits, bytes and link targets). A rollback or a resumed move takes the home's copy for the
  replacement only when it matches. Otherwise, or for a row of an older
  journal with no digest, the row is kept with the backup, the staging and
  the receipt, and the rollback is retained. The receipt-bearing
  `instance.json` with no backup and no staged record is taken for the
  original only while its row is `pending`; once `backed` or `placed` it is
  kept.
- **A provider home's interrupted upgrade keeps its recovery state**
  (aweb-aedy). A retry is refused (retire and spawn again), as before, and
  now leaves the partial upgrade receipt, the staging and the previous
  history as they were, instead of removing them; the retirement receipt is
  never rewritten from the copy in the home's staging.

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
