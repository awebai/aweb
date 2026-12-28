- At the merge of `aweb-v0.1.1` (c0c11e37), `aweb mail sync` keeps its form and
  has no `withheld` line: it prints a mail that it cannot verify or read whole,
  with its `verification_status` (`failed`, `identity_mismatch`, `unverified`)
  beside it, and does not stop on it. The change after this merge withholds
  such a mail (`fork-mail-sync-withheld`).
