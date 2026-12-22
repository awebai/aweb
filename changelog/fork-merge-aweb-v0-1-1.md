- This fork after the merge of upstream `aweb-v0.1.1` (c0c11e37): `aweb mail
  sync` stays this fork's own, and at this merge it has no `withheld` line.
  Upstream's sync reports a mail that it cannot verify or read as a
  `withheld` line with no content; this fork's sync then still printed such a
  mail whole, with its `verification_status` (`failed`, `identity_mismatch`,
  `unverified`) beside it, and did not stop on it. The change after this
  merge withholds it too (`fork-mail-sync-withheld`).
