- This fork after the merge of upstream `aweb-v0.1.1` (c0c11e37): `aweb mail
  sync` stays this fork's own, and it has no `withheld` line. Upstream's sync
  reports a mail that it cannot verify or read as a `withheld` line with no
  content; this fork's sync still prints such a mail whole, with its
  `verification_status` (`failed`, `identity_mismatch`, `unverified`) beside
  it, and it does not stop on it. Whether it should withhold that content too
  is a change of its own, after this merge.
