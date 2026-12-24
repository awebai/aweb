## Changed

- **A retire plan shows the home's quarantine marker, and its revision
  binds it** (`oats retire <instance> --plan --json`). `facts` gains
  `rollbackIncomplete`: the marker a rollback or a retire that did not
  complete left in the home, as the home's status row shows it, and `null`
  for every other home. A caller that decides from the marker which
  quarantined home it is looking at (a machine that clears only the home
  its own failed start left) applies with that plan's revision
  (`--plan-revision`, `--idempotency-key`), and the apply is refused
  `E_PLAN_STALE`, before any hook, when the home under the claim has
  another marker or none. No flag and no verb is new.

  Who sees a change: a client that compares a retire plan's `facts` key by
  key sees one more key. The revision of a home that has no marker is the
  one it had. The revision of a quarantined home's plan is another than an
  older kernel gave it, so a plan of such a home read under an older kernel
  is refused `E_PLAN_STALE` once after the upgrade, with the fresh plan.
  See [Retire](../desktop-cli-api.md#retire).
