---
type: Lesson
title: Evidence freshness must survive lock waits
description: Moving a remote authority lookup out of a transaction must not move the freshness decision before the wait; carry the producer's original expiry across the lock wait and check it after acquiring the lock, never restarting a window on receipt, cache hit or lock acquisition. Evidence newly added to a signing path joins the final locked recheck through the same check function, and a success report comes only from a current read, completed retries included.
tags: [lesson, authority, freshness, concurrency, naapp, signing]
timestamp: 2026-10-21
---

Moving a remote authority lookup outside a transaction solves network work
under a row lock, but opens a gap between observing the evidence and using it.
A queued row lock can consume the whole freshness window. The two-phase check
ruled for capability links on 2026-10-21 came with binding conditions from the
security reviewer: freshness comes from the facts' own expiry, never from call
time plus a fixed window, or a cache hit could stretch staleness to twice the
window; and the second phase reads the clock after acquiring the lock, through
an injectable clock.

# How to apply

- Carry the producer's original, scoped evidence and its expiry across the wait.
  Check it locally at the point of locked use.
- Never start a fresh window on receipt, cache hit or lock acquisition; that
  silently extends evidence the producer never renewed.
- The test must show the operation really waited on the database lock, advance
  the evidence clock during that wait, and check that it refuses afterwards. An
  already-expired input misses the ordering question, and sleeping without
  proving the lock wait leaves it ambiguous.

The mechanisms are in `docs/page-links.md` and `docs/app-registry.md`; this
records the design rule. The same gap appears in
[lock order in authority and approval transactions](/aweb-expert/lessons/lock-order-in-authority-and-approval-transactions.md)
("recheck after every blocking wait").

# Adding new evidence to a signing path

`docs/id-certificates.md` already requires rechecking immediately before
signing, after the last wait. The rule is easy to apply to the evidence a path
already had and miss for the evidence being added. In the own-domain issuance
work, a key holder verified a new time-bounded mailbox statement on entry,
then awaited a standing read, a registry write and the store's write lock, and
signed without checking the statement again; the existing approval was
rechecked, the new statement was not. The same review found two commands
answering "registered" from a local marker, so a revoked or superseded ID would
still have been reported as registered.

- When adding any evidence to an issuance or signing path, add it to the final
  recheck after the last wait, under the lock. Use one check function for both
  the entry check and the locked check, so the two cannot drift.
- Report success ("registered", "enrolled") only after a current read at the
  person's pinned registry, taken outside the person's lock. This includes
  completed-retry and already-recorded paths, which are the ones that tend to
  answer from local state.
- Controls use real waits and real authority changes, each beside a
  still-valid neighbour that must still succeed: a second writer holding the
  store lock across the expiry (within its busy timeout, so no clock is
  replaced), revocation signed by the subject's own key, lost DNS, and a
  crossed registry selection.

Verified: the fixes 5e1f69cdda (locked recheck) and 33d5424b21 (current read
for register and enroll) are on `one-organisation`. Each control failing
before its fix, and again under a mutation that removes it, is the source's
report.

# Provenance

Harvested 2026-10-25 from seat `aweb-protocol-expert-pages-design` (note
`authority-proof-ages-while-waiting.md`; security reviewer 68e1e1d0).

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-08; notes/authority-evidence-is-rechecked-at-the-final-decision.md.
