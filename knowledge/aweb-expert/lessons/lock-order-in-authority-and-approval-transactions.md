---
type: Lesson
title: Lock order in authority and approval transactions
description: Lock authority before the approvals it can revoke, prelock row sets explicitly in a sorted order, recheck expiry and authority after every blocking wait, prepare every lock a later read will take, and bind locks taken by name to the OIDs a later read resolves; each rule cost a deadlock, a refusal that came too late or an unlocked table.
tags: [lesson, postgresql, concurrency, authorization, naapp]
timestamp: 2026-11-28
---

Learned while building the shared approval primitive and the secrets naapp's
use approvals on PostgreSQL. Each rule below came from a real deadlock or a
real-database test that returned "may send" after the authority had lapsed. The
specific orderings are now encoded in `naapp-lib/README.md` and the real-database
tests; this records the general rules for designing the next lock path.

# The rules

- **Take locks in authority order.** Withdrawing coverage changes the
  approver record and then revokes affected approvals in one transaction, so an
  admission that holds an approval while waiting for coverage deadlocks against
  it. Lock coverage and authority first. Do not reverse locks just to retrieve
  a stable result before refusing.
- **Sorted input does not sort locks.** Sorting the input array or the
  selector does not order the row locks an `UPDATE ... = ANY(...)` takes.
  Prelock with `SELECT ... ORDER BY id FOR UPDATE`, and for several batches
  prelock the whole union before the first.
- **Recheck after every blocking wait.** Each lock wait or awaited read is a
  gap between check and use, and later waits can outlast an expiry checked
  earlier. Recheck after the last await, keep the tentative consume, outcome and
  audit writes inside a savepoint, and void them outside it; a refusal issued
  after the savepoint was released left those writes committed.
- **Read-only is not "no new locks".** A later plain read takes relation and
  index locks even when the rows are already held. To promise no new locks in a
  final phase, perform that read during preparation and discard its result;
  caching the earlier authority result or filtering relation locks out of the
  check would weaken the guarantee instead.
- **A lock taken by name binds nothing a later statement resolves.** Under
  READ COMMITTED each statement takes a fresh snapshot. A lock step that skips
  names that do not exist, followed by a read in a later statement, lets a
  table created or renamed in between pass the read unlocked; statement order
  is not a binding. Bind them in the transaction instead: after the read,
  check `pg_locks` for this backend's granted lock, in the required mode, on
  each OID the read resolved, and refuse otherwise. A held lock then keeps
  that table from being renamed or dropped. Added 2026-11-28: a writer check
  (naapp PR #73) claimed "the lock came first" until a reviewer showed a
  late-appearing table passing.

# Testing lock order

A test that blocks one authority row shared by every item proves the order only
for the first item; a per-item loop stops at the same wait and looks correct.
Use distinct authority rows, block a later one, and assert the earlier item's
downstream locks are still free. To get a deterministic physical order,
cluster the heap in the order that exposes the bug.

To show a lock-to-read race, drive the job's own SQL files by hand in one
transaction and make the concurrent change from another session between
them. The by-name binding fix needs three refusing controls: a table that
appears between the lock step and the read, a weaker lock of this backend's
own, and a lock held only by another backend.

# Provenance

Harvested 2026-10-25 from seat `aweb-expert-naapp-approvals` (notes
`coverage-locks-precede-approval-locks.md`,
`bulk-revocation-needs-sorted-row-prelocks.md`,
`expiry-after-blocking-authority-checks.md`,
`read-only-is-not-no-new-locks.md`,
`batch-lock-tests-need-a-later-distinct-blocker.md`; review NACKs 4b06b9d7 and
77a3c74c).

The by-name binding rule: source-reported from the writer check's review
(naapp PR #73, fixed and acknowledged), with the three controls above
refusing `lock_not_held`. The harvester reproduced on a private PostgreSQL
17.12 cluster that a table renamed into a skipped name by another session,
between a lock step and a later read in one READ COMMITTED transaction,
resolves in the read with no lock held by the reading backend.
Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/catalogue-claims-need-a-built-counterexample.md.
