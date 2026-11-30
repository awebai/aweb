---
type: Lesson
title: A clock fault stays latched until the clock is requalified
description: A verifier clock that detects a step or a loss of sync stays unqualified until an external qualification reports success after the fault; steady reads after it establish no UTC error bound, and re-baselining on the next read lets a backward step serve an earlier time.
tags: [lesson, clock, fail-closed, member-standing, verification]
timestamp: 2026-11-29
---

A verifier that admits on time-bounded evidence needs a clock whose error
against the issuer's UTC is known. Detecting a fault is only half the job.
What clears it decides whether the gate fails closed.

# The defect

The first member-standing consumer refused only the read that saw the fault.
A clock step (wall time moving apart from the monotonic clock beyond a
tolerance) refused that read and started a new baseline. A lost kernel sync
refused only while the kernel reported it. The next steady read was admitted
again. The happy-path tests passed, and the protocol reviewer found the
defect with a probe.

- A run of steady reads after a step shows that the clock has stopped
  moving. It says nothing about how far it is from UTC.
- Re-baselining on the next read accepts the stepped time as the truth. After
  a backward step the verifier then serves an earlier time, which can bring
  an expired statement back inside its deadline.

# How to apply

- Treat a step, a known sync loss or an unknown sync state as a fault, and
  record when it happened (monotonic time).
- Keep refusing until the deployment's qualification source reports a
  requalification after the fault. With no qualification source, the fault
  holds until restart.
- Test it: inject a step, then feed steady reads and check that the verifier
  still refuses. Then report a qualification dated before the fault and check
  that it still refuses. Only a qualification after the fault clears it.

The same rule applies to any fail-closed background state: a detected fault
is cleared by evidence that the fault is over, never because the fault was
not seen again. For counting refresh requests in the same consumer, see
[count refresh requests](/aweb-protocol-expert/lessons/count-refresh-requests-never-flag-them.md).

Found in the B5(d) member-standing consumer (aweb-aeal.5.4) and fixed in
bdf2d7b9ce. On 2026-11-29 the fix was on the source's review branch, not on
aweb main.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/latch-clock-faults-and-count-refresh-requests.md.
