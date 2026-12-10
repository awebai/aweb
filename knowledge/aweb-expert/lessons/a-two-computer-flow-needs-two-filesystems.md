---
type: Lesson
title: A two-computer flow needs two filesystems
description: An operation whose two sides run on different computers is tested with each side in a filesystem the other cannot read; on one shared disk, code that wrongly opens the other side's files passes every time and then always fails for the user.
tags: [lesson, testing, e2e, identity, hand-off, review]
timestamp: 2026-12-09
---

The self-hosted hand-off admission was reviewed, and its unit and real-stack
tests were green. Those tests kept the founder's home and the seat's home on
one disk. The admission's check resolved the seat home locally, which passes
there and can never pass when the founder admits from another computer, the
case the hand-off exists for. The first run with separate containers refused
with `seat_binding_mismatch`, "seat home … is not a standing identity home".

Real servers and real clients did not help: every component was real, and only
the placement was wrong.

# How to apply

- When reviewing a seam that crosses machines, ask where each side's test puts
  the other side's home. One disk means the cross-read is untested.
- Ask for a control with two homes, neither readable from the other side, that
  goes red on the cross-read.
- Make a journey with separate containers the first end-to-end run of such a
  seam, not the last.

Related: [identity and routing review needs the real client](/aweb-expert/lessons/identity-and-routing-review-needs-the-real-client.md),
[a lane mounted under /api hides self-hosted gaps](/aweb-expert/lessons/a-lane-mounted-under-api-hides-self-hosted-gaps.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/two-computer-flows-need-two-filesystems-in-tests.md.
The gate run (2026-12-09) is the source's report.
