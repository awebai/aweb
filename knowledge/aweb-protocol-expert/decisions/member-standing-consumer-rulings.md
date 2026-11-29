---
type: Decision
title: Member-standing consumer rulings
description: The spec owner's rulings for the aweb server's member-standing consumer that the normative text leaves open (a qualified verifier clock, the refusal mapping, one server-wide activation control, volatile per-process feed state and the agents row as the positive record); binding until superseded on the record. Ruled; implementation in review, not landed.
tags: [decision, member-standing, revocation-feed, refusals, clock]
timestamp: 2026-11-29
---

Ruled by protocol coordination, the spec owner, on 2026-11-29 (mails
ea448b6b and 2baf80da), for the B5(d) consumer. Future work on the consumer,
or a review of it, treats these as binding until a later ruling supersedes
them. Re-deriving them took a round with the spec owner each time.

**Status (2026-11-29):** ruled. The implementation is on a branch in review
and is not on aweb one-organisation. Review may refine it.

What the consumer may and may not replace is in
[member standing replaces membership checks only](/aweb-protocol-expert/decisions/member-standing-replaces-membership-only.md).

# Time

- Use the verifier's UTC clock behind a seam. The deployment qualifies it
  against the issuer's UTC, and hosts are qualified in rehearsal, including
  clock error and loss of sync.
- Admit only when the qualified time shows the observation is not in the
  future and both exclusive deadlines hold: the statement's expiry, and the
  observation plus 30 s.
- Refuse when a clock step or lost qualification makes that unknown.

# Refusals

Within the existing error envelope, with no new proof field:

- 401 `standing_required`: no statement.
- 401 `standing_invalid`: a bad proof, including a statement below the
  verified floor. The member renews.
- 403 `standing_denied`: an applied deny, or no live-connect row. A missing
  row's message names the live-connect remedy.
- 503 `standing_unavailable` with Retry-After: the clock, key or feed is
  unavailable, including a statement ahead of the applied cut.

The mapping is recorded for review and for the wake's `stream_refusal` list.

# Activation

- One server-wide activation control. Before it, the existing edition serves.
  After it, every ordinary team-certificate route requires standing and never
  runs the old check.
- No durable route or team bypass. Connect and other authority-creating acts
  keep their live gate.
- Activation stays off until a qualified local identity-evidence owner exists
  (see the scope decision).

# State

- Feed state is volatile per process; losing it makes the process entirely
  cold. The floor, applied cut, observation and denies are published as one
  coherent view.
- Cold recovery anchors on a verified fresh head or a verified unexpired
  statement. It never pages from position 0 by default.
- Key discovery, feed reads and recovery run in the background. Total reads
  are qualified across all workers, on the actual serving shape.
- How long an applied deny is kept is in
  [bound a deny's retention by the qualified time at apply](/aweb-protocol-expert/lessons/bound-deny-retention-by-qualified-apply-time.md).

# The positive row

- The agents row is enough when it stores the live-checked certificate
  fingerprint with the member, team, accepted team key and the independently
  selected issuer. Only a live connect writes that binding.
- Every other writer that replaces the accepted key or certificate must also
  replace or clear the fingerprint.
- A row without a fingerprint needs a live connect; ordinary requests cannot
  fill it. The fingerprint column arrives in an ordered migration.

# Rejected

- A registry time read, a signed clock object or a fixed clock allowance. The
  removed clock machinery stays out.
- A per-route or per-team bypass of the activation control.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/b5d-consumer-rulings.md.
The rulings are source-reported, from mail the harvester cannot read. The
implementation head named is 256f63bd90, on a review branch.
