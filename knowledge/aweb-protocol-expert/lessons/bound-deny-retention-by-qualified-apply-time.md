---
type: Lesson
title: Bound a deny's retention by the qualified time at apply
description: A revocation-feed consumer keeps each applied deny until the verifier's qualified time at apply (or the range's observation, if later) plus the statement lifetime, and without a qualified time keeps it without a bound; the range's observation or an earlier one never bounds the handle's commit, and a shorter retention silently readmits a removed member.
tags: [lesson, member-standing, revocation-feed, freshness]
timestamp: 2026-11-29
---

A consumer of the registry revocation feed must keep each applied deny for at
least the lifetime of any statement that deny can match. That lifetime is
bounded by when the deny's handle committed, and only the verifier's qualified
time when the range was applied bounds that commit.

- The range's own `observed_at` does not bound it. The registry takes that
  observation at or before selecting the head snapshot, so a handle can commit
  just after it.
- An earlier observation from the consumer's view does not bound it either. It
  predates the new commits entirely.

# How to apply

- Retain until max(qualified now at apply, the range's `observed_at`) plus the
  statement lifetime (30 minutes).
- With no qualified time at apply, retain without a bound.
- Test with a statement issued after an earlier observation, the deny applied
  with no known time, and a renewal past the statement lifetime of that
  earlier observation. The removed member must stay refused.

# Why

A short retention silently readmits a removed member while a matching
statement is still unexpired. Nothing fails loudly, and the happy path never
reaches the case. The first implementation took the maximum of the range's
observation, now and the previous observation, and a member removed after an
earlier observation was admitted at 35 minutes. The same holds for any
consumer of a signed, ordered invalidation stream whose credentials have a
bounded lifetime.

The consumer's other rulings are in
[member-standing consumer rulings](/aweb-protocol-expert/decisions/member-standing-consumer-rulings.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-29; notes/standing-deny-retention-bound.md.
Checked by the harvester: commit ecb2362593 in awebai/aweb ("Retain a deny for
30 minutes past the qualified apply time") changes `server/src/aweb/member_standing.py`
from the three-way maximum to max(now, observed_at) plus the statement
lifetime, and to an unbounded retention without a qualified now. The commit
is on a review branch, ahead of one-organisation; it is not landed.
