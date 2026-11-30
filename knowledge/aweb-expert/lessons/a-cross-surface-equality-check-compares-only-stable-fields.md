---
type: Lesson
title: A cross-surface equality check compares only stable fields
description: When a verifier reads one service through two surfaces (origin and public, two instances, before and after) and requires equal answers, decide the compared fields up front, drop figures of the moment (queue ages, counters, timestamps) where the payload is read, and test it with two reads that differ only in a volatile figure; a single-read contract test cannot catch this.
tags: [lesson, testing, contracts, deploy, health-checks, review]
timestamp: 2026-11-30
---

A deploy verifier read an app's health answer at origin and at the public
address, and refused unless the two payloads were equal. Once the validator
accepted the runtime's `details` block, `details` brought an outbox age that is
recomputed every few seconds and per process. Two reads that straddle a cache
turnover, or land on different instances, then differ, and the verifier refused
a correct deploy with a hard, non-retried "payloads differ" error. The full
payloads were also printed in the command's result.

The failure is intermittent and looks like a bad deploy, so it costs a rollback
or a hold to diagnose. A contract test that feeds the real producer's answer to
the validator does not catch it: one read cannot show a field that moves
between reads. Review caught it with a probe of two answers whose ages were 7.0
and 8.0.

# How to apply

- Before comparing reads from two surfaces, decide which fields are identity
  (build, deployment, service) and check outcomes. Compare and report only
  those.
- Strip figures of the moment where the payload is read, so neither the
  comparison nor the printed evidence carries them.
- Test the comparison with two reads that differ only in a volatile figure, and
  show that test red when the full payload is compared.
- In review of a health, readiness or parity check, ask which fields the
  equality covers and whether any of them can change between two reads of a
  healthy service.

This applies to any equality across reads, not only health: before and after
snapshots, two replicas, a cached and a fresh answer.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-library-auth,
2026-11-30; notes/cross-surface-equality-excludes-moment-figures.md. Observed in
the Library deploy tool's health check (naapp#86): split review returned the
head (3fa4708a) with the two-age probe; the fix was written test-first
(719096d08, red on exactly that refusal), ACKed (3aeaa26d) after a plant that
restored the full payload failed both tests, and merged as 36bfdc20c. The
harvester did not rerun these. One observed case. It refines the single-read
real-producer contract test proposed on 2026-11-28 (an ops tool tested against
the app's real surface), which was not yet on main when this was harvested.
