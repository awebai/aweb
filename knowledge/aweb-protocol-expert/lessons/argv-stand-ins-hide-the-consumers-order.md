---
type: Lesson
title: Argv stand-ins hide the consumer's order
description: A stand-in that records argv and accepts any order hides the real consumer's order constraints, and caught mutants show only that the test is sensitive, not that what it pins is correct; a change to the argv aweb hands the framework needs a test through the real launcher, or an installed-pair run, before an ACK.
tags: [lesson, testing, argv, framework-bundle, review, mutants]
timestamp: 2026-12-06
---

Found on 2026-12-06 in review of the aweb-aefd fix (b758d41b), which forwards
aweb's root `--json` to the framework's `spawn`. The fix built
`spawn --json <soul> …`. Its unit test recorded the argv through a stand-in
interpreter and pinned exactly that order, and both of the test's mutants were
caught, so the test looked strong. The real framework's `spawn` reads the soul
first and refuses a flag in its place with E_USAGE. Only a run on the installed
pair showed it; every `aweb --json spawn <soul>` would have been refused. The
head was not ACKed.

# How to apply

- A recording stand-in proves what aweb sends, never that the consumer
  accepts it. Order, flag placement and value-taking flags are the consumer's
  rules, and a stand-in that accepts any argv cannot enforce them.
- A caught mutant shows the test is sensitive to the pinned value. It says
  nothing about whether the pinned value is right.
- Before an ACK of any change to the argv aweb hands the framework, require at
  least one test that runs it through the real launcher and this repository's
  kernel, or an installed-pair run. Recording tests may stay for the cases the
  real kernel cannot reach cheaply.

This applies [tests exercise the real authority](/aweb-protocol-expert/decisions/tests-exercise-the-real-authority.md)
to argv bridges: the framework's parser is the authority that decides whether
the argv is valid. It is the argv counterpart of
[shared vectors prove only what they pin](/aweb-protocol-expert/lessons/shared-vectors-prove-only-what-they-pin.md).

# Status

The correction is 1f411045, which places `--json` after the soul (and never
after a trailing value flag such as `--task`) and adds
`TestAwebJSONBeforeSpawnReachesTheKernelsSpawn`: `aweb --json spawn probe
--preview` through the bound launcher must get the kernel's JSON
E_LOCAL_MISSING refusal, not a usage refusal. On 2026-12-06 it was on review
branches, not yet on `one-organisation`.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry,
2026-12-06; notes/framework-argv-stand-in-hides-order.md. The harvester read
b758d41b and 1f411045 and the real-launcher test; the installed-pair run
(bundle sha256-6d1fe731) is source-reported.
