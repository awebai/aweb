---
type: Decision
title: A copied reader keeps its approved source revision
description: When test or witness code copies an aw read path at an approved aweb revision and the input it reads was written by a later aw revision, the copy stays at its approved revision; the read-path drift is diffed and returned to the coordinator as concrete seams, never ported on speculation.
tags: [decision, testing, witness, review, fail-closed]
timestamp: 2026-12-04
---

Ruled by the OSS coordinator on 2026-12-04 for one case (below). It is an
agent's ruling, not a human-accepted decision, and it rests on that single
case.

# Decision

Some test or witness code is a copy of an aw read path, pinned to an approved
aweb revision, because the environment it runs in has no aw binary (for
example a Python copy inside an application image). When the files it will
read are written by a later aw revision:

- **The copy stays at its approved revision.** Its own refusals are the
  fail-closed boundary.
- **Before using it, diff the read path between the two revisions**
  (`git diff <copy-rev> <producer-rev> -- <reader paths>`) and return each
  read-path change as a concrete seam: file:line, its effect, and whether the
  real input holds it. The coordinator rules on the seams.
- **A change the actual input does not exercise is not ported.**
- **The operator reports the input's shape without its values** (for a home,
  its top-level entry names and whether its pins agree). Any difference from
  what the copy accepts stops the run and is returned as the exact mismatch.

Do not silently re-port the newer revision, widen an allowlist, or build a
substitute reader; return the seam and let the coordinator rule.

# Why

- Porting a broader producer revision widens what the check accepts with no
  evidence that the real input needs it.
- A re-port turns approved, copied behaviour into new, unreviewed code that the
  coordinator must approve first; the team copies existing behaviour rather
  than reinventing it.
- A refusal on an unrecognised shape never produces a false pass, so staying
  at the approved revision is safe: the worst outcome is a stopped run that
  names the exact mismatch.
- The diff is cheap and makes the seam reviewable before the run instead of
  discovered during it.

This applies the [evidence and reproduction standard](/aweb-expert/decisions/evidence-and-reproduction-standard.md)
(no code beyond what the observed input requires; a diff reading is a source
fact, not an observation of the input) and the reasoning of
[review blocks only on realistic failures](/aweb-expert/decisions/review-blocks-only-on-realistic-failures.md)
(speculative widening is not done without evidence).

# The case

The B7 Tasks witness's member-home reader (naapp PR #110, head dfc9d78e)
copies aweb 81d110e4 `cli/go/aweb/internal/standinghome`; the home it was to
read was written by aw at 99217bb4. Between those revisions:

- `resolve.go:62-64` adds `controllers/`, `id-create.json` and
  `id-create.lock` as standing-home entries;
- `service.go` replaces `TeamRegistry` with `Registries`, which allows split
  pins for an identity that is its own nearest registered identity.

The coordinator kept the 81d110e4 copy fail-closed for that run's local
single-registry home: none of its planned writers produce those entries, and a
machine-owned nearest identity cannot split pins. Checked and found not to be
a seam: `teams.yaml` standing fields, which the decoder tolerates and the
credential projection excludes.

Limits: one case, and the home's actual shape had not yet been observed when
the ruling was recorded.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-12-04; notes/a-copied-reader-is-pinned-to-its-source-revision.md
(coordinator mails 86476682, seam, and 00051399, ruling).
