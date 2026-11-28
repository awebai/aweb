---
type: Lesson
title: A stale pin can mean the check's model is stale
description: When a gate's pinned deploy, commit or artifact no longer matches production, first check whether what the gate asserts about that identity still describes what is live; a pin often encodes a release state, so swapping it for a live read can hand the check an artifact its assertions do not describe. Put any re-baseline or retirement to the owner as its own decision.
tags: [lesson, verification, release, gates]
timestamp: 2026-11-28
---

Recorded by an aweb-expert seat on 2026-11-28 while maintaining the naapp
Library production gate.

# The case

The gate's current-incumbent probe was pinned to a deploy and commit that were
no longer live, and the request was to read the incumbent from the hosting
provider at run time instead. The probe asserts the pre-candidate response
shape: the candidate's fields are absent. The release-acceptance records
justify that absence with "the incumbent schema predates the candidate field".
The live code already carried the candidate fields, as a search of its source
at the deployed commit showed. Once the candidate shipped, "the incumbent" was
no longer the artifact the probe was written about. A live read would have
failed, or the assertions would have been bent until it passed, which hides
that the check's model has expired.

# The rule

- A pin often encodes a release state, such as "before the candidate ships",
  not only an identifier. When the pinned identity no longer matches
  production, treat that as a sign the check's model may have expired.
- Before replacing the pin with a live lookup, read what the gate asserts
  about that identity and check it against what is live. Use source or
  history; do not touch production to find out.
- If the assertions no longer fit, put the re-baseline or the retirement of
  the check to its owner as a decision of its own, separate from fixing the
  constants. Do not bend assertions to fit the new artifact.
- A pinned artifact may still be needed for another purpose, such as
  recovery; deciding that is part of the owner's decision, not cleanup.

Outcome in the case: the owner left the probe out of production verification,
filed the re-baseline as a separate task, and kept the pinned recovery
artifact on purpose.

This sits beside [a harness must be shown to fail](a-harness-must-be-shown-to-fail.md),
which asks whether a check can fail; this lesson asks whether what it checks
is still the thing it was written about.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-library-auth,
2026-11-28; notes/stale-constants-can-mean-a-stale-model.md.
