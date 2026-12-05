---
type: Decision
title: A published AWID site document travels with its regenerated mirror
description: A change that edits a source in the Makefile's AWID_SITE_DOC_NAMES, its mirror under awid/site/static or the sync rule runs `make check-generated-copies` on the exact candidate as one of its own checks, and lands the source edit and the `make sync-awid-site-docs` output in one reviewed head; adding the check to the landing scan or to every head's landing was rejected.
tags: [decision, docs, generated-copies, awid, trust-model, landing, review]
timestamp: 2026-12-05
---

Decided by the OSS coordinator on 2026-12-05 (disposition d49cb510), after
a trust-model edit landed without its published copy.

# Decision

- When a change edits a document listed in the Makefile's
  `AWID_SITE_DOC_NAMES` (the normative documents published on the AWID site;
  on 2026-12-05 identity-guide, trust-model and hosted-global-bootstrap), its
  mirror under `awid/site/static`, or the sync rule, then
  `make check-generated-copies` on the exact candidate is one of that change's
  own checks. Its output goes in the review with the other focused tests.
- The source edit and its `make sync-awid-site-docs` output land together in
  one reviewed head.
- This adds no full gate and no separate reviewer. The Makefile list and the
  existing generator remain the only owner of which documents are mirrored.
  Do not keep a second list of them anywhere else.

# Why

Otherwise `check-generated-copies` runs only in the checks stage of the full
gate, which runs before something leaves the branch. The per-landing check
only greps wording. So an edit to a normative trust document can land green
and leave the published copy stale. After that, every later head's gate run
fails on a file it never touched.

In aweb-adzf.10, commits 2bc5aab29a and ac83fa586c edited
`docs/trust-model.md` without regenerating the mirror. They landed at
365c950b31. An unrelated delivery-origin landing (aweb-aeeb.1) then failed
`check-generated-copies`. The failure reproduced at 22b6d2b32c and a90bcc5607
(exit 2). The fix, 12cc30504c, only regenerated the mirror. It passed, was
ACKed by protocol coordination (241c07f9) and was landed by the coordinator.

# Rejected

- Adding `check-generated-copies` to the landing check script.
- Running it in every head's landing.

The check belongs with the change that touches the mirrored documents. Other
heads should not pay for it.

This is a specific case of
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md):
a generated published copy is a contract surface, and its guard is part of
the focused proof.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-05; notes/published-awid-docs-travel-with-their-mirror.md.
Task aweb-aeei; coordinator disposition d49cb510 (source-reported).
