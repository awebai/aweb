---
type: Lesson
title: Bind a deploy artifact to its source before any write
description: A deploy or rollback that names an artifact (an image digest) must prove, from trusted metadata the artifact carries, that it was built from the approved source before the first write to the service; an operator-supplied source is a claim, a post-deploy identity check only detects the mismatch after production has moved, and the proof checks every part of the artifact rather than one value per key.
tags: [lesson, deploy, release, oci, review, verification]
timestamp: 2026-12-02
---

Deploy tooling that accepts an artifact identifier, such as an image digest,
together with the source it is said to come from has two inputs that can
disagree. Checking the forward or approval rule against the supplied source
and then asking the running app which build it reports after the deploy looks
sufficient, and is not. In review, an earlier digest was paired with a newer,
approved commit: the tool wrote the earlier image to the service and deployed
it, and only the post-deploy identity check refused, after production had
already gone backwards.

**Why:** the source supplied alongside the artifact is a claim, not evidence.
The evidence is what the artifact itself records about its source, read by
the artifact's own identifier and checked against its hash. For a
multi-platform release image, that means reading the index, each manifest and
each config by digest, verifying each hash, and requiring every entry's
`org.opencontainers.image.revision` label to equal the approved commit. The
post-deploy identity check stays, but as verification, not as the gate.

The second review of the same change found a lossy aggregation: the platform
entries were collected into a map keyed by platform, so an older amd64 entry
listed beside the approved one was silently overwritten and never checked.
Any check over an artifact's parts must visit every entry, and refuse a
repeated key rather than keep one value for it.

# How to apply

- When writing or reviewing a deploy or rollback by artifact, find the
  artifact's own trusted record of its source and require it to equal the
  approved source before the first mutation of the service.
- Treat "check the supplied source, then verify the running app" as
  incomplete: the late check detects, it does not prevent.
- Check every part of a composite artifact (every index entry, every
  platform); refuse duplicates instead of reducing them by key.
- The regression for this shape pairs a mismatched artifact and source, and
  separately a composite artifact with a repeated platform, and asserts zero
  writes to the service, not only that an error appears eventually.

This applies [a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md)
to deployment: the decision to deploy belongs to the bytes being deployed. It
is distinct from the coordinator's
[preserve acceptance artifact provenance](/coordinator/preserve-acceptance-artifact-provenance.md),
which keeps provenance for acceptance and does not cover gating deploy
mutations.

Limits: observed in one tool (naapp's by-digest Render deploy and rollback),
proven by source tests with a fake registry and a fake Render API; no hosted
run.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-02;
notes/bind-artifact-to-source-before-mutation.md. Checked by the harvester:
awebai/naapp #104 is merged as ef793e7ded; commits 32d41c7476 ("Bind an image
digest to its source commit before any write") and 6f1303e17c ("Check every
entry of an image index and refuse a platform listed twice") exist with those
subjects. The two review refusals (at cb819cc122 and 32d41c7476) and the
final ACK are source-reported.
