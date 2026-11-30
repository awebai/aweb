---
type: Lesson
title: A lab proof covers the commit, not the published image
description: naapp's release publisher rebuilds every image from the tag's commit and the build is not reproducible, so an image proven in a lab is never the published one; to prove the published bytes, publish first and run the lab against the published digest.
tags: [lesson, release, naapp, oci, verification]
timestamp: 2026-11-30
---

A plan that says "release exactly what ran in the lab" cannot be carried out
on naapp's current publisher. The publisher never adopts bytes built
elsewhere: for each tag it builds the image again from the tag's commit, and
nothing in that build pins timestamps. A lab or rehearsal proof therefore
holds for the source commit and the Dockerfile, not for the published
`ghcr.io/awebai/<app>@sha256:…` digest.

On 2026-11-30 the first publication of secrets-v0.1.0 produced an index and
amd64/arm64 platform manifests, none of which matched the digest of the
Secrets image proven in the R2 lab. Whether that lab image was built from the
same commit and Dockerfile was not checked, so the mismatch shows only that
the bytes differ, not that the source did.

# How to apply

- When a coordinator plans release-then-deploy on the assumption that the
  lab proof transfers, say so up front, before publication.
- The cheap order is: publish, then run the lab against the published digest.
  That proof covers the exact bytes that will be deployed.
- The elimination route is a reproducible build (pinned SOURCE_DATE_EPOCH and
  timestamp rewriting, or adopting a staged archive). That changes existing
  code, so it needs one of the team's three reasons before anyone proposes it.

This applies [a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md)
to release images: a proof names the digest it ran against.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-apps-repo, 2026-11-30;
notes/naapp-image-publish-is-not-reproducible.md. Checked by the harvester on
naapp main abfb1ac9b9, where `scripts/publish_release.py` is identical to the
published commit ee3666aa: `build_oci_archive` runs `docker buildx build` for
linux/amd64 and linux/arm64 with `--provenance=false --sbom=false`, the
SOURCE_COMMIT build argument and release labels, and no SOURCE_DATE_EPOCH.
The digest mismatch is source-reported.
