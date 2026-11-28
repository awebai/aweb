---
type: Decision
title: awebai/naapp owns naapp-lib; aweb's app copies are frozen until removal
description: The naapp repository's copy owns the aweb-naapp package; aweb's naapp/ and naapp-lib/ change only by their removal, which waits for the published package, the app deploys, images and the Cloud gate check to move to naapp, and naapp's PyPI lane uploads only the CI-built locked files.
tags: [decision, naapp, release, ownership, freeze]
timestamp: 2026-11-28
---

Decided on 2026-11-26 under Juan's decision of 2026-11-24 that the naapp
applications live in `github.com/awebai/naapp`. Acceptance is
**source-reported**: the OSS coordinator seat relayed it by mail on 2026-11-26.
No record of Juan's own was available to check.

# Decision

- The copy in `awebai/naapp` owns naapp-lib (the `aweb-naapp` package). Bugs
  are fixed there.
- From 2026-11-26, aweb's `naapp/` and `naapp-lib/` are frozen. The only change
  they take is their removal.
- aweb deletes its copies only after all of these have happened:
  1. naapp has ported `aweb-naapp` and released it to PyPI;
  2. aweb's server depends on the published package, not on the local
     directory;
  3. Folio and Library deploy from naapp;
  4. the app images publish from naapp;
  5. the Cloud gate's built-head check follows naapp.
- naapp's PyPI lane follows aweb's release rule. It uploads the release files
  CI built and the tag message locks, and never rebuilds at publish time. It
  also refuses a lane that PyPI cannot install with its locked wheels.

# Why

- Two live copies drift. Both were being edited through 2026-11-26, so the same
  library had two diverging histories.
- The removal order follows the build dependency. The server used to resolve
  `aweb-naapp` through a uv path source to `../naapp-lib`, and the Dockerfiles
  copied that directory. Deleting it before the server consumed the published
  package would have broken the server build.
- A rebuild at publish time uploads bytes that no gate tested. A release whose
  locked wheels PyPI cannot install fails for its first consumer, not in the
  gate.

# Rejected

- Fixing bugs in aweb's frozen copy. The fix never reaches the owner, and the
  copies drift further.
- Deleting `naapp-lib/` as dead code once the server pins the published
  package. Other consumers, such as the candidate gate image, may still read
  the directory until the remaining steps are done.

# How to apply

- Asked to edit `naapp/` or `naapp-lib/` in aweb: refuse any change other than
  the removal, and send the change to `awebai/naapp`.
- Asked to remove them: confirm every step above first, then find the
  remaining consumers of the directories on main before deleting.
- Reviewing naapp's release tooling: hold it to the locked-files and
  installability rules.

# State on 2026-11-28

Checked on aweb main f355fd379.

- Steps 1 and 2 have landed. Server 1.27.56 requires the published
  `aweb-naapp[egress,hooks]>=0.6.0`, and `server/pyproject.toml` no longer has
  a path source to naapp-lib.
- `candidate-gate/Dockerfile` still copies `naapp-lib` to install Playwright,
  so the directory still has a consumer.
- naapp's locked-files upload and installability refusal merged in
  awebai/naapp PR #58.
- Steps 3 to 5 were not checked in this record.

Whoever completes a step or the removal updates this section in the same
change, or supersedes the decision.

Related: [OSS and Cloud are separate teams](/aweb-expert/decisions/oss-and-cloud-are-separate-teams.md),
for how Cloud-side steps are routed, and
[review blocks only on realistic failures](/aweb-expert/decisions/review-blocks-only-on-realistic-failures.md),
the naapp lanes' review bar.

Evidence: OKF proposal from aweb-expert/aweb-expert-oss-publish, 2026-11-28;
notes/naapp-lib-is-an-aweb-server-dependency.md.
