---
type: Lesson
title: A floor above the source version needs two installed builds
description: When a head ships a capability whose compatibility floor is a kernel version the source does not yet report, review it installed twice; the exact-head pair shows what the branch does after landing and before release prep, and a local version-raised pair runs the behaviour cases as the release will. Report the exact pair's refusal as a release-prep dependency, not a defect.
tags: [lesson, review, release, versioning, capabilities, installed-review]
timestamp: 2026-12-07
---

Release prep owns version numbers, so an implementation head keeps the
kernel at the last released version while its new capability declares a floor
at the next one. In the review of the `aweb.core` id change (awebai/aweb#417
at 31100c63), the kernel's `package.json` said 0.70.8 and
`capabilities/aweb-core/oats.json` required `oats >=0.71.0-0`.

An installed pair built from that exact head refused the new id with
`E_CAPABILITY_INCOMPATIBLE`, as expected, and also refused the old one. The
head's alias already read `oats.core` as `aweb.core` by source before the
floor was checked, so the window copy that a 0.70.8 kernel could load was
never chosen. Workspace defaults naming either id, and the standalone default,
all refused with the head's own package. Released 0.70.8 kernels with the same
package still resolved `oats.core`. The PR text named only the first refusal.
The probe before the PR had raised the versions itself, so its receipts hid
the effect.

# How to apply

- **Build the exact pair.** It answers "what does the branch do once landed,
  before release prep raises the versions?". Every gate or attended run rebuilt
  over the branch in that interval gets this behaviour.
- **Build a version-raised pair** from one local, never-pushed commit that
  changes only the version fields. It answers "what will the release do?", and
  it is where the behaviour cases run.
- **Report the exact pair's result as a release-prep or landing dependency**,
  with its consequence for rebuilt runs. It is not a defect when the design
  says the kernel ships at the floor.
- Identify packages by their `oats-package` tree hash, not by local tag
  names.

Building only the version-raised pair certifies the release and misses that
the landed branch cannot spawn a core soul from its own package. Building only
the exact pair reports a false defect, or cannot run the behaviour cases at
all.

A redirect or alias that resolves before the compatibility check can hide a
compatible fallback. When an id is renamed with a compatibility window, test
the old id on a kernel below the new floor as well as the new id.

Status: observed on the open #417 head at 31100c63; the harvester checked the
kernel version and the `aweb.core` floor at that commit. The refusals and the
released-kernel comparison are the source's report.

Related: [release candidates keep dependency floors](/aweb-protocol-expert/decisions/release-candidates-keep-dependency-floors.md),
which proves release policy on a really stamped tree. This lesson adds the
unstamped tree that lands first.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/unreleased-floor-needs-two-installed-builds.md.
