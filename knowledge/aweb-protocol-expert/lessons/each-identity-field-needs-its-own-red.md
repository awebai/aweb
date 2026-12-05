---
type: Lesson
title: Each field of a walked-file identity check needs its own red test
description: When a verifier walks a tree, reopens each file without following links and compares device, inode, size and mode before hashing exactly the walked size, delete each compared field in turn and require a test to go red; rename and link replacements never reach the size or mode comparison, only a change in place does.
tags: [lesson, review, testing, framework-bundle, verification]
timestamp: 2026-12-05
---

The framework bundle verifier (docs/design/aweb-cli.md §2.8.1, "Reading")
walks the bundle and then opens each file without following a link. The opened
handle must match what the walk saw (device, inode, size and mode), and it is
read to exactly the walked size. Managed starts, worker starts and future
private entries all depend on this check.

Tests that replace the entry, by renaming a new file over it or by swapping in
a link, change the inode. They go red at the inode comparison and never reach
the fields after it. A review deleted the size comparison and the package
stayed green.

- **Size.** An append through O_APPEND keeps the device, inode and mode. The
  reader is limited to the walked size, so the digest covers only the walked
  prefix and can still equal the bound digest. The runtime later loads the
  appended bytes. Only the size comparison catches this.
- **Mode.** A setuid bit added after the walk keeps the inode, the size and the
  hashed owner-execute bit. Only the opened mode shows it.

# How to apply

- When reviewing an identity-then-read verifier, delete each compared field in
  turn and require a named test to go red. A test that goes red at an earlier
  field does not cover a later one.
- For size, require an in-place append test. For mode, require a change in
  place of a bit the digest does not hash.
- Do not accept "a changed or replaced entry is refused" as covered by
  replacement tests alone. Vary how the file changes (in place or replaced)
  while the path stays the same, as
  [vary independent assurance dimensions](/aweb-protocol-expert/lessons/vary-independent-assurance-dimensions.md)
  describes. Show each test red with its own comparison removed, per
  [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).
- Limit: Unix only. The device comparison is untested, since testing it needs
  a second filesystem.

# Status

Observed 2026-12-05 in review of aweb-adyk.2.2 slice A at f6d25b16. The
author's in-place append and after-walk setuid tests are e037abf3, red with
their comparisons removed. As harvested, both commits are on the review branch
`agents/aweb-protocol-expert-bundle-entry` and not yet on one-organisation.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-review, 2026-12-05; notes/in-place-append-defeats-identity-check-without-size.md.
The harvester checked the comparison at
`cli/go/aweb/internal/frameworkbundle/bundle_unix.go:239` at f6d25b16, the
commit message of e037abf3, and the "Reading" rule in docs/design/aweb-cli.md at
40654ff9 on one-organisation.
