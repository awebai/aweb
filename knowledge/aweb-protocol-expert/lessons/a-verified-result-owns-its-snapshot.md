---
type: Lesson
title: A verified result owns a snapshot of what it verified
description: When a verified handle is carried forward to skip re-verification, it deep-copies the input before the check, verifies the copy, hands out only copies, reads the snapshot once into a local for every later decision, and gives each external callee its own copy; holding the caller's pointer is a time-of-check/time-of-use gap.
tags: [lesson, e2ee, verification, toctou, aw-cli, review]
timestamp: 2026-11-28
---

To avoid verifying an E2EE envelope's signature twice on reply paths, a
verified-envelope handle was introduced. Its first version kept the caller's
envelope pointer. A caller could change the envelope after the check, and the
handle would then open, and the reply path authorize from, data the sender
never signed. A hash check on the same mutable object proves nothing.

A second review round found that owning a copy was not enough. Open re-read
the handle after it called a caller-supplied loader, and that loader could
overwrite the handle. A custody provider request also carried the snapshot
pointer itself.

# How to apply

When an optimisation carries a verification result forward:

- Deep-copy the input before the check, and verify the copy. In Go, strings
  are immutable; slices, maps and pointers are not.
- Hand out only copies, never the snapshot itself.
- Read the snapshot once, into a local, on entry to each operation, and take
  every later decision from that local.
- Give every external callee its own copy: loader callbacks, custody
  providers, accessors.
- Guard the deep copy with a reflection test that fails if any pointer, slice
  or map is shared, so a field added later cannot reopen the gap. That test is
  the elimination route; this lesson is for the next handle of the same kind.
- Measure the copy. Here its cost was negligible next to the signature work.

# Status

On aweb main since 2026-11-28: 9a7f489f93 (the handle is a snapshot) and
56f93c0ff6 (open reads its snapshot once; custody gets a detached copy),
merged in 9968c1270a.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-e2ee-rotation, 2026-11-28; notes/verified-values-must-own-what-they-verified.md.
The two review rounds are source-reported. The harvester checked that both fix
commits are on main.
