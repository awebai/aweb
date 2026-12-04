---
type: Decision
title: A missing product command blocks the pilot
description: When a pilot or witness journey needs an operation the product has no supported command for, the missing command is a product blocker and the pilot is not ready; it is never bridged with a test-only caller of the product's internals, an old aw or any other workaround, however narrowly scoped or reviewed.
tags: [decision, pilot, witness, testing, no-workarounds]
timestamp: 2026-12-04
---

Ruled by the operator on 2026-12-04 and relayed to the seat by the OSS
coordinator, which withdrew its own earlier authorization of a workaround.
Acceptance is source-reported (relayed by the coordinator; not checked
against a readable record).

# Decision

When a pilot or witness journey reaches a step the product has no supported
command for, that gap is a **product blocker** and the pilot is not ready.

- Report the missing command, by name, as the blocker.
- Do not bridge it: no test-only or run-only caller of the product's
  internals, no old aw, no other workaround. This holds even when the bridge
  is one file, narrowly scoped, reviewed, or authorized by the coordinator.
- If someone proposes such a bridge, raise this ruling rather than build or
  review it.

# Why

Pilots test only the new product code, the code users will run. A bespoke
caller proves that the API works, not that the journey works, and it hides
the very gap the pilot exists to surface. Review effort spent making a bridge
safe is spent on code no user runs.

This is the pilot form of the operator's standing refusal of workarounds,
recorded for support claims in
[support claims follow the released public route](/coordinator/support-claims-follow-the-released-public-route.md):
a gap a real user would hit is fixed in the product, not routed around.

# Rejected

A one-file, run-only Go installer (package main) over aweb 99217bb4 that
called the product's internal signed team client and its raw request method,
because aw has no native app-install command. The coordinator had authorized
it; it went through four revisions of independent source review and was never
run. The operator then ruled that the missing native app-install command is a
product blocker, the authorization was withdrawn and the Tasks slice of the B7
run-4 pilot was paused.

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-12-04; notes/missing-product-command-is-a-blocker.md.
