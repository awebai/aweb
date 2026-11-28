---
type: Lesson
title: Re-merging a path move is a fresh scan
description: While a path move waits for its gate, main keeps adding references to the old path in files the move never touched; every re-merge scans main's changes since the last merge base for every spelling of the old path and runs the tests that read them, leaves a path stored with its commit for its owner to re-pin, and merges any follow-up the moved tree depends on into the move branch.
tags: [lesson, review, merge, paths, gate]
timestamp: 2026-11-28
---

A long-lived path move is re-merged with main several times before its
composed gate passes. Main keeps landing work in the meantime. Some of it adds
new references to the old path, in files the move never touched. A clean
textual merge says nothing about those files.

Two moves in a tidy of the aweb root, on 2026-11-27 and 2026-11-28, each paid
for this:

- **Moving `channel/`, `channel-core/` and `pi-extension/` under
  `packages/`.** A composed gate failed because a test that had just landed on
  main read `channel-core/src/channel.ts` through a dict key at the old path.
  The same main also brought a doc line at the old path. Both were fixed in
  the move branch at the next re-merge (91d36215d6, 25fd2c8597), the test fix
  shown red first. The failure cost a gate slot and a re-gate of the whole
  composition.
- **Moving `spec/` to `docs/spec/`.** Re-merges brought new `spec/trust-model`
  references in vector docs and in trust-web case prose (7fcb3cb947).
  `scripts/check-doc-paths.sh` did not flag them, because `spec/` was outside
  its `TOP_LEVEL` list.

# Stored (path, commit) pairs are history readers

A fixture or corpus entry that records a path together with the commit it was
taken at is correct at that commit. The trust-web case files
(`docs/vectors/trust-web-cases-v1.json`, `trust-web-cases-model-v2.json`)
record the model as `{path: "spec/trust-model", commit: ...}`. The move must
not rewrite such a path: the pair would then name a path that did not exist at
that commit. Only the entry's owner re-pins it, changing both fields together.
The move tells the owner the new path.

# How to apply

- At every re-merge of a move branch, list main's changes since the previous
  merge base, outside the moved tree, and search them for the old path in
  every spelling: the full string, each segment in join form, and dict keys
  or table entries. Then run the tests that read the files those hits are in,
  not only the tests the move changed.
- Do not rely on a path checker for this. A checker with a fixed list of
  directories stays green for references outside its list.
- When a hit stores the path next to a commit, leave it and tell its owner.
- When a follow-up change that the moved tree depends on lands while the move
  waits, merge it into the move branch, resolve it with the new paths there,
  and get that merge reviewed. The composed gate stack allows no hand-merges,
  so a conflict left for composition stalls the move. The move of
  `channel/` and its siblings carried two follow-ups this way (96cf6e6b81,
  853ff595a).

This is the path-move case of the incoming-callers rule in
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md):
main's new readers of the old path are affected sites of the merge even when
nothing conflicts.

Limits: aweb monorepo only, seen on two moves.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-root-tidy, 2026-11-28;
notes/moving-an-aweb-path-check-outside-consumers.md. The gate failure and
the no-hand-merge rule of the composed stack are source-reported. The harvester
confirmed at aweb main 0b30ddc808 that `docs/spec/` exists and `spec/` does
not; that both trust-web case files still record `spec/trust-model` as their
model path; that `check-doc-paths.sh` has a fixed `TOP_LEVEL` list without
`spec`; that 7fcb3cb947, 96cf6e6b81 and 853ff595a are on main; and that
91d36215d6 and 25fd2c8597 are on the move branch.
