---
type: Lesson
title: A reconcile is checked over the whole tree
description: A head that merges an imported tree or the moved base into a branch is judged by the repository's checks over everything the merge brings in, not by the checks of the packages its author wrote; before handing it over, run the full static-check set the landing reviewer runs (the inventories included) and build and vet every Go package the merge touches, tests included. A clean textual merge can fail both, and framework CI builds no Go.
tags: [lesson, review, landing, static-checks, go, merge]
timestamp: 2026-12-07
---

The team rule is to run the tests of every package you touched. For a
reconcile or integration merge, "touched" means everything the merge brings
onto the branch, not the packages the author wrote. Two defects on one
reconcile task (aweb-adyk.2.2, December 2026) each cost a review round because
the author ran only the checks of their own packages:

- **A repository inventory saw an imported file.** The reconcile heads brought
  an imported framework tree onto one-organisation. The author ran the vector
  provenance, private-boundary and doc checks and their own packages' tests,
  but not `make test-identity-primitives`. Its TypeScript inventory refuses a
  dynamic import that hides an identity primitive, and an imported
  `framework/.../probe-runtime.mjs` hid `node:crypto` that way. The coordinator
  caught it before landing.
- **A clean merge did not compile.** A later merge of one-organisation left the
  `cmd/aweb` test package with two `mustRead` helpers, one from each side, so
  its tests did not build. Neither side was wrong alone; only the merged tree
  fails. The review caught it.

Neither is caught elsewhere: author-scoped runs pass, and the framework CI
workflow runs only Node checks and builds no Go.

# How to apply

Before handing over a head that merges a new tree or the moved base:

- Run the repository's whole static-check set as the landing reviewer does,
  not a subset chosen by what you wrote. Checks that inventory the repository
  (identity primitives, vector provenance, the private boundary, the doc
  checks) see every imported file.
- Build and vet every Go package the merge touches, test files included
  (`go build ./...` and `go vet ./aweb/...` from the Go module; `go vet`
  type-checks test files, `go build` does not).
- Put the output in the review request, as for any other head.

The elimination route is tooling: one target that runs the landing reviewer's
static set, and CI that builds and vets the Go packages on the branch. Until
one exists this is a habit. It extends
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md)
from a change's own contract surfaces to everything a merge brings in.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/reconcile-runs-every-repo-static-check.md (heads 8f7eaa2f and b94dc683, caught in 5f5dc245 and fixed in 0abd5045; head cfea9913, caught in 2483bea7 and fixed in 98fe5d4d, landed as e72d8269). The harvester confirmed the make targets and the Node-only framework workflow on one-organisation at 98fe5d4d0.
