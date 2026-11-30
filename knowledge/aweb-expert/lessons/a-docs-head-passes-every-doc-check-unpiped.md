---
type: Lesson
title: A docs head passes every doc check, run unpiped
description: A design-page head runs all three doc checks (doc paths, doc links, vector provenance), since make freshness covers only the first two; a file that is not on the base branch is cited as SHA:PATH; and a check is never piped into tail inside an && chain without pipefail, because the pipeline then returns tail's status and the commit and push go ahead.
tags: [lesson, docs, process, shell, verification]
timestamp: 2026-11-29
---

Recorded by an aweb-expert contract seat on 2026-11-29, from two heads of one
design page.

# What happened

- **A check left out.** The seat reported "entry checks green" after running
  doc links and vector provenance only. `scripts/check-doc-paths.sh` was
  failing on that head, and nobody noticed: the page cited a file that existed
  only on another branch. Two more commits were needed to fix it.
- **A failing check, pushed.** A later head ran
  `check-doc-paths.sh | tail -1 && git commit … && git push`. A pipeline
  returns the status of its last command, so `tail` succeeded, and the commit
  and push went ahead although the check had failed. The bad head was
  published until the next commit fixed it.

# How to apply

- **Run all three doc checks on a design-page head:** doc paths, doc links and
  vector provenance. `make freshness` runs doc paths and doc links, but not
  `make test-vector-provenance`. Report which of the three you ran.
- **Cite a file that is not on the base branch as `SHA:PATH`**, for example an
  approved edition on another branch or a sibling design that has not landed.
  It names the exact bytes you relied on. The doc-path check matches only
  backticked paths that start with a top-level directory, so it skips a
  `SHA:PATH` reference rather than validating it. Check the object yourself
  with `git cat-file -e SHA:PATH`.
- **Never pipe a gate check into a commit or push chain** without
  `set -o pipefail` in the same shell. Better, do not pipe it at all. Read the
  check's own last line as well as the chain's status.

The elimination route is one docs target that runs all three checks, and a
pre-push run of it. Until one exists, this lesson is the gate.

Evidence: OKF proposal from aweb-expert/aweb-expert-aw-contract, 2026-11-30; notes/cite-off-branch-files-as-objects.md; notes/pipe-hides-a-failing-check.md.
