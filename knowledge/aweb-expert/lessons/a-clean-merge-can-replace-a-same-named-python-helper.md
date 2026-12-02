---
type: Lesson
title: A clean merge can replace a same-named Python helper
description: When two heads each add a module-level function of the same name to a shared Python case module, Git merges them without a conflict and the later definition silently replaces the earlier for every caller; the Go suites and static guards do not run those cases, so after such a merge run the duplicate-definition guard, check each helper's callers, and call the merge verified only after the cases have run in their lane.
tags: [lesson, merge, composition, python, testing]
timestamp: 2026-12-02
---

The user-paths case runner (`scripts/e2e/user_paths_aweb.py`) is one Python
module that collects cases from many heads. Two heads each defined a
module-level `home_files`: the encryption cases' `home_files(member)`, taking a
connected member, and the identity-create cases' `home_files(home)`, taking a
home path. The two definitions sat in different parts of the file, so Git
merged them with no conflict. Python keeps the last definition of a name, and
the module still imports, so nothing fails until a case that expects the other
signature runs.

The B10 composition passed every Go suite, the static guards and the gate's
unit tests. Its identity-create cases would have raised TypeError in the
user-paths lane. The coordinator caught it before the composition was used.
The same collision had already been fixed once, on a branch the merge did not
include.

# How to apply

- After merging heads that both touch a shared Python case module, run the
  gate's duplicate-definition guard,
  `test_the_case_runner_defines_each_helper_once` in
  `scripts/test_user_paths_gate.py`, and its companion argument-kind check.
  They read that one module; another shared Python module has no such guard,
  so check it for repeated top-level names yourself.
- For every helper the merge brought in, find its callers and check they pass
  the kind of argument that definition takes.
- Go suites and static checks do not execute the Python cases. A composition
  or merge that carries user-paths cases is verified only once those cases have
  run in their lane at the exact head.

This is a case of
[review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md):
a textually clean merge breaks callers, here by replacing a definition rather
than removing one. The guard is the code-level fix for exact duplicates, as
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md)
asks: name it in the focused run.

Checked by the harvester on 2026-12-02 on the aweb branch
`agents/aweb-expert-wake-fixes-b10-composition` at b8d749b0b4: both guards
exist there, `home_files` is defined once, and commits c427f1bc99, 5f70956a51,
1703d92f8a and b8d749b0b4 exist with the described subjects. The guards were
not yet on one-organisation at that date. The coordinator's block and the
17/17 user-paths lane run are source-reported.

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-02;
notes/merges-can-collide-on-same-named-python-helpers.md.
