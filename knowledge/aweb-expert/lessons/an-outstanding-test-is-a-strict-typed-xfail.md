---
type: Lesson
title: An outstanding test is a strict xfail on a typed error
description: A test case that cannot pass until another task lands is marked xfail with strict=True and raises set to an exception class naming the missing prerequisite, on those parameters only; any other failure stays red and the blocker landing turns the suite red.
tags: [lesson, testing, pytest, xfail]
timestamp: 2026-12-05
---

A skip never reports that its blocker has landed, and a bare xfail swallows
every unrelated break in the same case. The pattern, on terms the coordinator
set for the standing-seat work:

1. Give the missing prerequisite its own exception class and raise it exactly
   where the prerequisite is missing. A generic error such as
   `FileNotFoundError` also matches real faults.
2. Mark only the blocked parameters, with `pytest.param(..., marks=...)` in one
   explicit cross product so node ids do not change:
   `xfail(strict=True, raises=<that class>, reason=<this task and the blocker>)`.
3. Keep the real assertions in place for the day it lands.

# How to apply

- Show the mark can fail: raise another exception in a marked case, and put the
  mark on a passing case. Both must be reported as failures.
- Count outstanding cases separately; they are not coverage.
- `strict=True` without `raises` is the weak form: it still hides any other
  failure in the case.

This is the xfail form of
[a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-10;
notes/expected-failure-confined-to-typed-prerequisite.md.
