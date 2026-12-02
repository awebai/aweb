---
type: Lesson
title: A pytest plugin support module is not a test path
description: In the aweb server tests, a fixture module that test files load by its bare name through module-level pytest_plugins breaks those tests with "fixture not found" when it is passed as a test path ahead of them, and a lone rerun passes; keep support modules out of grep-built test lists, and check collection order before blaming concurrency.
tags: [lesson, pytest, fixtures, test-selection, server-tests]
timestamp: 2026-12-01
---

`server/tests/test_chat_http.py` and `server/tests/test_messages_http.py` get
the `route_pair` fixture through a module-level
`pytest_plugins = ("chat_pair_support",)`. A focused suite built by grepping
for a symbol (`route_pair`, `send_chat`, a federation helper) also matches
`tests/chat_pair_support.py`, and an alphabetical list puts it before the
`test_*` files. Collected first as a test path, it leaves every `route_pair`
test in both files erroring at setup with `fixture 'route_pair' not found`.
Run alone, each file passes, which invites the wrong explanation: the source
first blamed concurrent runs and had to correct it in review.

Verified by the harvester at aweb main 8a93651be7 with `pytest --setup-plan`
(no database needed) under pytest 9.2:

- support module listed first, then both test files: 32 setup errors (21 and
  11), all `fixture 'route_pair' not found`;
- both test files without the support module: no errors;
- support module listed after both test files: no errors.

So the trigger is the support module being collected before its consumers,
not its mere presence. A minimal plain-pytest reproduction outside the suite
did not fail, so the exact pytest mechanism is not established here.

# How to apply

- Build focused suites from `tests/test_*.py` only, or filter support modules
  out of any grep-built list.
- When setup errors vanish on a lone rerun, rerun the same full list and
  select one failing test with `-k` before attributing the errors to
  concurrency, load or flakiness. Collection order is part of the test
  context, as in [reproduce the whole test context](/coordinator/reproduce-the-whole-test-context.md).

# Elimination route

This should be code, not a lesson. `server/tests/conftest.py` already loads
its other support modules by package-qualified name (`tests.real_stack`,
`tests.chat_coverage_support`). Changing the two test modules to
`pytest_plugins = ("tests.chat_pair_support",)` removed all 32 errors in the
same support-first run (a harvester probe on main 8a93651be7, not committed).
Until such a change lands, the rule above holds; once it does, this lesson
should be superseded. The finding rests on one fixture module.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-12-01; notes/support-module-as-test-path.md.
The source reproduced it on 2026-12-01 in an outbound federation suite at
d375994279; the harvester's reruns on main are above.
