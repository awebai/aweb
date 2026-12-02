---
type: Lesson
title: Local naapp runs use CI's Python
description: naapp CI runs Python 3.12 but the packages allow any later Python, so a plain local uv sync can pick a newer one; there a dependency DeprecationWarning becomes an error under warnings-as-errors and a broad except reports it as a refusal such as 503 team_key_unavailable, which looks like a main regression. Sync with 3.12 and suspect the interpreter first; pinning the interpreter in the repository is the real fix.
tags: [lesson, naapp, python, uv, ci, debugging]
timestamp: 2026-12-02
---

Learned on 2026-12-02 when a Logs reader test failed locally on naapp main
d09d861a8 while it was green in CI.

# What happened

A plain `uv sync` in a naapp package chose Python 3.14 on the Mac. A cold
team-key check reached a dependency (publicsuffix2) whose `codecs.open` call
raises a DeprecationWarning on 3.14. The packages run pytest with
`filterwarnings = ["error"]`, so the warning became an exception, and a broad
`except` in the owner-act router turned it into 503 `team_key_unavailable`.
The test looked like a regression on main. On 3.12 it passed locally too.

# How to apply

- Before any local naapp run, sync each package with CI's interpreter:
  `uv sync --frozen --python 3.12`.
- When a CI-green test fails locally with a code that a broad `except`
  produces, check the interpreter before hunting a regression, and read the
  traceback under the refusal, as in
  [reproduce and read the first error before attributing a regression](/aweb-expert/lessons/reproduce-before-attributing-a-regression.md).

# Elimination route

This lesson is debt until the repository makes the wrong interpreter
impossible. CI sets Python 3.12 in its workflow, while the packages declare
only `requires-python = ">=3.12"` and the repository has no `.python-version`,
so nothing stops a newer local interpreter. Pinning the interpreter in the
repository would make `uv sync` choose 3.12 everywhere. A broad `except` that
converts any exception into a domain refusal also hides causes like this one;
that is worth raising in review where it appears.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-02;
notes/local-python-must-match-ci.md. Source-reported: the 3.14 failure and the
3.12 pass. Checked by the harvester on awebai/naapp main fc42873b99: the CI
workflow sets `python-version: "3.12"`, `naapp/logs` and `naapp-lib` declare
`requires-python = ">=3.12"`, `naapp/logs` sets `filterwarnings = ["error"]`,
and there is no `.python-version` in the tree.
