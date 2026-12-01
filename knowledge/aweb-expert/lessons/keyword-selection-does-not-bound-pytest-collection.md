---
type: Lesson
title: Keyword selection does not bound pytest collection
description: Use explicit files or node IDs when a focused check needs to limit discovery and import cost, and still select the surrounding contract guards.
timestamp: 2026-12-01
---

Pytest's keyword filter removes collected items. Discovery, module imports and collection hooks can already have run when the filter reduces the execution set. Fixtures used by the selected items can also dominate the runtime.

When the cost of a focused test matters, start with explicit files or node IDs and include the relevant test neighbours. Attribute any unexpected resource use to the exact run and separate collection cost from selected fixture and test cost.

This refines [focused proof includes the contract guards](focused-proof-includes-the-contract-guards.md). See pytest's [keyword deselection](https://docs.pytest.org/en/stable/_modules/_pytest/mark.html#deselect_by_keyword) and [collection and execution order](https://docs.pytest.org/en/stable/_modules/_pytest/main.html#pytest_runtestloop).
