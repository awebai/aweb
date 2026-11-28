---
type: Lesson
title: A step that installs a uv-managed Python can change other projects' interpreter
description: In a shared test image, a step that downloads a uv-managed Python makes later syncs of unpinned projects choose that interpreter; a reused venv hides that its wheels were never cached, only a fresh offline venv shows it, and a step that needs its own interpreter installs it in its own UV_PYTHON_INSTALL_DIR.
tags: [lesson, python, uv, docker, test-image]
timestamp: 2026-11-23
---

uv's interpreter discovery sees managed Pythons that any earlier step in the
same image installed. When one image step runs `uv sync --python 3.14` and uv
downloads a 3.14 build into the shared managed-Python directory, a later sync
of a project that does not pin its interpreter can choose 3.14 too. If that
project's wheels were cached for the original interpreter only, an offline
build fails on a missing wheel (here, the cp314 `pydantic-core` wheel).

The failure appears only when two heads that each pass alone are composed in
one image, and neither diff shows its cause. A venv reused from an earlier
build hides it, because it keeps its old interpreter; only a fresh offline venv
shows the missing wheel.

# How to apply

- A step that needs its own interpreter installs it in a private
  `UV_PYTHON_INSTALL_DIR`, so discovery for the image's other projects keeps
  the original interpreter. The Hermes test step does this in
  `scripts/test-hermes-aweb-platform.sh` (3e3961c82d, on the test-train
  branches, not on main).
- When a project fails in a composed image but passes alone, check which
  interpreter its sync chose and what earlier steps installed, before looking
  for the cause in the failing project.
- Prove an offline image build with a fresh venv, not one reused from an
  earlier build.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-aw-tests-1, 2026-11-23; notes/an-image-step-can-change-other-projects-python.md. In test train 3c39900467 the key-holder build missed the cp314 wheel after the Hermes sync step downloaded Python 3.14.6; at 2caffc6ba1, without that step, it passed; with 3e3961c82d the amd64 run built and verified with 3.12.16; at 3023eedf40 the composed image chose the right interpreters. Checked: 3e3961c82d adds `UV_PYTHON_INSTALL_DIR` to the Hermes `uv sync --python 3.14` step.
