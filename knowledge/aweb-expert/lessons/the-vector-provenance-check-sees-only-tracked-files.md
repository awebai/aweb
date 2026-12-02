---
type: Lesson
title: The vector-provenance check counts comment citations and sees only tracked files
description: Any tracked code file that names a public docs/vectors/*.json file, even in a comment, must be classified in scripts/check_vector_provenance.py, while a new unstaged file passes the check falsely because it scans only tracked files; stage new files and run `make test-vector-provenance` with the other static checks before asking for review.
tags: [lesson, testing, static-checks, vectors, provenance]
timestamp: 2026-11-30
---

Learned twice on 2026-11-30.

- **A comment citation counts.** In aweb-adyx.25 a wake head landed with three
  code comments that cited public vectors. The handback had run gofmt, go vet,
  the Go tests and the landing check, but not `make test-vector-provenance`.
  The landed head broke the check, and a separate one-file follow-up was
  needed.
- **Only tracked files are scanned.** In aweb-adyx.11.5 head A, a new file that
  named a vector passed the check while it was unstaged. The harvester
  confirmed on `origin/one-organisation` that the script builds its file set
  from `git ls-files`.

# How to apply

- When a change adds a vector name to a code file, even in a comment, add the
  file to the list that fits in `scripts/check_vector_provenance.py`:
  `NON_CONSUMING_CODE_REFERENCES` (marker: the vector path) for a citation,
  or the consumer lists for code that reads the vector.
- `git add` new files before running `make test-vector-provenance`.
- Run it with the other static checks before asking for review.

This is one of the contract guards that
[focused proof includes the contract guards](/aweb-expert/lessons/focused-proof-includes-the-contract-guards.md)
asks for. The elimination route is for the check to scan untracked,
non-ignored files too.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-30;
notes/cite-a-vector-classify-it.md.
