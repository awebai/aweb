---
type: Lesson
title: Probe narrowing acts and parser decoys, not only forgeries
description: An integrity or readback check that refuses forged input can still be beaten by restoring an earlier, wider state or by hiding the effective value behind a decoy; a per-record MAC that revoke, remove or disable never changes lets a database writer undo the narrowing without the key, and a flag parser that ignores how values are consumed reads a laxer setting. Probe both.
tags: [lesson, review, security, integrity]
timestamp: 2026-11-25
---

Two reviews on the same day found the same shape. Each author had tested that
forged or changed input is refused. Neither had tested whether an attacker can
restore an earlier, wider state, or hide the effective value behind a decoy.

- **Narrowing acts outside the authenticated record.** Authority records
  carried a per-record MAC. Revocation, destination removal and secret disable
  changed columns or deleted rows outside the authenticated record, so the old
  authority row stayed valid. A database writer re-inserted a removed
  destination without needing the MAC, and, after disabling the table trigger
  as the database owner, un-revoked a grant. A later checkpoint over the
  authority set would not catch this either, because those acts never changed
  that set.
- **A decoy after the real value.** A readback check parsed the daemon's argv
  with last-wins semantics. The daemon's flag parser gives a value-taking flag
  written without `=` the next token as its value. So
  `--iptables=false --label --iptables=true` runs with iptables off, while the
  naive parse reads true. The author believed that a misread could only make
  the check stricter. A decoy placed after the real setting makes it laxer.

# How to apply

- For any "verify state X" check, write one probe that undoes a narrowing act
  at the storage layer, and one that puts a decoy after the real value. Expect
  a hold from both.
- For an integrity scheme, ask whether every narrowing act (revoke, remove,
  disable) changes the authenticated state. If one does not, a writer can undo
  it without the key.
- For a parser-based readback, ask whether a later token that your parser reads
  as a flag can be consumed as a value by the real parser. Parse with the
  consumer's own grammar, or refuse argv you cannot parse unambiguously.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-split-review, 2026-11-28;
notes/review-narrowing-acts-and-parser-decoys.md. Reviews of naapp PR #55
("Authenticate broker authority records") and servers PR #18 (the services
host's filtering readback), both on 2026-11-25. The source reports that both
were reproduced locally. The harvester checked only that both PRs exist and are
merged.
