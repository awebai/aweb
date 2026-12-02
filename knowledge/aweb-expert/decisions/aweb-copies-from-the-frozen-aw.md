---
type: Decision
title: aweb copies what it needs from the frozen aw, and the copy answers to the contract
description: The clean aweb client takes cleaned copies of aw's code into cmd/aweb or aweb-only packages and never edits aw or the shared packages aw builds on, not even to share code; where a copied commit falls short of a standing-contract scenario the copy is fixed and the head lists each difference, and a delta claims what a copy carries only after reading the copied code's body.
tags: [decision, aweb, aw, porting, frozen, contracts, review]
timestamp: 2026-11-30
---

Decided on 2026-11-30 during aweb-adyx.25. An earlier coordinator ruling the
same day (af907115) moved shared logic into internal packages that both
clients would call. The operator corrected it the same day, relayed by the
coordinator (e54796a6): aweb is a copy of aw with only the code it needs,
cleaned, and aw stays frozen and retires. Acceptance is **source-reported**
(coordinator relay e54796a6).

# Decision

- **Never edit aw to share code.** Leave `cli/go/cmd/aw` unchanged, and also
  the packages aw depends on (`internal/wake`, for example). Editing a shared
  package changes aw's code even when `cmd/aw` is untouched.
- **Port into aweb's own code.** Copy what aweb needs into `cmd/aweb` or a
  package only aweb imports, and clean it there. A copy is not a second live
  implementation, because aw doesn't stay live.
- **Pin values that must match aw's runtime.** Where a copied value has to
  equal aw's (the wake broker's socket-path limit, for example), a test
  compares the copy with aw's package, so a mismatch fails. In the case above
  that test failed when the limit was set wrong.
- **Check the freeze mechanically.**
  `git diff origin/one-organisation -- cli/go/cmd/aw <shared packages>` must be
  empty for an aweb head.

# Rejected

Moving aw's logic into a shared internal package that both clients call. It
looks like "one implementation", but it edits the frozen client and the code
aw builds on. The fix for adyx.25 (f631ff5e53) left `cmd/aw` and
`internal/wake` identical to one-organisation; one-organisation now carries an
aweb-only wake package beside aw's.

# The copy answers to the standing contract

"Reuse, don't reinvent" means copying aw's code, not its gaps. aweb's
specification is the standing contract, not aw's behaviour.

- Before porting a commit, read the contract scenario it serves: its answer
  shape, exits, relations and recovery line.
- Where the copy falls short of the scenario, fix the copy, and list each
  difference in the head and its commit message, so the reviewer and Antares
  judge it against the spec rather than against aw.
- Example (aweb-adyx.11.5 head A): aw's revoke built its receipt only after the
  subject check and the client selection, so those failures released nothing;
  the contract requires a release on every failure.

# Read the body before claiming what a copy carries

A design delta that says a port "copies X" is a claim reviewers and Antares
rely on. Read X's body before making it, not its outline. Check every file it
writes and every lock it takes against what the target allows (for a standing
home, its allowed entries and its one lock). In aweb-adyx.11.5 head C a custody
delta written from a function outline claimed it copied a capture fence whose
central mechanism a standing home refuses, and the claim had to be corrected.
Where only the outline has been read, say "to be confirmed on reading".

# Relationship to other knowledge

This is about code ownership. [Converged decisions stay frozen](/aweb-expert/lessons/converged-decisions-stay-frozen.md)
is about not reopening decisions; the two are independent.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-11-30;
notes/aweb-ports-from-frozen-aw.md, notes/standing-contract-wins-over-copied-aw.md,
notes/read-before-claiming-a-copy.md. The harvester confirmed on
`origin/one-organisation` that an aweb-only wake package
(`cli/go/aweb/internal/wake`) sits beside aw's `cli/go/internal/wake`. The
rulings and review outcomes are source-reported.
