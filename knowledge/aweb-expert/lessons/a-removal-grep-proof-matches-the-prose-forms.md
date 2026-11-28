---
type: Lesson
title: A removal's grep proof matches the prose forms
description: Docs, READMEs and skills name a removed feature in words ("work and claim notifications", "app/work/claim awakenings"), which an identifier grep never matches; add the plain-word, slash, "and" and "X notification" forms to the proof, read every hit, and make the release note say how the replacement behaves differently.
tags: [lesson, removal, verification, grep, docs, release-notes]
timestamp: 2026-11-28
---

A removal's grep proof is evidence of absence, so it is only as wide as its
patterns. In November 2026 the E1.4 removal of the work and claim wakes
searched for the event types and Go constants and came back clean. Review then
found four shipped guides that still promised the removed wakes: a README, an
adapter doc, and a skill with its generated copy. They named the feature in
prose ("work and claim notifications"), abbreviated and combined ("app/work/claim
awakenings"), which no identifier pattern matches.

The same review found a second gap. The CHANGELOG pointed users of a removed
contact-send tool at its replacement by name only. The replacement routes
differently: an address send reaches the address's current holder, where the
removed tool held the send to the contact's stored identity and refused a
reassigned address. Naming a replacement without that difference hides a
behaviour change.

# How to apply

- For every removed feature, add its prose forms to the proof: the plain
  words, slash and "and" combinations, and "X notification", "X awakening",
  "X event" phrasings. Search docs, READMEs and skills, including generated
  copies.
- Read each hit and sort it as edit or immutable. A clean identifier grep is
  not a clean proof.
- A release note for a removed tool or command says what its replacement does
  differently, not only its name.

This widens the same proof as the open harvest lesson "Prove a removal removed
everything" (search must be able to match, immutable exceptions listed, orphans
found by dead-code diffs), which covers different gaps; the maintainer may fold
the two together once both are accepted. It is a case of
[review every site on both axes](/aweb-expert/lessons/review-every-site-on-both-axes.md):
the prose sites are sites of the removal.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-e1-removals, 2026-11-28;
notes/removal-grep-proof-must-match-prose.md. Checked by the harvester: the
fix commit 133c3687cd on the E1 removal branches (not yet on main at
a7280d6d6) changes the four guides and the CHANGELOG note as described.
