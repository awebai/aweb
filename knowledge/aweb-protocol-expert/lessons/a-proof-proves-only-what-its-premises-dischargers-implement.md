---
type: Lesson
title: A proof proves only what its premises' dischargers implement
description: Before relying on a formal model's theorem, trace each premise to the code path that discharges it, because issuer and verifier obligations can be folded into a definition; judge an authority lane by the evidence mode it actually reads, not by its name; and carry a comparison across SHAs only after showing the deciding source is byte-identical.
tags: [lesson, review, model, trust-web, standing, revocation, evidence]
timestamp: 2026-12-02
---

An independent review of the Trust Web on 2026-12-02 (task aweb-adzf.11)
compared a corrected Lean model with aweb one-organisation at 0a15e31d99. The
model built cleanly with only standard axioms (778 theorems, model commit
091abc497, source-reported). Two shortcuts would each have hidden a release
blocker.

# A green proof hides obligations folded into its premises

A theorem holds only if its premises hold in the implementation. A model can
put an obligation inside a definition instead of stating it as a step. The
standing model's feed-completeness premise defines what counts as a live
credential, so "revoking an identity or an ancestor ends its team credential"
is assumed by the definition, not proved. A clean build says nothing about
whether the registry meets that obligation.

At 0a15e31d99 it does not:

- `docs/awid-sot.md` (the commit rule) says that revoking the identity or any
  ancestor, replacing its bound key, or reassigning its bound address ends the
  affected credentials' standing.
- The registry appends standing invalidations only on the team-certificate
  routes (`append_invalidations` in `awid/src/awid_service/routes/teams.py`,
  its only two call sites). Identity, ancestor, key and address changes
  append nothing.
- Under the standing cutover the server reuses the identity evidence verified
  at connect as "covered by the issuer's feed" (`team_auth_deps.py`), so it
  never notices those changes either.

The effect, once standing is switched on, is that an agent whose identity or
issuing person is revoked, but whose team certificate stands, keeps being
admitted. The source classed this as a missing registry issuer obligation that
blocks the standing cutover but not the current default, where the cutover is
off.

# A lane's name is not its evidence mode

`get_live_team_identity` serves acts that create authority: grant mint, app
installation and approval, task answers and hook owner acts. It takes the
non-standing path, which verifies the certificate with
`EvidenceMode.CACHED` (`_verify_admitting_certificate` in
`server/src/aweb/team_auth_deps.py`). It reads FRESH only after a
bad-signature team-key refresh. The cached team revocation list is fresh for
60 s, may serve 60 s stale, and has a 15-minute outage grace
(`_TEAM_REVOCATIONS_*` in `awid/src/awid/registry.py`). "Live" here means "not
the standing path", not "checked live". This reproduces both disagreements
filed as aweb-adyz.2 on one-organisation source.

The normative documents also disagree with each other: `docs/aweb-sot.md`
allows the cache, while the agreed spec and the team-auth envelope require a
live owner check at each decision. Settle that by ruling, never by aligning
the text down to the code: see
[accepted guarantees change only by ruling](/aweb-protocol-expert/lessons/accepted-guarantees-change-only-by-ruling.md).

# Carry a comparison across SHAs only on identical source

The review reused an earlier product comparison made at 8cd0e927. That was
sound only because `git diff 8cd0e927 0a15e31d99 -- server awid key-holder`
is empty (checked by the harvester). A pin that differs in those trees, such
as an older pilot pin, gets no such carry-over. This is the comparison form of
[a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md).

# How to apply

- For each theorem you rely on, list its premises and the definitions they
  unfold to. For each one, name the code path that discharges it, issuer side
  and verifier side. A premise with no discharger is an open finding, however
  green the build is.
- For each authority lane, read which evidence mode it actually passes
  (cached, stale-allowed, fresh) and compare that with what the design
  requires at that decision. Do not accept a "live", "fresh" or "checked"
  name as evidence.
- Before carrying a result to another SHA, diff the trees that decide it and
  show the diff is empty.
- The real fixes are code: the registry appends invalidations on every change
  the commit rule names, and authority-creating acts read the evidence mode
  the ruling requires. Update this lesson's examples once those land.

This refines
[shared vectors prove only what they pin](/aweb-protocol-expert/lessons/shared-vectors-prove-only-what-they-pin.md):
a corpus proves only what it pins, and a proof proves only what its premises'
dischargers implement.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-trust-web-review, 2026-12-02; notes/review-lessons-model-premises-and-live-names.md, notes/identity-changes-do-not-retire-standing.md, notes/live-lane-is-cached.md, notes/oneorg-server-equals-prior-comparison-base.md.
The harvester checked at aweb one-organisation 0a15e31d99: the two
`append_invalidations` call sites, the commit rule in `docs/awid-sot.md`, the
standing-identity reuse and the CACHED evidence on the `get_live_team_identity`
path in `team_auth_deps.py`, the registry cache constants, the revocation
window in `docs/aweb-sot.md`, the live-check sentence in
`docs/team-auth-envelope-v2.md`, and the empty diff from 8cd0e927. The Lean
build figures, the spec appendix, the other standing heads, and the
reproduction of aweb-adyz.2 are source-reported. One review.
