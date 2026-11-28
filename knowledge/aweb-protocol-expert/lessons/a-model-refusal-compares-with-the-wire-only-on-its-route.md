---
type: Lesson
title: A model refusal compares with the wire only across its route and as a single fault
description: Compare a formal model's refusal with the implementation only when every model constructor that maps to the same wire route refuses that exact request, and only when every premise but the named one holds, counting parties derived from the arguments as part of that one change; otherwise the comparison files false disagreements or agrees by accident of check order.
tags: [lesson, conformance, model, testing, refusals, trust-web]
timestamp: 2026-11-28
---

A formal model of the trust web refuses per constructor ("revokeChild
refused: Issuer"). The wire carries no constructor. It carries a route, the
arguments and the signer, and the implementation decides from those alone.
Two conditions must hold before a model refusal is compared with the wire
answer.

# Route union

The model's "reachable" is existential over constructors, so a request is
allowed on the wire if **any** constructor mapped to its route allows it.
Emit or run a refusal case only when every constructor on that route refuses
that exact request.

- Example: revokeChild of alice, asked by alice herself, is the same wire
  request as revokeSelf of alice. AWID's identity-revocation route only
  classifies the signer as the root, the subject itself or the parent
  (`_actor` in `awid/src/awid_service/id_revocation.py`), so it accepts the
  request, correctly. Two emitted refusal cases had asker equal to subject and
  would have been filed as disagreements. The model author replaced them.
- Registration cases with a wrong Issuer or Asker were unaffected: there the
  signer controls no constructor's parent.

This applies to any model-to-implementation comparison where a model has
several constructors for one wire operation.

# Single fault

Every premise except the named one must hold. A party that follows from the
arguments counts as part of the one change, not as a second fault: the
team's controller for admit, remove and admitAdmin; the cert org's root for
registerByRoot; the subject for revokeSelf.

- Why: a case that fails two premises agrees only when the code happens to
  check them in the model's order, so it can pass for the wrong reason. It
  also hides the second check from the comparison.
- Example: an admit.NotAdminTeam case was built with an asker that also
  failed Authorised. AWID answers Authorised's 403 ("Only the team controller
  can perform this action", `awid/src/awid_service/routes/teams.py`) first, so
  the case would have compared against Authorised's refusal and agreed for the
  wrong reason.

This is the model-comparison form of the two-fault rule in
[shared vectors prove only what they pin](/aweb-protocol-expert/lessons/shared-vectors-prove-only-what-they-pin.md).
An exact replay is not a second act either: see
[an exact AWID registration replay is a retry](/aweb-protocol-expert/lessons/an-exact-awid-registration-replay-is-a-retry.md).

# Status

Agreed with the model author on 2026-11-27 and applied in the reviewed case
emission (PR 295), as the source reported. The final run had 39 of 43 cases
agreeing and 4 filed disagreements, source-reported. The trust-web runner is
frozen on the current model version, so these rules must be carried to the
one-organisation version by hand.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-model-cases, 2026-11-28; notes/refusal-case-wire-comparability.md.
