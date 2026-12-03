---
type: Decision
title: Supported journeys survive aw's removal; the namespace-root issuer lives in aweb
description: No step of a supported journey relies on released aw or on a bridge between aw and aweb state, because aw will be removed; so signing a first person's certificate as the namespace root (O0) is native aweb, a reviewed port of aw's attended --as-root exchange, not released aw.
tags: [decision, aw, aweb, namespace, onboarding, identity]
timestamp: 2026-12-03
---

The operator's direction of 2026-12-03, given while choosing the attended O0
issuer (task aweb-adyx.11.1.1). The coordinator had recommended released aw
1.36.60 as the issuer, as existing, reviewed reuse. The operator rejected it,
asking how people would work once aw is fully removed, and then accepted the
native route with "i do not want _any_ shortcuts". Acceptance is
**source-reported**: the source's session with the operator, relayed to the
coordinator in mail 23d13626 for recording and scoping.

**Status at harvest.** This is the operator's stated direction, not yet a
recorded spec change. `docs/design/aweb-cli.md` on `one-organisation`
(cd78502471, around line 614) still says that signing as the namespace root
stays outside the clean client; the coordinator is taking the exact design
change to the operator. When that change lands, the design document is the
source for the command shapes and this concept keeps only the rule and why.

# Decision

- **The rule.** No step of a supported journey may rely on released aw, or on
  a bridge between aw and aweb state: a copied key file, a redirected HOME, a
  fixture-only root. aw will be removed, and a step that needs it then has no
  route at all.
- **The case that set it.** Signing a first person's certificate as the
  namespace root is done by native aweb: preparing the namespace controller,
  creating the team (namespace first, then the team bound to its team key),
  and a port of aw's attended `id child invite|receive|approve --as-root`
  exchange that reads the controller from the aweb home. Namespace root, team
  key, person key and member admission stay separate within aweb.
- **How to apply.** Before proposing released aw for any step, ask whether the
  step must survive aw's removal. If it must, the proposal is a reviewed port
  into aweb, naming the aw code it copies, not a call out to aw.

# Rejected

Released aw as the O0 issuer, with native aweb doing the rest. It looked
conservative and was a dead end:

- It is not reuse of a step that must outlive aw; it is a dependency on the
  tool being removed.
- The split forces a controller-key transfer that neither tool supports. aw
  reads the controller key only from `$HOME/.awid/controllers`, with no
  override and no import command (aw 584ca030, `awconfig/state.go`); native
  aweb reads only `<home>/controllers` and refuses a symlinked directory
  (be4c238b53, `standinghome/controllers.go`). Bridging them needs exactly the
  file copy or HOME redirect the rule forbids.
- aw 1.36.60's team creation sends `create_team` without the `team_did_key`
  the current registry requires (aw 584ca030, `awid/registry_team.go`), so the
  released tool cannot complete the journey anyway.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-03;
notes/the-namespace-root-issuer-lives-in-aweb.md (task aweb-adyx.11.1.1;
coordinator recommendation 50c963c8, relay 23d13626). Harvester checks: the
design text at `one-organisation` cd78502471, aw's controller path and
`create_team` arguments at 584ca030, and native aweb's controller-directory
refusal at be4c238b53 read as described. That aw has no override or import
for the controller key is the source's finding; the harvester did not search
all of aw for one.
