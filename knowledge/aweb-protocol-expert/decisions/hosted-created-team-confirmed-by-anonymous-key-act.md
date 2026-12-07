---
type: Decision
title: A team a hosted service created is confirmed by the registry's anonymous key act, not by membership
description: A requester confirms a team a hosted service created for it, private teams included, from the registry's anonymous key act and signed server record, with the act's signer equal to the namespace controller; no membership side effect or new read grant. Implemented on a review branch, not landed.
tags: [decision, awid, teams, team-keys, hosted, registry, verification]
timestamp: 2026-12-06
---

When a hosted service creates a team on a requester's behalf (the O8 hosted
team create, task aweb-adyx.33), the service's 200 is only the service's
claim. The requester is neither the new team's controller nor its member, so
the registry's member and controller reads of a **private** team refuse it.
That looked like a registry gap.

**Status:** implemented and in review on branch
`agents/aweb-protocol-expert-registry-proof-team-create` at head
`1852f2a3a6`; not on `one-organisation`. A real-stack test confirms an
exact-root private team, and mutating each check turns it red (source report).

# Decision

Confirm the create with the two reads the registry already serves anonymously
for public and private teams (`docs/awid-sot.md`, `GET .../key-act` and the
team's server record):

1. Read the team's key act and verify it as `verify_team_key_act` does.
2. Require operation `create_team` naming exactly this domain, team name and
   key. A `rotate_team_key` act does not confirm a fresh create.
3. Require that the act's signer is the namespace controller as CheckPin
   establishes it from the namespace's DNS (an exact root, or an inherited
   parent plus delegation), never a key the act or the service supplies.
4. Verify the team's signed server record under that key, with `server_url`
   equal to the service base and to the 200's `server_url`.

Evidence that cannot be read makes the result **unconfirmed**
(`team_create_unconfirmed`); verified evidence naming anything else makes it
**contradicted** (`team_create_contradicted`). They are distinct outcomes and
neither is success.

# Rejected

- **Making the creator a member** of the created team: a membership side
  effect the requester never asked for, to buy a read.
- **A new registry read grant** for the creator: a new mechanism where signed
  anonymous artifacts already prove the fact.
- **Confirming public teams only:** leaves private hosted creates unverifiable.

# Why it generalises

Any "a service acted at the registry for me" flow (team create; later a key
rotation) has this shape. Reach for the anonymous signed artifacts plus a
controller check on the namespace's own authority before proposing a new grant
or a membership side effect. This is the registry-side counterpart of
[team certificates are controller-only](/aweb-protocol-expert/decisions/team-certificates-are-controller-only.md):
the controller's signature, not the service's word, is the authority.

# Limits

- No shared vectors pin the key act (`docs/vectors/` has none for it); see
  [shared vectors prove only what they pin](/aweb-protocol-expert/lessons/shared-vectors-prove-only-what-they-pin.md).
- The delegated-child success case has no real-stack test.
- The Go timestamp parse is RFC3339, narrower than Python's `fromisoformat`.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/hosted-created-team-confirmed-by-anonymous-key-act.md.
Checked by the harvester on 2026-12-06: `confirmHostedTeam` in
`cli/go/aweb/cmd/aweb/id_team_create_hosted.go` and `cli/go/aweb/awid/team_key_act.go`
exist at `1852f2a3a6`, which is not an ancestor of `origin/one-organisation`;
the anonymous key-act route is in `docs/awid-sot.md` on `one-organisation`.
Review identifiers are omitted.
