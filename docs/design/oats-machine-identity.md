# A person adds a machine; the machine signs its agents

Status: agreed design, built. Task aweb-adyx.5 (backlog B10). The person who
holds their key (§3.1) is built; the closed lane where the service holds the
person's key (§3.2) is built by aweb-aeie. That lane applies product spec v1
step 4 and custody §3.4's second exception (custody-and-bootstrap.md:274,
:930), as approved by the coordinator (aweb-fable, mail 3f888c9e-55f5-4fc8-a912-3a0edbd43b0a).

Governing row: product spec v1 (dsp xrxv4RPq; mirror ac 05334884c,
docs/product-spec-v1.md), step 4: "Add a machine | Signs for it once. | The
machine gets one identity. The agents it runs are that person's" (:83). The
same rule is at :241, :270 and §10 (:480-484). In the MVP a person adds each
machine; a machine a team owns is phase 2 (:55, :133).

Reason under the change rule: this is the spec's own row, built on existing
identity-contract mechanisms. It adds no wire element, key type or route, and
changes no existing behaviour. Released `aw`, existing OATS roots and the
frozen service keep working as they do.

## 1. Goal and ownership

An agent that a machine runs presents a creator-signed chain from its
domain's root, through the person who added the machine. Its readers report
`identity_valid: true` with outcome `nearest_human`, naming that person
(id-certificates.md:12-17, :887).

| Part | Owner |
|---|---|
| The person's human ID: the first person through the root's first-human exchange inside O0, everyone else through O1 at sign-in | the pilot (custody author; aweb 984d12b4) |
| The closed custody lane for a service-held person key (§3.2) | the pilot, under this design's contract |
| The machine's exchange, its registration, seat issuance, the OATS seat path, the witness | B10 (this design) |
| The identity commands and the per-seat binding resolver | B9 |
| Seat team membership | ordinary O4 admission |

## 2. Roles

- **Person.** A registered human did:aw. An own domain's first person is
  issued by that namespace's root, through O0's first-human exchange. Every
  later person this design describes enters through O1 at sign-in, under the
  aweb.ai issuer. The person is the parent of each machine they add, and
  answers for everything beneath it.
- **Machine identity.** One **registered did:aw**, kind `agent`, per machine.
  The person who added the machine signs its certificate once.
  - Its key is created and kept by its client in the machine's own OATS
    home. It never leaves that machine, and no service holds it.
  - It signs only child certificates for the agents this machine runs.
  - It holds **no** team membership and needs no address: it sends no mail.
  - It is registered so that it can be revoked on its own (§5). That is a
    security reason (pilot-review 4d9d9a7d, reason 2): a local did:key has
    no per-ID revocation (id-certificates.md:668-672).
  - It lives in its person's domain. Every certificate in a chain has the
    root's domain (R3, :220-221).
- **Seat.** An ephemeral agent: a local did:key in its own home, signed
  locally by the machine identity (:1014-1016; spec :237, :604). Its chain is
  root → person → machine → seat: three certificates, within the limit of 8
  (:837-846). Issuing it needs no registry write. O4 still registers its team
  certificate.

## 3. Adding a machine

A person does this once per machine. The steps are the same whoever holds
the person's key; only the signer of step 4 differs (§3.1, §3.2).

1. **The machine's key and genesis.** On the machine, the client creates the
   machine identity's key and signs its did:aw genesis. This is its own AWID
   effect.
2. **The invitation.** The person's signer records a private invitation with
   a fixed recipient (the machine's did:aw and key), the person as parent, the
   person's domain, and kind `agent`.
3. **The request.** The machine's client runs `id parent request` with that
   invitation id. The request proves the exact invitation and subject binding.
   Only the request file leaves the machine.
4. **The person's check, then signature.** The person's signer checks the
   request against its own invitation: `subject_key` must be exactly the
   recipient, and the request must be signed by that key. It also resolves
   the did:aw at the registry itself, and requires its current key to be
   exactly that key, with valid continuity (id-certificates.md:1238-1242).
   - It refuses with nothing signed for any of these: a request for another
     invitation, a different subject, a did:aw whose current key differs, or
     a person whose own registration is not yet complete. Pending human
     registration cannot authorise child signing (:1127).
   - It signs only with the person's explicit approval of this exact machine
     (:1016-1017, :1086-1090). The person signs person → machine and records
     the issuance.
5. **Import and registration.** The machine's client imports the response,
   then registers the covering leaf: the exact certificate the person signed,
   byte-identical, under an envelope signed by the did:aw's current key
   (awid-sot.md:1300-1305). This is an AWID effect separate from genesis.
6. **Check.** The registry's verified head reads registered and valid, with
   the person as parent, the leaf key equal to the machine's key, and the
   registered certificate equal to the one issued. The installed chain
   verifies as `nearest_human`, naming that person. The machine records the
   person's did:aw as the machine's person (spec Appendix D: `person:`).

Genesis, issuance and registration each keep their own receipt. A step that
dispatched an effect and then fails its check is **partial**. It resumes and
reconciles the same operation, with the same key and invitation. It never
mints a new key or switches the invitation on retry (:1086).

### 3.1 The person holds their key

The person's own client signs, from their keychain. This is the existing
self-custodial exchange (id-certificates.md:1202-1262): request, receive,
approve, import.

- **On the same machine,** the person's client approves locally.
- **On another machine,** only the request and response files cross.

Nothing new is built for this case beyond B9's commands.

### 3.2 The service holds the person's key

For a person with no key of their own, such as a host-managed invitation, the
pilot's custody signs with the person key. This is **one closed lane**:
custody §3.4 names it as its second exception, beside the first, for a
person's own hosted agent, and §8.5 describes the machine identity
(aweb-cloud 9e4556a). It is the same rule: whoever creates an
agent signs for it (spec §13).

- **The effect:** the parent signature for this person's own machine
  identity.
- **Its instruction:** that signed-in person's act of adding this exact
  machine, in their own session. They see the machine's did:aw and key
  fingerprint and approve them. The request file arrives through that
  session. Before approving, the person reads the machine's key fingerprint on
  that machine's own terminal, and compares it with what the session shows. A
  fingerprint that reached them in the same message as the request file is not
  a check.
- **Its subject:** a did:aw whose own device key signed the request. Custody
  never holds or generates the machine's key.
- **Its checks:** step 4's checks, in full, before signing. Step 6's readback
  follows after the machine registers.
- **It never signs:**
  - another person's machine;
  - an ID that is not kind `agent`;
  - a subject whose resolved key differs from the request;
  - anything without that instruction.

The lane adds no wire element: the request, certificate and registration are
the contract's own (:1202-1262, awid-sot.md:1297-1305).

### 3.2.1 A machine the service rents

A machine the service creates for a person, and holds root on, is added with
nobody at its terminal (aweb-aein.4, Protocol's ruling of 22 December 2026).
Steps 1 to 6 are unchanged; only step 4's human check differs.

- **What replaces the fingerprint.** The fingerprint read on the machine's
  terminal stops a key substituted between the machine and the person. For a
  machine the service made, that check cannot protect against the service. So
  the service places a one-time secret on the machine, and the machine
  presents its key with it, once. This proves the key came from the machine
  the service made, and nothing more: **for a rented machine, the person
  trusts the service for which key is that machine's.** The replacement holds
  for rented machines only.
- **The instruction** binds the account, the session that asked for the
  machine and the service's machine id. The service keeps the secret only as
  its digest, with one use and an expiry.
- **The recipient is fixed at the single presentation.** The person's
  instruction comes before any key exists, so the invitation's recipient, the
  machine's did:aw and key, is set when the machine presents them with the
  secret. Any other key afterwards is refused.
- **The signer** runs step 4's checks in full: the request is signed by the
  recipient key, and the registry shows that did:aw under exactly that key. A
  person whose key the service holds is signed for by its custody (§3.2); a
  person who holds their key signs on their own computer (§3.1), where the
  machine's key reaches them through the service, under the same stated
  trust.
- **The machine** takes the secret from root on standard input, at first
  boot, before the user its agents run as has run anything else: `aweb
  machine add --enrolment-stdin`. It keeps the secret nowhere, and reads its
  installed chain back to the person the invitation named before it says it
  is added. Before it presents the secret it records the renting service as
  the one it takes its owner's requests from: a later run knows this
  enrolment by that record, and a machine with a chain and no such record
  was added some other way, so an enrolment fed to it is refused and changes
  nothing. Its wake service, which asks that service, is installed only once
  it is added. It waits for the signature no longer than an enrolment lives.
- **What `already_added` says.** On this path it says the machine is added
  and set to that service. It does not say that this document's enrolment
  was the one accepted, and nothing may take the command's exit as that
  proof. The service decides that a machine is its owner's, and `on`, from
  its own record: the secret consumed, the certificate it signed, and then
  the first valid list signed by that machine's key.
- **Nothing marks the certificate.** A rented machine's ID certificate and
  registration are any machine's. That the service rents it is the service's
  own record.

**The enrolment service's interface.** Any service that rents machines
implements these two routes at the origin its enrolment document names; the
client is `aweb machine add --enrolment-stdin`, and nothing here is one
service's own. Both are `POST` with a JSON body, carry no session, token or
signature header, and are not followed through a redirect.

- `POST /api/v1/machine-enrolments/prepare` with `{secret, subject_did_aw,
  subject_did_key}`: the one-time secret, and the machine's did:aw and key.
  The secret is 32 random bytes in unpadded base64url, so 43 characters of
  `[A-Za-z0-9_-]`, and it is the only credential. The answer is `{invitation,
  registry_origin}`, the invitation being `{invitation_id, parent: {kind:
  "identity", id}, domain, kind: "agent", recipient: {did_aw, did_key},
  expires_at}` as for a held person's machine (§3.2): to the person as
  parent, for exactly the machine presented, live, at the registry the
  document names. `invitation_id` is a UUID in lower-case hexadecimal, and `expires_at` an RFC 3339
  time still in the future, with or without fractional seconds; the machine
  refuses an invitation that is otherwise. Until the service has signed, the
  same unexpired secret with the same did:aw and the same key answers the
  same invitation: both are fixed at the first presentation. Another did:aw
  or key, or any presentation after the signature, is refused.
- `POST /api/v1/machine-enrolments/issue` with `{request_b64url}`: the
  machine's request for that invitation (step 3), unpadded base64url. It is
  signed by the recipient key and carries nothing else. The answer is `202
  {state: "pending", expires_at}`, an RFC 3339 time still in the future by
  which the signer signs, with or without fractional seconds, then `200
  {state: "issued", response_b64url}`, the contract's certificate response,
  which the machine imports and registers at the registry itself. The same
  bytes again ask the same question.
- **Refusals.** The service refuses with any status outside 2xx, and what it
  says there is its own record: the machine repeats none of it, the code
  included, and does not ask again in that run. So an enrolment still
  waiting for its signer is the pending answer, never a refusal.

No account, billing or machine record of the service crosses: only the
secret it issued, the machine's public identity, and the contract's own
invitation, request and response.

### 3.3 A permanent agent takes the same exchange

A permanent agent is "declared ahead by a team, with a name" (spec :604). It
"answers to its owner", the member the team names (:621). "Whoever creates it
signs for it" (:630). So a permanent agent's parent is its owner, a person, and
its certificate comes from §3's exchange with the owner as signer, through
either §3.1 or §3.2.

- **The owner signs once.** The owner's invitation fixes the agent's exact
  did:aw and current key, and the agent's own request proves that key.
  Step 4's checks apply in full, and the owner signs only after that.
- **The agent registers itself.** It registers the byte-identical leaf, which
  is read back as in step 5 and step 6. Its chain is root → owner → agent,
  and it reads `nearest_human`, naming the owner.
- **Membership and address are separate acts.** They come from applying the
  team's declaration, not from this exchange (spec §7). Identity issuance,
  membership and address authority stay separate (id-certificates.md:38).
- **Resident custody and its session grant follow,** under their own
  contracts. Nothing here instructs the organisation's key.
- **A change of owner** is a registered re-parent, on the same-domain path
  only. It needs the new owner's signature, the agent's key proof and the
  expected-head check. It keeps the agent's id, key and team certificates
  (id-certificates.md:554-560; spec :622, :239).
  - A team may admit a member from another domain. That member's role is never
    authority to move the agent's fixed chain domain (R2 and R3, :217-225).
  - A different-domain owner is refused before anything is signed, and is
    never reported as an applied change.
  - The owner confirmation and the checked request of §3 apply in either
    custody lane.

This is the same design with a different subject, not a second one.

## 4. Starting an agent on the machine

Each step below has its own check, placed before the effect it guards. A step
that dispatched an effect and then fails its check is partial. It reconciles
that same operation, and it never assumes that no effect happened.

1. **Pin the seat binding** through B9's resolver:
   - the exact executable (path and digest);
   - a new home for this seat;
   - the seat's team and soul;
   - the issuer: this machine identity.

   The pin is recorded before anything else, and survives retries. B9's
   resolver owns the rule that a failure never switches binary, home or
   issuer. The `aweb` client refuses an `aw` home, including one supplied by
   a flag or an environment variable. `aw` is frozen and is not changed for
   this (team rules).
2. **Check before issuance** (the spec's who, what and where, §14 :636-645):
   - the running executable, the home and the issuer match the pin;
   - the machine identity is live: its registered head is current and valid,
     and its chain verifies as `nearest_human`, naming the machine's recorded
     person;
   - the person is a member of the target team, and the team offers the soul.

   A mismatch refuses, and nothing has happened yet.
3. **Create the seat's home and key** with the pinned executable.
4. **The machine signs the seat** locally, with the machine identity's own
   key, under its presented chain (:1344-1347). This is never a deployment
   label or an unsigned parent name (:1455-1456). The machine records the
   certificate in its issuance log before output (:1367). A crash resumes with
   the same request and pin.
5. **Check before admission:**
   - the seat's leaf key is its home's signing key;
   - the leaf's parent is the machine identity;
   - the chain verifies as `nearest_human`, naming the same person;
   - the exact O4 intent (team and soul) matches the pin.

   A failure refuses admission. The certificate exists, so the start stays
   partial and is reconciled.
6. **Admission.** O4 admits the seat into its exact team, under the team's
   condition that it answers to a member (`for-human`, :1023-1029). Joining
   never changes parentage (:1028).
7. **Check before activation.** The returned team certificate names exactly
   the pinned team and the seat's key, and the owner's receipt for that
   admission is present. Only then is the seat active.

   A held authority or a lost response leaves the seat partial. The same
   operation retries against the receipt; a second admission is never issued.

An agent started by another agent on the same machine is signed the same way.
It answers to the same person, and it never gets more than its starter could
(spec §14 :645).

## 5. Revocation, loss and offboarding

All of these are existing contract mechanisms (id-certificates.md:640-686).

- **The person removes a machine.** The person, as its current parent,
  revokes the machine identity, with `effective_from` null. The machine can
  also revoke itself.
- **The machine is compromised.** The namespace root revokes it through O7's
  `id_revoke`, and may set an earlier cutoff (:643-648).
- **What revocation ends.** An agent edge needs a currently valid parent
  (:658-659). Revoking the machine ends the portable authority of every seat
  beneath it, once readers refresh (60-second bound). Revoking the person
  ends the whole subtree.
- **What revocation leaves.** Admitted team memberships stay. On a removal or
  a compromise, every seat of that machine is removed from every team through
  the ordinary member-removal lanes, as its own act (:668-677).
- **The person loses their key.** This is replacement, not rotation. The
  registered machine re-parents to the person's replacement ID, and keeps its
  key and the seats beneath it (:628-632). B10 builds nothing for this; it
  relies on the existing procedure.
- **A new machine identity** for the same machine is a fresh §3, with a new
  key. Nothing infers a reparenting.

## 6. Refusals and lifecycle

- **The machine has no usable chain:** it is missing, unregistered, revoked
  or malformed, or evidence is unavailable past the 60-second bound. The
  start refuses. It never discards the chain to create a chainless child
  (:1344-1351). OATS records that it chained this machine, so a missing
  chain file refuses and is never treated as legacy (:1363).
- **The chain names a person other than the machine's recorded person:**
  refused at step 2.
- **A binding mismatch** at step 2 or step 5 refuses before the effect it
  guards.
- **An `aw` home** given to `aweb` refuses.
- **The frozen path.** Existing OATS roots spawned through `aw`, including
  legacy chainless children, keep their current behaviour. That path is
  untouched.

## 7. The OATS seat path in the framework code

The machine-seat path lives in the new client and in the framework code in
the aweb repository. It does not depend on `oats-aweb`, which is not changed.
The framework code gains:
- one machine identity home per deployment, created by §3;
- the seat path of §4, run with the exact pinned client executable;
- the recorded person from the machine's local file (spec Appendix D).

The cases above stay as they are:
- the machine's request and import (§3), with the creator chain from the
  domain's root through the person (§1);
- the exact executable, and the seat's admission as its own ordinary O4 step;
- the verification of the person and the seat (§8).

It is selected per seat by the integration contract. The existing path for
released `aw` stays as it is, in the released `oats-aweb` provider, unchanged
(§6, the frozen path). The framework code is reviewed in the aweb repository,
with its consumer contract agreed by both sides.

## 8. Witness: the acceptance test

These run on the pilot, with real sign-in, real signatures, real standing
admission and real mail. Nothing is stubbed.

- **Positive, both signers.**
  - Juan's host-managed person adds a machine through §3.2.
  - A person who holds their own key adds a second machine through §3.1.
  - On each machine, two seats exchange signed mail. Each reader's
    received-chain verification reports `identity_valid: true` with outcome
    `nearest_human`, naming the right person.
- **Refusals before the guarded effect:**
  - a machine certified but not yet registered (between steps 4 and 5) is
    refused at §4 step 2;
  - a person whose registration is pending cannot sign a machine;
  - §3.2 refuses another person's machine, and a subject whose resolved key
    differs, with nothing signed;
  - a chain naming a person other than the recorded one is refused;
  - a wrong team (an O4 intent that doesn't match the pin) is refused at
    step 5;
  - an `aw` home handed to the seat path is refused;
  - a start with the machine's chain file removed is refused, and no legacy
    child is created.
- **Partial and retry:** a held authority, and a lost admission response,
  each beside a valid retry of the same operation. Exactly one admission
  happens, and the seat is activated only after its receipt.
- **Revocation:**
  - after the person revokes the machine and readers refresh, its seats'
    chains read invalid;
  - the same holds after the root revokes it;
  - a fresh machine identity, added again, starts seats that read valid.
- **Offboarding, tested separately:**
  - removing a seat's team membership ends its authority in that team, while
    its chain stays valid;
  - revoking the machine ends the seat's portable ancestry, while its granted
    membership stays until it is removed.

## 9. Cost and growth

- **Per machine, once:**
  - two AWID writes: genesis, then the leaf registration;
  - one person signature.
- **Per start:**
  - one Ed25519 signature by the machine;
  - one local chain install;
  - one O4 admission;
  - local pin checks, which read the machine's and person's registered heads
    from cached evidence.

  There is no registry write for the seat's identity, and nothing on any
  request path.
- **Readers** verify a constant three-certificate chain, with two cached
  registered heads (person and machine). That is independent of the number of
  seats.
- **Growth** is linear in machines and starts, and independent of traffic. A
  million seats are a million local signatures over their lifetime, which is
  negligible next to admission.

## 10. Dependencies and order

1. This design's check against the spec by aweb and Antares, then protocol
   coordination's ACK for the identity contract and the pilot lead's for the
   §3.2 lane.
2. **The person's ID.**
   - The first person comes from the root's first-human exchange inside O0.
     The custody author is rewriting the bootstrap to that, and is removing
     `minting_root_subject` and the second bootstrap subject (aweb bdeb6d68,
     73ef0eca).
   - Everyone else comes from O1 at sign-in.
3. **The pilot's §3.2 lane,** built with sign-in (C3).
4. **B9:**
   - the identity commands: genesis, `id parent request` and `import`, the
     person's receive and approve, leaf registration, and local child signing;
   - the per-seat binding resolver.
5. **B10 then implements §4 to §8:** first the machine-seat path in the
   framework code in the aweb repository, on the new client's identity
   commands, test-first, then the witness on the pilot. No `oats-aweb`
   change is part of it.

Implementation does not start before steps 1 to 4.
