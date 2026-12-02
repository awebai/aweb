# B10 seat binding and preflight: contract draft

Status: DRAFT for review (install consolidates and reviews). Design only: it
selects no new command, changes no code and lands nothing. Every proposed
argv or schema below is marked **draft** and stays a proposal until reviewed.

This specifies steps 1, 2 and 5 of [OATS machine identity §4](oats-machine-identity.md#4-starting-an-agent-on-the-machine)
for the required registered-machine path: how one seat's start binds its
executable, home, team, soul, issuer and person before any effect, which
existing owner supplies each check's evidence, and how a partial start
resumes. Steps 3, 4 and 6 use the B10 commands and the team commands that
exist; step 7 is listed with what it still needs.

## 1. One binding, one record

A seat start has exactly one binding, fixed before its first effect and never
changed:

| Field | Value |
| --- | --- |
| `binding_id` | The attempt's identity, chosen by the provider. |
| `executable` | The absolute path and SHA-256 of the `aweb` binary the start runs. |
| `seat_home` | The absolute path of the seat's new home. It must be fresh. |
| `team_id`, `soul` | The O4 intent: the exact team and the soul it offers. |
| `issuer` | The machine: its home, `did:aw`, and the registry its home pins. |
| `person` | The `did:aw` of the person the machine answers to. |

Ownership, resolving the overlap the review named:

- **The binding and attempt state live in one record: the provider's
  existing write-ahead record** (oats-aweb #240). The provider owns its
  persistence, its schema and its selector, with the OATS kernel. aweb
  defines only the fields above that it checks, and keeps no retry record
  of its own.
- **aweb's own records are effects, not retry state.** These are the seat
  and machine homes' `identity.yaml`, `signing.key`, installed chain,
  `requests/`, `invitations/` and `id-issuance/`. A resume reads them to find
  what already happened; it never writes a second record to track an
  attempt.
- **Install's invite planner and record** is the team invite, with the
  `TeamInviteIDChild` link that `prepareTeamInviteAuthority` returns. It is
  keyed by the invitation, and the binding record refers to it by
  `invitation_id`.
- **Consume and recovery** (aweb side: completing the seat's request, approve
  and import against the linked invitation) read the binding record and the
  link, and write only effects.
- The deployment-local organisation/person/machine mapping (Appendix D) is
  not the machine's private home. It is the provider's and kernel's, and
  aweb gets no parser for it.

## 2. Order of effects

1. **Pin** the binding in the provider's record. Nothing has happened yet.
2. **Preflight** (§3). A refusal leaves nothing to undo.
3. **Seat home and key:** `aweb --identity-home <seat_home> id create --local --json`
   run by the pinned executable. The result's `did_key` is recorded in the
   binding record.
4. **The machine's child link:** `prepareTeamInviteAuthority` in process,
   through install's wrapper, with `Child: inviteCreatesChild` and
   `ForHuman: person`. The required path refuses unless it returns a non-nil
   link whose `Parent` is the issuer's `did:aw`, `IssuerHome` is the issuer
   home, `RegistryURL` is the issuer pin, and the returned human is
   `person`. A nil link, a nil or different human, or a chainless or
   unenrolled issuer is a refusal, `machine_link_required` (**draft** code).
   It is never a fallback to membership-only or legacy creation.
5. **Request, receive, approve, import:** the existing B10 exchange on the
   seat home and the issuer home, against the linked invitation. Each writer
   rechecks its selection under its lock (product 5ef5550be3).
6. **Check before admission** (§4), then O4 admission (step 6) and the step 7
   check (§6).

## 3. Preflight (§4 step 2): checks and their evidence owners

Each check runs before step 3, and a mismatch refuses with nothing done.

| Check | Owner and evidence today | Gap |
| --- | --- | --- |
| The running executable is the pinned one | The provider hashes the binary it is about to run and compares it with `executable.sha256`. `aweb version --json` reports the build's `commit` when it was built with `-X main.commit`, which is supporting evidence only. | aweb cannot attest its own bytes. The provider's hash is the owner. |
| The seat home is fresh | aweb's home selection: a clean absolute path, no link components, an existing parent, and a definite absence (only not-found counts). `id create --local` refuses an occupied home (`identity_exists`, exit 1). | There is no read-only check command. The provider applies the same rule before step 3, as the B10 fixture's `b10_homes` does. |
| The issuer is the pinned machine | `aweb --identity-home <issuer home> who --json`: `id` equals the pinned `did:aw`, `identity_valid`, `kind: agent`. The registry is the home's pin, through registrysel (CheckPin, frozen registry refused). | `who` verifies the chain against `identity.yaml`, not `signing.key` (install's check, 2026-12-02). Signing commands bind the key at selection, which happens before step 4's effect. There is no read-only key check. |
| The issuer answers to `person` | The same `who`: `outcome: nearest_human`, `human_id == person`, and the chain's first link is `person`, kind `human`. | None for the chain. |
| `person` is a member of `team_id` | **Unresolved.** `aweb id team members --team T --json` lists AWID team certificates, but a self-held person is not necessarily a team member with a certificate. The spec's "the person is a member of the target team" (§14 :636-645) needs an owner and a typed result. | Owner to be named by the O4 owner. |
| The team offers `soul` | **Unresolved.** A team/soul offering is OATS and O4 policy, not an aweb fact. | The provider's or O4's. |

## 4. Check before admission (§4 step 5)

After step 5, before admission:

| Check | Owner and evidence today | Gap |
| --- | --- | --- |
| The seat's leaf is the seat home's key | Seat import verified the response against the seat's own retained request (its key), and installs under the home lock with a selection recheck. | `who` does not read `signing.key`. A crossed key after import is caught only by the seat's next signing command. There is no read-only check. |
| The leaf's parent is the machine | `aweb --identity-home <seat_home> who --json`: `chain[-2].id == issuer did:aw`, and `id` is the recorded seat `did_key`. | None. |
| The chain names the same person | The same `who`: `nearest_human`, `human_id == person`, `identity_valid`, `reason: verified`. | None. |
| The O4 intent matches the pin | The provider compares `team_id` and `soul` with its record. | aweb has no part in it. |

## 5. Results, refusals, partial and resume

- **Results:** each step's existing JSON (aweb-cli.md:600-642). The values
  the binding record keeps are the seat's `did_key`, `invitation_id`,
  `request_id`, the response's SHA-256, and the import's `registration` and
  `registered_at`.
- **Refusals today:** exit 2 with `{"error":{"code":"error","message":...}}`.
  The refusal's name (`subject_mismatch`, `human_approval_required`,
  `superseded_certificate`, and the selection's `changed after ... was
  selected`) is message text, not `error.code`. A registry 409 is
  `http_error` with `reason`. `identity_exists` exits 1 with its own code.
  **Gap:** stable public codes for the refusals the provider branches on.
  **Draft:** carry an `IDCertificateError`'s code as `error.code`.
- **Partial:** any step that dispatched an effect and then fails leaves the
  attempt partial, recorded in the binding record by its last confirmed
  effect.
- **Resume** reads the binding record and the homes, and never switches
  executable, home or issuer:
  - step 3: `id create --local` on the same home returns `already_exists`
    with the same `did_key`; a different key refuses;
  - step 4: if the binding record holds an `invitation_id`, it is reused;
    another invitation is never fixed for the same binding;
  - step 5: a recorded request is reused, not re-requested; approve on an
    issued request returns the same bytes; import resumes from its recorded
    response.
  - A mismatch between the record and the homes (another key, issuer, pin
    or chain) refuses and stays partial for an operator.

## 6. Admission and activation (§4 steps 6-7): unresolved

Admission today is the existing `id team add-member`, then `fetch-cert`,
then `workspace connect`, run by the team controller. Step 7 needs the
returned team certificate to name exactly the pinned team and the seat key,
and the owner's receipt for the admission. There is no single owner or typed
result for that yet. The provider can compose `id team list --json` with its
record, but install's review notes that this is not a live owner receipt.
Owner: O4.

## 7. Open items

1. Read-only key binding: a check that a home's `signing.key` is the key
   its record and chain name, without signing. It is wanted at §3 and §4.
2. Stable public refusal codes (§5).
3. The person's team membership: owner and typed evidence (§3).
4. The team/soul offering: owner (§3).
5. The O4 admission receipt and the step 7 check (§6).
6. The provider schema for the binding record (oats-aweb #240), and the
   kernel mapping (Appendix D).
