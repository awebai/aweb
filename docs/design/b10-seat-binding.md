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

- **One orchestration binding: the provider's existing write-ahead
  record** (oats-aweb #240). It holds the binding and which step the start
  has reached. The provider owns its persistence, its schema and its
  selector, with the OATS kernel. No other orchestration record competes
  with it.
- **aweb's native recovery records stay as they are, with their owners.**
  These are not orchestration records, and this draft adds none:
  - unaddressed creation's durable attempt (product 882
    `id_create_unaddressed.go`:36-47, 70-158);
  - the outgoing request, with its exact response and registration state
    (`id_exchange.go`:512-516, 566-641; `id_exchange_registered.go`:15-84);
  - the issuer's invitations and issuance log.

  Each command resumes from its own record, as it does today.
- **Install's invite planner and record** is the team invite, with the
  `TeamInviteIDChild` link that `prepareTeamInviteAuthority` returns. It is
  keyed by the invitation, and the binding refers to it by `invitation_id`.
- **Consume and recovery** (aweb side: completing the seat's request, approve
  and import against the linked invitation) must not parse the provider's
  private write-ahead schema. **Unresolved:** the typed public input through
  which consume receives a validated binding (its seat home, issuer, link
  and person) from the provider. A typed context or operation is to be
  reviewed separately; no command is selected here.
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
| The seat home is fresh | aweb's home selection: a clean absolute path, no link components, an existing parent, and a definite absence (only not-found counts). `id create --local` refuses an occupied home (`identity_exists`, exit 1). | **Unresolved public interface.** The provider must not reimplement the home resolver or read private client-home files (aweb-cli.md:382). The test fixture's `b10_homes` is not that interface. A reviewed interface reusing the existing owners (`standinghome.Resolve` and home selection) is needed for the pre-create freshness and selection check. |
| The issuer is the pinned machine | `aweb --identity-home <issuer home> who --json`: `id` equals the pinned `did:aw`, `identity_valid`, `kind: agent`. The registry is the home's pin, through registrysel (CheckPin, frozen registry refused). | **Open contract input (zero-effect boundary).** Before the seat key is created, the machine's actual `signing.key` and its selected pin must be proved equal to the binding. `who` verifies the record and chain, not `signing.key` (install's check, 2026-12-02). The later signing selection at step 4 cannot meet this pre-create check after the fact, and providers read no private home files. |
| The issuer answers to `person` | The same `who`: `outcome: nearest_human`, `human_id == person`, and the chain's first link is `person`, kind `human`. | None for the chain. |
| `person` is a member of `team_id` | **Unresolved.** `aweb id team members --team T --json` lists AWID team certificates, but a self-held person is not necessarily a team member with a certificate. The spec's "the person is a member of the target team" (§14 :636-645) needs an owner and a typed result. | Owner to be named by the O4 owner. |
| The team offers `soul` | **Unresolved.** A team/soul offering is OATS and O4 policy, not an aweb fact. | The provider's or O4's. |

## 4. Check before admission (§4 step 5)

After step 5, before admission:

| Check | Owner and evidence today | Gap |
| --- | --- | --- |
| The seat's leaf is the seat home's key | Seat import verified the response against the seat's own retained request (its key), and installs under the home lock with a selection recheck. | **Open contract input.** `who` does not read `signing.key`, and no current check binds the seat's actual key before admission. A crossed key after import is caught only by the seat's next signing command. |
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
- **Resume** starts from the provider's record and the native commands' own
  recovery records (§1), never from provider reads of private home files.
  It never switches executable, home or issuer:
  - step 3: `id create --local` on the same home returns `already_exists`
    with the same `did_key`; a different key refuses;
  - step 4: if the provider's record holds an `invitation_id`, it is
    reused, and another invitation is never fixed for the same binding.
    **Unresolved lost result:** `prepareTeamInviteAuthority` (1fb5d51a22)
    writes a randomly identified invitation under the issuer's lock before
    its ID reaches the provider. If the write succeeds and the result is lost
    before the provider records `invitation_id`, reuse on resume is not
    proven. The provider's record alone cannot establish exactly one
    invitation, and no private home files are scanned to find it. The
    contract must choose, after review, between durable correlation through
    the existing owners and a fail-closed partial start reconciled by an
    operator. Until then, a start whose record shows step 4 begun but no
    `invitation_id` stays partial and never fixes a second invitation
    automatically.
  - step 5: a recorded request is reused, not re-requested; approve on an
    issued request returns the same bytes; import resumes from its recorded
    response.
  - A native command that finds its home no longer matching the binding
    (another key, issuer, pin or chain) refuses, and the start stays partial
    for an operator. A typed read-back of native state for the provider is
    unresolved (§7).

## 6. Admission and activation (§4 steps 6-7): unresolved

Today's manual path has three commands under two different homes:
`id team add-member`, run under the selected team-controller home, then
`id team fetch-cert` and `workspace connect`, run under the selected seat
home and its key. That is not a provider-callable O4 contract. Local
`id team list` gives neither a live owner receipt, nor the actual seat-key
binding, nor the pinned team and soul admission intent, so it is no
substitute. **Unresolved:** the provider-facing admission surface, its typed
receipt, and its resume semantics, including step 7's check that the team
certificate names exactly the pinned team and the seat key, with the owner's
receipt present. Owner: O4.

## 7. Open items

1. Actual key binding: the issuer's key and pin before seat creation (§3),
   and the seat's key before admission (§4). Both are open contract inputs.
2. The public interfaces for pre-create home freshness and selection (§3),
   for reading native state back after a partial start, and for the typed
   binding input consume receives (§1). These reuse the existing owners
   (`standinghome.Resolve`, `loadStandingIdentity`); providers read no
   private home files.
3. The lost result between the invitation write and saving its ID: durable
   correlation through existing owners, or a fail-closed operator path (§5).
4. Stable public refusal codes (§5).
5. The person's team membership: owner and typed evidence (§3).
6. The team/soul offering: owner (§3).
7. The O4 admission receipt and the step 7 check (§6).
8. The provider schema for the binding record (oats-aweb #240), and the
   kernel mapping (Appendix D).
