# Self-hosted key holder

The holder implements [organisation key custody](../docs/human-approval-architecture.md#the-key-holder).
ID issuance, approval-key enrollment and act approval are separate operations.
The approval bytes and checks come from the pinned approval-service library.

Install the locked source environment with `uv sync --frozen --project key-holder`.
The approval library is pinned to a public Git commit; no GitHub credentials
are required. The holder uses the adjacent `../awid` from this same checkout.
The service's standalone development pin does not override that source.

Create a **new** state directory inside a private parent directory:

```sh
uv run --frozen --project key-holder aweb-key-holder --state /private/holder/state init --organisation example.org
```

The result is a public controller descriptor. Namespace and team seeds are
generated inside the holder. Use `descriptor` to read a descriptor and
`create-team-key <name>` to generate a team key. `backup --offline-public-key
<hex>` writes only ciphertext encrypted to the operator's offline X25519 key.
`migrate` explicitly applies ordered holder-store migrations; serving never
applies them. Mount the private state only into the holder, under its own UID.
Keep that state on storage encrypted at rest. It includes the issuer's private
attestation inventory.

Approval is off by default. Start without an approval service:

```sh
aweb-key-holder --state /private/holder/state \
  --registry-origin https://api.awid.ai --origin https://holder.example.org \
  serve --bind 127.0.0.1 --port 8081
```

## Founding the organisation

An organisation that issues its people here keeps its namespace key here and
nothing else of it (decided 24 Dec 2026: one domain for an organisation and
its people; docs/human-approval-architecture.md, "The key holder"). Its
founder founds it from their own computer, which makes and keeps the keys of
its teams, and the holder performs each act of the namespace key at the
founder's signed request.

The operator does two things, once the holder serves:

1. Publishes the domain's `_awid` record, naming the key that `init` printed
   and the registry the holder uses:
   `awid=v1; controller=<did:key>; registry=<registry origin>;`.
2. Names the founder, with the ID and key that the founder's
   `aweb org prepare --root-domain D --holder https://holder.example.org`
   printed:

```sh
aweb-key-holder --state /private/holder/state \
  --registry-origin https://registry.example.org --origin https://holder.example.org \
  found --person <did:aw> --identity-key <did:key>
```

The founder then runs `aweb org create --root-domain D NAME`, and the
organisation is as one founded with its own key on that computer: the same
first record, the founder in `admin` and `main` under their address, and the
team keys in the founder's home, so `aweb team invite`, `aweb spawn`, `aweb
team create` and `aweb org apply` work from there.

### What the holder performs, and for whom

`GET /v1/organisation` is public: the domain, the namespace key and the
registry. `POST /v1/organisation/acts` takes one act from a closed list, in a
request signed by the asker's identity key, performs it at the registry and
answers what the registry answered. No signature is handed out.

| `operation` | Fields | What it does |
| --- | --- | --- |
| `namespace_register` | none | Registers the domain under the holder's key. Founding only. |
| `founder_certificate` | none | Signs the founder's ID certificate, once; the same bytes again. Founding only. |
| `founder_address` | `name` | Registers the founder's one address, once their own key registered their ID; the same address again, whatever name a later call gives. Founding only. |
| `team_register` | `name`, `display_name`, `team_did_key` | Registers a team under the key its creator made and keeps. |
| `address_claim` | `address_name`, `did_aw`, `current_did_key`, `timestamp`, `identity_custody`, `namespace_custody`, `identity_signature`, `did_log_proof` | Countersigns a permanent agent's claim of its ID and address, signed with the agent's own key; the registry takes both or neither. Both custodies are `self`. No ID certificate is issued. |
| `organisation_record` | `record` | Signs the record and publishes it: the first one create-only, a later one in its place. |
| `delivery_origin` | `origin` | Names where other servers deliver the domain's mail. |

Who may ask:

- Until the organisation's record is published, only the founder the
  operator named (`not_the_founder` otherwise). `found` names one founder;
  naming another is `organisation_already_founded`.
- After it, a current identity of the organisation that presents its current
  certificate of the admin team (`X-AWID-Team-Certificate`, with its ID
  chain), as an issuance invitation's inviter does; for `team_register`, of
  the team the record gives `teams.create`, when it names one. Being the
  founder is then no authority, and the founding-only acts answer
  `organisation_already_founded`.
- If the registry then has no record, as one restored from an older copy, it
  serves nobody: `organisation_unpublished`. The holder keeps that it saw the
  record published, so the founder's authority does not come back.

It refuses:

- `operation_not_served`: anything else. The holder never rotates, resets or
  deletes the namespace over HTTP, issues no person outside the founding and
  an invitation, and performs no act on a person's address or ID;
- `request_invalid`: fields other than the act's own, or a record that is not
  this domain's;
- `namespace_under_another_key`: the registry holds the domain under another
  key. Naming this holder's key in that domain's DNS would be a key change,
  which ends every ID issued before;
- `human_approval_required`: a requirement is configured. The founder's
  certificate carries no approval evidence; found first, then configure it;
- `id_already_registered`: an `address_claim` for an ID that the registry
  holds, unless it holds this very address, or that this holder issued to a
  person. `id_is_an_agents`: a person's ID for a key that claimed an agent's;
- `registry_refused`, with the registry's status and code: the registry
  refused the act, such as a team name another key holds.

Not performed here yet, and refused by name on the founder's computer
(`namespace_key_at_holder`): ending an ID from there; the operator's
`revoke-person` does it.

With no requirement configured, the invitation below is the one way a person
is issued after the founder; `POST /v1/humans` then refuses
`approval_not_configured`.

Local retirement applies only to enrolled people. To stop a never-enrolled
person from inviting people, the operator revokes that person's ID at the registry
with `revoke-person` (below); `retire-person` has no enrollment row to retire for
them.

## The operator's root acts

Two private operator commands act as the organisation's root at the registry.
They run on the holder host only, with `--registry-origin` and `--origin` like
`found`; neither has an HTTP route or is part of routine signing. Each
shows on stderr what it is about to sign and prints what it signed.

- `revoke-person --person <did:aw> [--effective-from <time>]` revokes one ID
  that the registry holds under this organisation, at its current head. An ID
  the registry does not hold under it is refused before anything is signed.
  Without `--effective-from` the registry's own time is the cutoff. An earlier
  cutoff, an ISO 8601 time with its zone, also catches the people that ID
  invited at or after it (docs/id-certificates.md, "Revocation authority and
  cascade"); the registry refuses a future one.
- `recover --organisation <domain>` replaces a lost or stolen organisation key.
  Run `init --organisation <domain>` for a new holder state first, publish its
  key in the domain's `_awid` TXT record, then run `recover` with that state:
  the registry makes the new key the controller only while exact DNS names it.
  Every ID registered under the old key stops verifying, a thief's and your
  people's alike (docs/id-certificates.md, "Namespace continuity and
  replacement"); give your people new IDs and re-add them to their teams by
  those IDs. The old key can issue nothing more.

To require approval, the operator adds the organisation's one section to the
existing deployment.yaml:

```yaml
human_approval:
  service: https://awsign.com
  require:
    organisation.human.add: passkey
```

`deploy/team/teamctl render deployment.yaml` writes the shared
`human-approval.json` snapshot beside the rendered env file. Start the holder
with `--human-approval-config /path/to/human-approval.json`, or set
`HUMAN_APPROVAL_CONFIG_FILE` to that same read-only file. This is a source path,
not a second policy. The source is read again at the locked effect; missing or
invalid configured files refuse, while removing the section and rendering again
writes approval off. Email and unknown actions or levels refuse until supported.
Every applied change is signed into the existing append-only audit.
If the last applied policy required approval, omitting the source path also
refuses startup and effects. Pass the file to keep that policy; to turn approval
off, explicitly render and apply an empty policy instead of omitting the file.

The configuration's service supplies the approval origin and RP ID. The default
enrolment grading is passkey-only; the existing hardware metadata inputs may
select hardware grading. An explicit `--approval-origin` is an equality pin.
A `hardware` requirement refuses startup or effects with passkey-only grading:
start with `--grading hardware --mds-cache DIR` and the existing metadata inputs.
The generic 428 loop and the frozen `human.add` receipt remain unchanged.
The founding cannot bypass a configured requirement;
initial creation with enrolment uses the private first-person `bootstrap` flow.

The former `configure --human-issuance` command is removed, with no alias.
An old approved store refuses startup. Write and render an equivalent
`human_approval` requirement, then run:

```sh
aweb-key-holder --state /private/holder/state \
  --human-approval-config /path/to/human-approval.json migrate
```

This ordered migration preserves the keys, enrollments and signature history.
It cannot turn an old approved store into approval off. An old operator store
can run `migrate` without a requirement. Serving never migrates automatically.

If activation returns `attestation_assessment_unavailable`, the pending
hardware enrolment predates the attestation inventory. Let it expire or remove
it and start the enrolment again. Existing activated bindings keep working
after the upgrade.

Production operators can instead select `--grading hardware --mds-cache <path>`.
Set `--mds-manifest FILE` to the operator-installed reviewed pin and
`--mds-cache DIR` to its private artifact cache. The shared watcher checks the
file each minute and installs only a fully verified, non-rollback replacement.
It logs the seven-day expiry warning and failed reloads. A bad pin retains the
previous snapshot only until its original expiry. Hardware-attested registration
then refuses with a metadata error; unattested passkeys remain available. The
watcher continues after a bad replacement; the policy remains hardware grading. The initial bundled pin expires on 2026-12-01, or an input CRL's earlier
deadline. Operators install the maintainer-reviewed renewal before that date;
the running holder observes the new file without restarting. The first gate's fixed minimum is
passkey UV. There is no runtime rule-lowering command.

For a self-hosted issuer, schedule the private holder check with the same
reviewed pin and cache used by the running holder:

```sh
aweb-key-holder --state /private/holder/state \
  --mds-manifest /etc/approval/mds-pin-v1.json \
  --mds-cache /var/lib/approval/mds-cache metadata-check
```

The command exits 0 for a clean check, 1 when it cannot check, 2 when the
verified metadata is nearing expiry, and 3 when an effective FIDO withdrawal
matches an active inventoried credential. The withdrawal signal takes
precedence over expiry warnings and stays active while the match remains.
Future-dated reports start matching on their effective date. The JSON
reports metadata health and operator guidance without identifying any
credential, person, model, or certificate. On exit 3, pause affected
hardware-required effects and review the issuer's inventory privately.

The enrollment and approval interfaces are:

- `bootstrap --person <id> --identity-key <key>` prepares the first fresh
  person's creation-with-enrollment intent. Approved `POST /v1/humans` uses the
  generic 428 request/receipt/presentation path and returns the next person's
  intent. Both name the target person's own current identity key as requester.
- An existing person starts with `POST /v1/enrollments/{person}`, body
  `{"requester":{"kind":"identity","id":"<person>","key":"<current key>"}}`.
  The request must be signed by that person's own current identity key using
  the covering HTTP profile. The holder verifies its current namespace and
  exact committed certificate. Earlier controller epochs remain valid when
  the registry validates them. A foreign person or the organisation controller
  carrying somebody else's enrollment is refused.
- The person carries the signed intent to awsign; their one `aw id human enroll`
  command drives the browser registration and confirmation. After registration,
  signed `POST /v1/enrollments/{person}/binding` takes `material` and the person's
  reported `registration_count`. The holder independently verifies the same raw
  registration before signing B. `/finish` takes the confirmation receipt;
  `/activate` takes `{}` and checks committed current public identity.
- New pending people need no certificate header for their own enrollment calls.
  The holder checks the exact target ID/key against the registry key mapping;
  this admission never applies to an act route. Committed people carry their
  full checked chain. Every request uses the covering identity profile and
  `X-AWEB-DID-AW`; committed chains use `X-AWID-ID-Chain`.
- Creation emits the existing creation statement. Later enrollment emits
  `human_enrolled_later`, with the current binding and confirmation commitment,
  issuer-authenticated grade and issuer-clock `since`. It never changes how the
  ID was created: "can approve since T (issuer's statement), grade G".
  Any activated, currently valid person in the organisation, enrolled at creation
  or later, may approve `human.add` when `organisation.human.add` is configured.


The enforcer never contacts awsign. A signed pending certificate or creation
sidecar alone does not activate a person. Each returned signature has a durable
audit record; creation evidence, its nonce and audit commit together. Caller
admission does not substitute for approval. The holder has no pages, passkeys,
mail routes, arbitrary signing endpoint or registry custody marker.

Enrollment intents and their confirmation requests have a 24-hour window.
The ordinary `human.add` request keeps its 10-minute window. If an enrollment
expires before evidence is committed, a new approved `human.add` can replace
that pending row; an old consumed receipt cannot retrieve the replacement
intent. Old signed intents stay in the append-only audit. Rows with evidence
are never replaced; activation uses current public Trust without reapplying
the completed ceremony's deadline.

Issuance invitations let a member of the team that holds issuing people issue
one more person's ID under the organisation's domain, with an address there,
authorised once at invitation (`docs/id-certificates.md`, "Human issuance and
pending registration" and "A person's address at issuance"):

- `POST /v1/issuance-invitations` is signed by a current person, as for
  enrollment, and carries their certificate of the issuing team in
  `X-AWID-Team-Certificate`. That team is the one the published organisation
  record gives `people.issue`, else its admin team; a domain with no published
  record refuses `organisation_unpublished`. A certificate of another team,
  for another person, or that the registry does not hold as current refuses
  `issuing_team_required`. The body is `{"recipient", "name", "policy",
  "verifier"?}`, with `policy` either `verified_email` or
  `independent_comparison`, and `name` the name of the person's address:
  lower-case letters, digits, hyphens and underscores, starting with a letter
  or digit, at most 64 (`name_invalid`). A name any ID holds under the domain,
  a person's or an agent's, refuses `name_taken`. The answer is 201 with the
  invitation: `invitation_id`, `issuer`, `domain`, `parent`, `kind: human`,
  the normalised `recipient`, `name`, `policy`, `verifier` and `expires_at`.
  It is valid for 7 days. The person's standing, the stored certificate's
  status and the name are checked now, and again when the holder signs. The
  holder keeps the authorising team and certificate with the invitation.
  While `organisation.human.add` requires approval, invitations are refused
  with `human_approval_required`.
- `POST /v1/issuance-invitations/{id}/request` takes the recipient's own
  signed ID certificate request, `{"request", "statement"?, "name"?}`, the
  first two unpadded base64url; `name` replaces the invitation's name. It
  needs no other authentication, and `name` is outside the request's
  signature: it is a proposal anyone holding the request bytes can send, and
  the person's own choice is the one on the signed address step. The request must be a human
  issue request for this invitation, domain and namespace parent; otherwise
  `request_binding_mismatch`.
  - Under `verified_email`, the request must carry a mailbox-verification
    statement (`docs/id-certificates.md`, "Mailbox-verification statement").
    It must come from the verifier pinned on the invitation, at the key the
    holder still trusts for it, and must bind this exact request. The holder
    then signs and answers 200 `{"state": "issued", "response"}`. Evidence
    problems refuse with `mailbox_<code>` and bind nothing.
  - Under `independent_comparison`, the first request binds the invitation
    and the answer is 202 `{"state": "pending", "waiting_for":
    "inviter_comparison", "request_id", "subject_key"}`. A request with
    another key voids the invitation.
  - A retry of the issued request gets the original response. Any other
    request is refused `invitation_consumed`.
- `GET /v1/issuance-invitations/{id}` shows the invitation, its bound request
  and, once registered, its `address` to its inviter only.
- `POST /v1/issuance-invitations/{id}/approve` lets the inviter approve, with
  `{"request_id", "subject_key"}`, the exact bound request of a comparison
  invitation, after comparing its fingerprint with the recipient. It carries
  the inviter's certificate of the issuing team again, and that certificate
  becomes the one recorded and reread at signing. On the verified-email path
  the inviter is absent at signing, so the certificate of the invitation is
  reread: an inviter whose certificate was reissued since invites again.
- `POST /v1/issuance-invitations/{id}/address` is signed by the issued person
  with the identity key the invitation's request is bound to; anyone else is
  refused `not_the_subject`. The body is `{"name"?}`. Until the ID is
  registered under the certificate the holder signed it refuses
  `id_not_registered`. The holder then signs `address_register` for
  `<domain>/<name>`, reads the address back from the registry and answers 200
  `{"address"}`; a name taken meanwhile refuses `name_taken` and a later call
  with a free `name` completes. One ID gets one address here: once a
  registration has begun for a name, every call finishes and answers that
  name, whatever it asks for, unless the registry refused it.

An invitation issues one ID and grants no team membership. A verifier is
trusted by starting the holder with `--mailbox-verifier BASE_URL=DID_KEY`,
repeatable: the verifier's canonical base URL (an https origin with an
optional path prefix, the team server URL rule) and its statement key. An
invitation pins one of them when it is made. Removing or changing that pin
refuses the invitation's statements with `mailbox_verifier_untrusted`.

Replacing a lost enrolled key is not implemented; today a person who loses their only enrolled key is invited again for a new ID and enrols again, and the old ID is revoked. Enrol two keys.

Before starting an existing private volume, apply the ordered schema migrations
as described above, with an explicit policy file for a previously approved holder.

The private `audit --after <sequence> --limit <1..1000>` command pages the
signature record without registry or approval configuration. `retire-person
--person <did:aw>` withdraws a local enrollment without deleting its evidence,
nonces or audit; it cannot be reactivated. This frees a stuck first-person
bootstrap after expiry or an unactivatable evidence-bearing row. For an active
person, revoke the old ID and invite them again for a fresh ID. A target's
`expected_revision` fences only that person's enrollment; an unrelated person
cannot invalidate its outstanding request. Retirement preserves that history.
Authenticated callers receive `enrollment_replacement_unavailable` with the
fresh-ID advice for active or retired people. Mode/configuration and row
existence are disclosed only after the caller's signature and standing checks.

For the one-container runtime, build a complete wheelhouse containing the
reviewed SDK, holder and pinned approval-library wheels and their locked
dependencies, then run:

```sh
docker build -f key-holder/Dockerfile -t aweb-key-holder:local /path/to/wheelhouse
```

The image runs as UID 1001. Its state volume's `state` child is created by
`init`; mount the same private volume for later operator commands and `serve`.
The application receives no state mount. The test component path exercises
real DNS, AWID, PostgreSQL and Redis; its software authenticator is not evidence
of a physical key or completion of the separate Chromium/service journey.

## Routine admission to an already published own-domain team

Run the responder under the protected holder's OS user. The requesting machine
and its agents do not get the holder state, policy file or executable
configuration. The operator installs the matching native client where those
processes cannot replace it. The person's identity stays in its own custody.

For a team whose current key is in this store, whose ordinary membership role
is published in the organisation record and whose aweb service is registered
and published, run one responder for the team:

```sh
aweb-key-holder --state /private/holder/state \
  --registry-origin https://registry.example.org --origin https://holder.example.org \
  admission --team main --service https://aweb.example.org/api \
  --holder "example.org holder" --aweb /opt/aweb/bin/aweb
```

Use the same policy file and grading settings as the holder's issuance service
if configured. The holder runs the native admission policy in a private worker.
It signs the existing queue list and exact answers with the current team key and
keeps the admission journal and signature audit under protected custody.
Ordinary machine-delegated seat admission follows fixed policy without an extra
approval prompt. A missing holder leaves an ordinary launch pending on the
original request. The bare-key native wake responder remains an explicit
alternative for teams operated in that custody model.

The responder consumes an already published team's admission queue. It signs
no organisation record: only the founding does.
