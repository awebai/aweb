# Owner act: `aweb.owner-act/1`

Status: **experimental public contract**; `aw hooks activate` and `aw hooks revoke`
sign it since aw-v1.36.57. Owner: the
aweb OSS hooks lane (aweb-acgh.16). This document is the source of truth for the
signed artifact by which a team's owner authorizes a governance act that no
admin, member or agent can perform. Its vector is
`docs/vectors/owner-act-v1.json`, and its Go authority is `cli/go/awid/owneract.go`,
which regenerates the vector byte for byte. In Python, a verifier uses
`aweb_naapp.hooks.owner_act_nonces.OwnerActVerifier` in two steps. `prepare`
runs outside any transaction: it reads the team's current key and checks the
act up to its signature, returning a `PreparedOwnerAct`, which is not authority.
`consume_in` runs inside the transaction that applies the act's effect: it
requires the exact subject and consumes the nonce (see
[Single use](#verification)), with no network call, and returns the only
verified type, `VerifiedOwnerAct`. It refuses an act prepared more than 60
seconds earlier (`owner_required`). The key `prepare` used may itself come
from the verifier's registry cache, at most 60 seconds old, so after a team
key rotation an act signed with the old key can still be consumed for at most
the cache lifetime plus 60 seconds, about two minutes, and never later. A
signer builds the bytes with `OwnerActSigningBytes` in Go or
`aweb_naapp.hooks.owner_act.owner_act_signing_bytes` in Python. Both refuse an
act whose fields, subject or lifetime a verifier would refuse, with the
verifier's code. Python's `hook_binding_subject` builds a `hook-binding.*`
subject with `scopes` and `reads` in the order this contract fixes. The design
and its rationale are in [the audit substrate design](design/audit-substrate.md),
§2 and §A3.

This is an identity-path change. Juan approved `aweb.owner-act/1` explicitly,
with the ruling below on who may sign one.

## Who signs

An owner act is valid only from the team's **controller authority**, exercised
by the organization owner:

- The controller key stays outside worker access: with the owner, who signs
  directly, or in the organization's
  [key holder](human-approval-architecture.md), a separate process that signs
  only under its own rules.
- The signer acts only for the **current authorized organization/team owner**
  (never an admin or a role label alone). A custodian of the controller key
  signs on that owner's own act in a live session, as the criteria below
  describe. Where the organization's rule for the act requires a person, it
  also signs only on an [approval receipt](human-approval-architecture.md):
  the owner approves exactly this act with their own enrolled key, bound to
  the enforcer's one-time value and deadline, and the receipt is consumed
  once. Account login, a stored credential, API key, MCP token or ordinary
  session cannot substitute for a receipt the rule requires. The rule is the
  organization's own: none by default, or a passkey or hardware key
  ([Optional, action by action](human-approval-architecture.md#optional-action-by-action)). This does
  not alter the owner-act wire or make a verifier prove custody.

**Disclosure.** A custodian of the controller key can mint any owner act:
activate or revoke hook targets, designate itself a reader, set retention or
erase. For a team whose controller key is held by a hosted operator, the audit
record therefore protects against agents and other apps, **not against that
operator**. Only owner-held controller custody, together with a self-hosted
logs installation, removes the operator from the trust base.

A working credential, a role label, a team certificate or a domain string is
never owner authority.

**What a verifier proves, and what it cannot.** A verifier proves that an act
was signed by the team's current controller key, for that verifier, within its
lifetime, naming the expected subject. It cannot tell who held the key.
Signing only for the organization owner, only on that owner's own act, and
only through a narrow signer are obligations of the deployment that signs, not
checks a verifier can make. For a custodial deployment they are acceptance
criteria of its signing path:

- **The owner's live session act.** The custodian signs only an act that the
  current authorized owner confirmed in their own live session. Before
  confirming, the owner is shown the act's facts as
  [owner-act delivery](owner-act-delivery.md#what-the-client-checks-shows-and-signs)
  has a client show them, and its `aud`.
- **One confirmation, one act.** The act's signing bytes, its nonce and times
  included, are fixed when the act is shown, and the confirmation names their
  SHA-256. The custodian signs exactly those bytes, and only while the subject
  they name still matches the current state, such as the binding's pending
  row. Otherwise it refuses and shows the owner a new act. Several acts behind
  one confirmation are refused, so no queue of pending items can be signed by
  a single tap. An act whose subject names several items is one act.
- **Rechecked at signing.** When the key signs, the confirming session is
  still live and is the owner's, the signer is still the authorized owner,
  and the act has not expired.
- **Where the organization's rule requires a person,** an approval receipt
  as well: its challenge commits to the act's signing bytes, it is at most
  five minutes old when the act is signed, and it covers exactly one act. The
  rule is read again at signing, so an act confirmed before the rule changed
  needs a receipt like any other.

These protect the owner's act against an agent or another app acting through
the deployment. They do not protect it against the custodian itself, as the
disclosure above says, nor against someone holding the owner's live session;
an organization that wants a person's key behind an act configures the rule.

## The artifact

```json
{
  "v": 1,
  "type": "aweb.owner-act",
  "act": "hook-binding.activate",
  "team_id": "demo:example.com",
  "aud": "https://aweb.example.com",
  "team_key_did": "did:key:z6Mk...",
  "subject": {"binding_id": "...", "installation_id": "...", "generation": 2, "...": "..."},
  "issued_at": "2026-10-20T12:00:00Z",
  "expires_at": "2026-10-20T12:05:00Z",
  "nonce": "0101...01"
}
```

- **Signing bytes** are the ASCII prefix `aweb.owner-act/1` and a newline,
  followed by the act's canonical JSON, under the same strict rules as hook
  events: sorted keys, no insignificant whitespace, printable ASCII strings with
  only `"` and `\` escaped, safe-range integers, no floats and no `null`. The
  prefix is unique to this artifact, so no team certificate or controller
  envelope verifies as an owner act, and no owner act as one of them.
- **The signature** is a detached Ed25519 signature by `team_key_did`, the
  team's current controller key, in standard base64 without padding.
- `aud` is the origin of the one verifier the act is for.
- `issued_at` and `expires_at` are UTC to the second. An act lives at most ten
  minutes.
- `nonce` is 16 random bytes as 32 lowercase hex characters. Each verifier
  accepts it once.

## Acts and subjects

Each verifier accepts only its own closed vocabulary. A valid act for another
audience or vocabulary is refused.

| Verifier | Acts |
| --- | --- |
| The coordination server | `hook-binding.activate`, `hook-binding.revoke`, `hook-binding.activate-set` |
| Every naapp | `app-role.designate`, `app-role.revoke`, `app-credential.recover` |
| A naapp that declares human roles ([owner-act delivery](owner-act-delivery.md)), on its delivery route | `human-role.designate`, `human-role.revoke`, `human-credential.replace`, `human-credential.cap-set` |
| logs, in addition | `logs.retention.set`, `logs.erase`, `logs.legal-hold.set`, `logs.legal-hold.release` |

Subjects are flat objects. A field marked "when" is required in that case and
refused otherwise.

- **`hook-binding.activate` and `hook-binding.revoke`**:
  - always: `binding_id`, `installation_id`, `generation`, `app_id`, `origin`,
    `digest` (the binding's pinned `sha256:` manifest digest: for activation,
    the one the owner's client fetched and hashed; a revocation names the
    stored binding's pinned digest and needs nothing from the app's origin),
    `kind`, `catalog_id`, `catalog_version`, `hook`;
  - when `kind` is `registration`: the resolved `tool`, `method`, raw `path`
    and the app `scopes`;
  - when `kind` is `production`: `reads`, the tools whose reads fire
    `post-manifest-command-hook`, possibly empty;
  - `scopes` and `reads` are sorted ascending by code point and distinct.
    Canonical JSON keeps array order, so this is what makes every signer of
    one binding sign the same bytes. A list out of order or with a repeat is
    refused as `invalid_value`, before the subject is compared.
- **`hook-binding.activate-set`**: activates a set of pending hook bindings
  at the coordination server, all or none, under one signature, so the owner
  approves one act for an installation's bindings rather than one per
  binding. The subject commits to the set without carrying it:
  - `installation_ids`: the installations the bindings belong to, distinct
    UUIDs in ascending order, 1 to 64;
  - `binding_count`: the number of bindings, 1 to 256;
  - `bindings_sha256`: the lowercase hex SHA-256 of the canonical JSON array
    of the bindings' full `hook-binding.*` subjects, each exactly as a
    `hook-binding.activate` would name it, in ascending `binding_id` order
    with no repeat.

  The signer builds it from the bindings it shows the owner, and the verifier
  from its own stored rows, with the same function (Go
  `HookBindingSetSubject`). Its stored row is every pending binding of the
  listed installations, each of which must be an installation of the act's
  team that the verifier holds; any other is refused. Any difference, a
  binding changed, added or gone, is `subject_mismatch`. A set therefore
  always covers every pending binding of its installations, never a subset:
  after an update that adds one hook, the pending set is that one binding. A set out of order, with a repeat, or with a binding a
  `hook-binding.activate` would refuse is refused before signing. The
  verifier applies every binding's activation and consumes the nonce in one
  transaction, and emits each binding's `hook_binding.activated` with the
  same `owner_act_sha256` (not sent yet, see [Verification](#verification)). Its vector is `docs/vectors/owner-act-set-v1.json`,
  regenerated byte for byte by the `aweb` client's
  `cli/go/aweb/awid/owneract_set_test.go`; the released `aw` does not sign it
  and `owner-act-v1.json` is unchanged.
- **`app-role.designate` and `app-credential.recover`**: `app_id`,
  `installation_id`, `role` and `contact_sha256`. They name a role holder who
  does not exist yet, so they carry no `subject_ref`, and one is refused: the
  app mints the subject when it enrols the holder. `contact_sha256` is the
  lowercase hex SHA-256 of the UTF-8 contact the enrolment link goes to. The
  act commits to the contact without carrying it, and the app refuses to enrol
  any other contact under it. These contact acts stay in the vocabulary, and no
  role declared in [owner-act delivery](owner-act-delivery.md) uses them: its
  holders are named by the human-role acts below.
- **`app-role.revoke`**: `app_id`, `installation_id`, `role` and
  `subject_ref`, the existing holder.

`role` is the holder's role token: the app-local role name, a dot and a
suffix the app chooses, such as `logs.reader.` followed by 32 hex characters
or `secrets.owner.` followed by 40. It is the B3 scope the holder enrols
under. The `post-governance-hook` `role` field carries the role, the token's
name prefix (`logs.reader`, `secrets.owner`), not the token. The app issues
the token.
- **`human-role.designate` and `human-credential.replace`**: `app_id`,
  `installation_id`, `role`, `principal`, `credential_sha256` and, for a role
  that declares a notice contact, `notice_contact_sha256`. Designate makes
  `principal` the holder of `role` with that credential; replace binds a new
  credential to the current holder after the cooling-off period.
  - `role` is the declared role name (`secrets.owner`, `logs.reader`), not a
    token.
  - `principal` is the holder's `did:aw`: `did:aw:` and 20 to 32 base58
    characters. A `did:key` is refused.
  - `credential_sha256` is the lowercase hex SHA-256 of the credential the act
    binds, and `notice_contact_sha256` that of the notice contact
    ([The credential](owner-act-delivery.md#the-credential)).
- **`human-role.revoke`**: `app_id`, `installation_id`, `role` and
  `principal`, the current holder.
- **`human-credential.cap-set`**: `app_id`, `installation_id`, `role` and
  `cap`, the most active credentials one holding of `role` may have: a
  positive JSON integer in the safe range above. It names a role, not a
  holder, so it carries no `principal`.

Designate, replace and revoke name a team member who already exists, so the app
needs no pending row: the verifier's stored row is the subject the app builds from
its own installation, the declared role, the principal and the hashes of the
credential and notice contact it was given
([Delivery](owner-act-delivery.md#delivery)). An app that declares a role with
the human-role acts accepts no contact act for that role.
- **`logs.retention.set`**: `app_id`, `installation_id`, `event_class` (`all`
  or one hook) and `retention` (`keep`, or `days` with `retention_days` from 1
  to 36500).
- **`logs.erase`**: `app_id`, `installation_id`, `reason_code` and
  `erase_scope`. `actor` erases with `actor_ref`; `range` erases with
  `chain_epoch`, `team_seq_first` and `team_seq_last`.
- **`logs.legal-hold.set`**: `app_id`, `installation_id`, `hold_id`,
  `reason_code` and `hold_scope`, where `all` holds everything and `actor` holds
  `actor_ref`.
- **`logs.legal-hold.release`**: `app_id`, `installation_id` and `hold_id`.

**Versioning.** The act name is signed, so adding a new act, with a new name
and its own subject, is additive within `aweb.owner-act/1`. Changing an
existing act's subject, or what it means, needs `aweb.owner-act/2`.

## Verification

A verifier holds facts of its own that it never takes from the act:

- its team;
- the team's **current** controller key, read fresh from the team's registry,
  cached at most 60 seconds, so a rotated-out key stops working promptly;
- its own audience and vocabulary;
- its clock;
- the stored row the act must name: every owner act's effect is on a known row,
  such as the pending binding or the requested enrolment. An app or logs
  verifier's row carries its own `app_id` and `installation_id`, so an act for
  another app or installation never matches;
- the nonces it has already consumed.

Every one of these is required. A verifier missing any of them refuses
(`verifier_misconfigured`). It then checks, in this order, and reports the
first fault:

1. the prefix (`wrong_prefix`);
2. a strict parse (`duplicate_key`, `float_value`, `null_value`,
   `string_not_ascii`, `too_deep`, `invalid_json`) and canonical bytes
   (`not_canonical`);
3. the field names (`unknown_field`, `missing_field`); `v` and `type`
   (`invalid_value`); a known act (`unknown_act`); the field formats (`aud`,
   `expires_at`, `issued_at`, `nonce`, `team_id`, `team_key_did`), real times
   in their canonical spelling, and `expires_at` after `issued_at`
   (`invalid_value`); then the subject, including `team_seq_first` at or before
   `team_seq_last` for `logs.erase`;
4. the team (`team_mismatch`);
5. the audience (`audience_mismatch`);
6. the act is in the verifier's vocabulary (`act_not_allowed`);
7. a lifetime of at most ten minutes (`lifetime_too_long`), an `issued_at` at
   most 60 seconds ahead (`not_yet_valid`), and not expired (`expired`);
8. `team_key_did` is the current controller key (`owner_required`). An admin's
   or member's key, or a rotated-out team key, is refused here;
9. the signature is spelled exactly (86 standard base64 characters, no padding,
   zero trailing bits; `signature_encoding`) and verifies under that key
   (`bad_signature`);
10. the nonce is unused (`nonce_reused`);
11. the subject is exactly the stored row (`subject_mismatch`), compared as
    canonical bytes.

**Single use.** A read that finds the nonce unused does not by itself stop two
concurrent requests carrying the same act, so the verifier serializes them:

- it inserts the nonce, with the SHA-256 of the act's signing bytes, under a
  unique constraint on (verifier scope, team, nonce), in the same transaction
  as the act's effect;
- a conflict rolls the effect back and refuses with `nonce_reused`, so one
  `app-credential.recover` can never enrol two credentials;
- a failed effect rolls the insert back too, so the owner may retry the same
  act;
- nonce rows are kept at least until the act's `expires_at` plus the 60-second
  allowance, after which the act could not verify anyway. Every owner act produces an audit
event: core emits `post-mutation-hook` `hook_binding.activated` or
`hook_binding.revoked` (not sent yet: aweb-acgh.16.11), and a naapp emits `post-governance-hook` with
`authority: owner_act` and `owner_act_sha256`.
