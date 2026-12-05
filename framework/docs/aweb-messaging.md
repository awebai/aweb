# aweb.messaging

`aweb.messaging` (package `oats.framework`, layer `messaging`) gives an
instance a seat in its default team through aweb's standing client. The seat
is bound to this deployment's enrolled machine, the person that machine
answers to, and the exact team. Every call runs the pinned client
executable, from the homes the host settings name. Nothing is selected from
`PATH` or from an ambient identity variable.

The design is `docs/design/oats-machine-identity.md` §4 in the aweb
repository. The membership input is as `docs/design/aweb-cli.md` (the `id
seat-binding preflight` row) describes.

## Host settings

Every key is `hostOnly`, set with `oats settings set aweb.messaging <key>
<value>`, and the spawn uses the set only when it is complete. The hook
checks again that each value's origin (`OATS_SETTINGS_ORIGINS`) is `host`.

| Key | What it names |
|---|---|
| `enrollment_identity_home`, `enrollment_id`, `enrollment_domain`, `enrollment_registry_url` | The enrolled machine identity: the seat's issuer |
| `enrollment_person` | The person the machine answers to |
| `enrollment_result`, `enrollment_result_sha256` | The retained enrollment result and the digest of its exact bytes. Only its bytes are checked: the machine's home, id, domain, registry and person come from the settings above, and nothing yet compares them with the result's contents |
| `client_path`, `client_sha256` | The client executable and the digest of its bytes, checked before every run |
| `team_reader_home` | The home authorized to read the team's signed server record |
| `team_admission_home` | The team key owner's home that admits a seat. It is never inferred from the machine |
| `membership_handback`, `membership_handback_sha256` | The person's public membership artifact (G5) and its digest |

The team is the soul's default team: `OATS_DEFAULT_TEAM_ID`, as
`<name>:<namespace>`. A soul whose default team has no id is refused
(`seat_team_unmapped`).

## Spawn

The spawn hook is required and publishes its receipt (`spawnReceipt`). In
order:

1. It checks the host settings, the team, and the bytes of the client, the
   enrollment result and the membership artifact.
2. It reads the team's server record with `id team show-server` from
   `team_reader_home`. The record's `server_url` becomes the binding's
   `api_base` exactly as returned.
3. It writes the expected binding under
   `<home>/.aweb-seat-binding-v1/` (mode 0700, every file synced and renamed
   into place) and runs `id seat-binding preflight` in mode `resolve`. The
   answer may differ from the expected binding only in the machine's key.
4. It publishes receipt frame 1, `{v: 1, binding, steps}`, with all ten
   steps `unstarted`. The fully finished receipt is measured first, so it
   always fits one frame.
5. It runs the preflight `before_create` check on the fresh seat home and
   the membership artifact.
6. It stops, with `seat_effect_guard_unavailable`.

This version of the aweb client has no guarded create: its `id create
--local` does not bind the expected seat home, intent and attempt. So the
start goes no further, and no setting changes that. Nothing has been
dispatched, so the spawn fails and rolls back, and no seat exists anywhere.
The same stop holds in every environment. When the client offers a guarded
create, the start continues to create, and then to the next check, by the
same rule.

A native refusal is reported with its own code (`seat_binding_input`,
`seat_binding_mismatch`, `seat_binding_unavailable`). The capability's own
codes are:
- `seat_settings_incomplete`, `seat_settings_not_host`,
  `seat_settings_invalid`, `seat_settings_mismatch`;
- `seat_client_mismatch`, `seat_team_unmapped`, `seat_team_mismatch`,
  `seat_soul_unresolved`;
- `seat_binding_changed`, `seat_receipt_too_large`,
  `seat_artifacts_unsafe`, `seat_native_unreadable`;
- `seat_effect_guard_unavailable`.

## Retire

Retire reconciles only within the receipt it is handed, and it revokes
nothing.
- With no step started and no seat home, there is `nothing-to-delete`.
- A started step is an incomplete cleanup that keeps the home:
  `seat_steps_unreconciled`.
- So is a seat home the receipt does not account for
  (`seat_home_unaccounted`), a home moved since its binding
  (`binding_instance_home_mismatch`), a receipt whose binding names no seat
  home or another one than this version's fixed `.aweb-standing-seat`
  (`binding_seat_home_mismatch`), and a receipt it cannot read
  (`seat_receipt_unreadable`). Retire looks for the seat home only at its
  fixed path, never at a path the receipt names.

## Readiness

The check answers from local state only. A missing or wrong host setting, a
changed client or an unmapped team is its own problem, with the status
`needs-configuration`. A complete configuration still reports
`seat_effect_guard_unavailable` with the status `unavailable`, because no
setting fixes it, so an operator learns of the stop before spawning.

Nothing selects `aweb.messaging` by default, and no seat starts with this
version: the capability is for testing the seat's start until the client
offers a guarded create.

## Hooks and the interpreter

The kernel runs this capability's hooks as `node <script>`: the node first
on `PATH` (see capabilities.md, "Commands and hooks"). The capability never
runs `OATS_CLI_BIN`.
