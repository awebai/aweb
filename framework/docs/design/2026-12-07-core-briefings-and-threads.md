# The core carries the work briefings; threads are a capability

**Status:** proposal r4, 2026-12-07. Nothing here is built until both sides agree on this text.
aweb's side answered r2 (`0b0be350`): yes to the shapes, with the conditions that r3 folded in.
r4 takes their two source findings on r3: the block sources keep their names, with the
capability as optional provenance; and the wire facts of section 6.
Items marked **FOR PEPE AND JUAN** or **TO CONFIRM WITH PEPE** are not decided and must not be
built on.

**What it is.** Three changes to what deployments rely on, and one new capability:

1. The kernel stops composing the instance-boundary and work-mode briefings. The core
   capability carries them, as an optional default that every organization gets at
   onboarding. A soul that turns the core off gets no briefing, by its own choice.
2. A capability can say that it needs a filled layer slot (`requiresLayers`).
3. The agent-set needs-you goes: `oats instance attention` and `oats instance board`. What
   needs a person is a thread that waits on them, or the harness's own prompt.
4. A new capability, `aweb.threads`, teaches an agent to work with its person in aweb mail
   threads. It needs the messaging slot.

This supersedes the rule that work-mode briefings are kernel-owned and not overridable
(2026-07-17), and point 3 of "Operating OATS is capability content" (2026-09-20): the kernel
no longer keeps any instruction text of its own.

**Owners named here, by role.** Wake: the runtime binding, and the schema and validation
check of section 1. Bundle Entry: the schema and validation check of section 1. Egress: how
native and OSS mail carry the thread shapes. Pilot: the hosted read.

## 1. The briefings move into the core

**Today.** `composeInstanceAgentsMd` (`lib/core.mjs`) appends two blocks after every
capability's inject: `kernel:instance-boundary` (`injects/instance-boundary.md`) and
`work-mode:<mode>` (`injects/work-<mode>.md`).

**Proposed** (agreed by both sides in r2).

- The six files move to `oats-package/capabilities/oats-core/injects/`, text unchanged in
  this step. `injects/` at the kernel root goes.
- A new optional manifest field names them:

  ```json
  "workBriefing": {
    "boundary": "injects/instance-boundary.md",
    "modes": {
      "attached": "injects/work-attached.md",
      "checkout": "injects/work-checkout.md",
      "directory": "injects/work-directory.md",
      "workspace": "injects/work-workspace.md",
      "worktree": "injects/work-worktree.md"
    }
  }
  ```

  Each path is inside the capability, as `inject` is. `modes` names every work mode the
  kernel knows; a missing mode is a manifest error.
- The kernel composes the briefing of the one resolved capability that declares
  `workBriefing`, after every capability's inject, as today: the boundary block, then the
  block for the instance's mode. A home upgraded normally gets the same boundary and mode
  text, in the same order, as before.
- **The block sources keep their names**, `kernel:instance-boundary` and `work-mode:<mode>`,
  as compatibility identifiers, in the composed text's markers and in the `blocks` of
  `inspect --soul` and `inspect --home`. A new home adds the contributing capability's id as
  optional provenance on those two blocks (`"capability": "oats.core"`). Renaming the sources
  (r2's `capability:<id>:…`) is rejected: the released Desktop reads every
  `capability:<suffix>` source as a capability id it can open, so it would offer a module
  that does not exist, and the kernel's upgrade filter would drop the closing blocks
  (verified by aweb's side at `1fcc3d2f`).
- **A home composed before keeps its recorded composition**, with its provenance absent. A
  reader treats a block without provenance as it does today.

**Who may change them.** Any capability may declare `workBriefing`. A soul that wants other
briefings turns the core off and names its own capability.

**Refusals and warnings.**

| When | What the kernel answers |
| --- | --- |
| Two resolved capabilities declare `workBriefing` | `E_WORK_BRIEFING_CONFLICT: <a> and <b> both carry the work briefing; a soul composes one. Turn one off in <soul>'s soul.yaml.` Composed blocks are a set; two briefings would give one instance two sets of rules. |
| The core resolves at a version without `workBriefing` (a kernel upgraded before the framework pin) | `E_CORE_BRIEFING_MISSING: oats.core <v> (oats.framework <v>) carries no work briefing, and OATS <kernel> no longer composes one itself. Pin oats.framework <first version> or later in oats-workspace.yaml and run oats sync; or turn oats.core off for the souls that should run without one.` At spawn, preview, `inspect --soul`, `doctor --soul` and `instance upgrade --plan`. |
| No resolved capability declares `workBriefing` (the soul turned the core off) | Spawn goes ahead. Preview, spawn and `doctor --soul` warn `no-work-briefing: <soul> composes no instance-boundary or work-mode briefing`. |

**Supported combinations.** "Old" is the last release before this change; "new" is the
release that carries it.

| Kernel | `oats.framework` | Result |
| --- | --- | --- |
| old | old | As today: the kernel composes its own briefings. |
| old | new | Refused with `E_CAPABILITY_INCOMPATIBLE`, naming the core's range: the new core's `compatibility.oats` starts at the new kernel. Without that floor an older runtime would ignore the field and compose its own copy, but the combination would rest on that leniency, so it is refused instead. |
| new | old | Refused with `E_CORE_BRIEFING_MISSING` (above), naming the pin to set. |
| new | new | Composed from the core: the same text, order and source names as before; the two blocks carry the core's id as provenance. |
| new | either, core off | Spawns with no briefing; warning `no-work-briefing`. |

A running or stopped home is unchanged in every row: its `AGENTS.md` was composed at spawn.
`oats instance upgrade` recomposes with the new arrangement, and refuses in its plan in the
"new / old" row. The standalone default (`STANDALONE_DEFAULT_CAPABILITY`) resolves through
the catalog pin, which moves in the same release.

**Runtime and schema are two checks.** That an older runtime ignores an unknown manifest
field at run time says nothing about tooling: the published manifest schema
(`docs/capability-manifest.schema.json`) has `additionalProperties: false` at its root, so
the old schema and the validation tools built on it reject a manifest that carries
`workBriefing` or `requiresLayers`. The new release adds both fields to the schema. Which
validators read which schema version, and whether any of them reads a new package with an
old schema, is a check that **Wake and Bundle Entry own**.

**Release.** One release carries the kernel, `oats.framework` (the core's major version
rises: its manifest gains a field the kernel now depends on) and the catalog pin. The
`docs/` pages that own the rule (`capabilities.md` "What an instance receives",
`souls-and-instances.md` "Work modes", `desktop-cli-api.md`) change with it.

**Order across this record.** Sections 1 and 2 can ship first, alone. Section 3 ships with,
or after, the release in which an agent with `aweb.threads` can really ask in a thread (the
serving side's shapes of section 6), and only on the conditions of section 3.

## 2. A capability that needs a layer

`aweb.threads` is useless without messaging, and its text would tell an agent to use mail it
does not have. The manifest's `requires` names host commands and harness packages only.

**Proposed** (agreed by both sides in r2). A new optional manifest field,
`"requiresLayers": ["messaging"]` (values: `knowledge`, `messaging`, `tasks`). Wherever a soul
resolves (spawn, preview, `inspect --soul`, `doctor --soul`, `instance upgrade --plan`), a
capability whose required slot is empty is refused: `E_CAPABILITY_LAYER_MISSING:
aweb.threads needs a messaging capability, and <soul> has messaging: none. Fill the
messaging slot, or turn aweb.threads off for <soul>.`

- **Onboarding.** A workspace default of `aweb.threads` does not apply to a soul with
  `messaging: none`: such a soul gets threads off, and preview says so. A soul that names
  `aweb.threads` itself with `messaging: none` is refused as above: an explicit choice is
  diagnosed, never dropped.
- **A filled slot establishes the layer, not the threads.** Any capability in the
  messaging slot satisfies `requiresLayers`. The instance has usable threads only when the
  selected messaging provider also supports the thread operations of section 6; until then
  it does not advertise them (section 6, capability discovery).
- **An older kernel.** A kernel that does not know `requiresLayers` would not enforce it.
  So `aweb.threads` declares `compatibility.oats` from the first kernel that enforces the
  field: an older kernel refuses it with `E_CAPABILITY_INCOMPATIBLE`, never composes it
  unchecked. Any capability that declares `requiresLayers` does the same.

The rejected alternative: a required spawn hook in the capability that checks for
messaging. The hook environment does not name the other capabilities' layers, so it needs a
contract change too, and it fails later (at spawn, never at preview).

## 3. The agent-set needs-you goes

**Decided on the OATS side.** Needs-you has two sources only: a thread that waits on the
person, and the harness's own detection (a permission prompt, a question dialog), shown as a
terminal signal. An agent no longer sets it itself, with or without threads.

**Condition (aweb's side, r2).** The removal ships only when every supported configuration
that loses `attention` and the board has a working replacement. The first acceptance is a
person seeing and answering a real question on each supported route (below).

**Proposed.**

- `oats instance attention` and `oats instance board set|unset|ask` are removed: `E_REMOVED:
  oats instance attention was removed in OATS <v>. With aweb.threads, ask your person in the
  thread of the matter. Without it, ask through your harness's own question dialog: that
  dialog is what shows your person that you wait.` The `instance-board` feature leaves
  `oats version --json`'s `features`.
- Harness-produced signals stay: `oats instance waiting set|clear` for the harness producers
  (oats.core's hooks, the pi bridge), with the permission, question and failed-turn claims and
  the `attention` reason a failed turn uses. `--producer agent` is refused, as it already is
  from outside the session.
- **Withdrawal.** The `instance-board` feature and the board row the kernel emits (in
  status, inspect and events) go in the same release, never one without the other. A reader
  keeps reading the board from older hosts that still emit it, so a mixed deployment stays
  readable.
- **Cutover.** An outstanding agent claim or board question is answered, or explicitly
  retired, before the cutover; it is never dropped unseen. A claim an agent set stays until
  its session's next start, restart or stop clears it, as today.
- Text: the core's inject and `oats-operate` lose "set needs-input". They say: ask your person
  where your instructions say (a thread, with `aweb.threads`); otherwise ask through your
  harness's question dialog, never as plain text at the end of a turn, which gives no signal.

**The routes, and what a person sees on each.**

| Configuration | How the agent asks | What the person sees | Accepted when |
| --- | --- | --- | --- |
| `aweb.threads`, any harness | A decision in the thread | The thread needs them, with its question | A person answers a real question in the app, and the agent acts on the answer |
| No threads, Claude Code | Claude's question dialog | The harness's question claim, on the terminal | A person answers it in the terminal |
| No threads, pi | The extension's dialog (`@awebai/oats-pi` claim) | The same | A person answers it in the terminal |
| No threads, a harness with no dialog the kernel sees (Codex) | Nothing that signals | Nothing | **Not covered:** see below |

**The no-threads, no-dialog case. FOR PEPE AND JUAN; neither way is chosen here.**

- **(a)** That configuration keeps the old path (`attention`) on its supported version until a
  usable replacement exists: the removal does not apply to it, or such a deployment stays on
  the last version with `attention`.
- **(b)** A migration check finds the gap before the upgrade (a soul with no `aweb.threads`
  on a harness with no question dialog the kernel sees) and refuses or warns, naming the soul
  and its two ways out: resolve `aweb.threads`, or stay on the earlier version.
- **aweb's side's view:** a diagnostic alone is not enough, because it leaves a person in that
  configuration with no way to answer. Under (b), the check would have to refuse, not only
  warn.

**Audit of the readers and writers to change with the removal.**

- Kernel: `bin/oats.mjs` (`instance attention`, `instance board`, usage and help text),
  `lib/instance-board.mjs`, `lib/kernel-features.mjs` (`instance-board`), `lib/argv.mjs` and
  `lib/command-flags.mjs` (the verbs' flags), `lib/instance-events.mjs` and
  `lib/instance-listing.mjs` (board and agent claims in events and status),
  `lib/servers.mjs` (the feature in a server's probe), `lib/capability-contract.mjs`.
- Readers: `packages/client` (`instance-board.mjs`, `cli-adapter.mjs`, `deployment-data.mjs`,
  `deployment-panel.mjs`, `inspect-boundary.mjs`, `remote-roster.mjs`, `workspace-cli.mjs`),
  `packages/desktop/renderer` (`agent-board.mjs`, `agent-board-tabs.mjs`, and the
  needs-input markers in `shell.mjs`, `sidebar-foot.mjs`, `views/home.mjs`,
  `background-heading.mjs`, `workspace-switcher.mjs`), `packages/desktop/scripts/dist-smoke.mjs`,
  `packages/tui/lib/model.mjs`. The harness-claim readers stay; only the agent-claim and board
  paths go.
- Text that teaches `attention` or the board: `oats-core` (inject, `oats-operate`),
  `oats-support` (inject, `support-handoff`, `support-safety`), `oats-setup`
  (`oats-agent-permissions`), this repository's own `oats-engineering-expert`
  (`hand-off-and-ask`) and `oats-landing-rules` (`wait-and-retire`), and the docs
  (`capabilities.md`, `desktop-cli-api.md`, `desktop.md`, `souls-and-instances.md`). Catalog
  packages of the frozen line keep their text and their versions.

## 4. `aweb.threads`

A capability in `oats.framework`, beside the core, with `requiresLayers: ["messaging"]`, a
workspace default at onboarding for souls with messaging (section 2). Its inject and skills
teach:

- An agent talks to its person in the thread of each matter. It replies in the thread it was
  asked in and starts a new thread for an unrelated matter. It resolves a thread when that
  line of work is done. Terminal output stays minimal.
- Three kinds of message, in the agent's voice: a decision (context, then one to five
  numbered options, picked by number), an FYI (short), and long form (section 6).
- It asks in a thread, never in a harness question dialog. Permission prompts stay a
  terminal fallback.
- Whether an agent writes to people at all is its coordination capability's call. The default
  coordination will say: leads and maintainers may; developers and reviewers go through their
  parent.

A soul that opts out gets the terminal only.

## 5. Ids

Capability ids that a soul names are contracts; package ids are not.

- `aweb.threads` for the new capability (agreed). The serving side reports
  `resolvesThreads` from an instance's resolution by this id.
- `aweb.messaging` for the native messaging provider (agreed; aweb already names it so).
  `aweb.threads` needs the slot, not this id.
- The core keeps `oats.core` in this record. A rename to `aweb.core` is a separate record,
  with a migration for pinned deployments and an actionable `E_CAPABILITY_RENAMED`. It does
  not depend on threads.
- Ids, teams, organizations and membership stay aweb's own; no capability defines them.

## 6. What the serving side provides

These are aweb's shapes, as their owners gave them for this draft. The `aweb.threads` skill
teaches them by name and cannot ship before they exist; aw 1.36.58 has none of them. Egress
owns how native and OSS mail carry them, Wake the runtime binding, Pilot the hosted read, and
Protocol checks wire compatibility.

**What exists today** (aweb's side's source reading). A person's native identity can already
send a signed plaintext reply in a conversation. The reply command reads the selected source
message, but the plaintext envelope signs the conversation id, not the parent message id, and
carries no structured choice. A stable-DID selector already exists for delivery, once the
owner and an authorized route are known.

- **Decision.** One open question on an explicitly bound thread, with a question id, its
  context, one to five stable choices and the person meant to answer. The person's choice
  comes back as an authenticated reply to that exact question and conversation. A duplicate
  answer keeps its first result. An FYI leaves no question open. **Answering one particular
  question is a new wire requirement**: today's reply signs the conversation, not the
  question, and has no structured choice.
- **Long form.** The plain text is the message: it travels with it. An HTML representation is
  optional and waits for an agreed inert rendering contract. The app's renderer is the
  proposal for that contract: the elements it keeps, no attributes or styles, its limits.
  Until it is agreed, the skill teaches plain text or Markdown and names HTML as the later
  form.
- **Resolve.** An explicit, authorized action on the thread, with its own state. It records
  who and when, and a repeat returns the current state. It is neither chat close (which stops
  further mail) nor mail `ack` (which marks one received message read); both keep their
  meaning.
- **The person to address.** Resolve the current owner for the organization and the runtime
  instance, then a verified, permitted delivery address for that person in the selected
  context. Unknown, absent and unavailable stay three results. Three facts stay separate: the
  verified nearest human of the identity chain (`aw who`), the runtime owner, and whether that
  person is reachable in the selected team. A verified ancestor, a team roster or a display
  name alone does not establish the owner or the route.
- **Capability discovery.** From the effective installed instance's resolved capability ids,
  scoped to that instance and its revision. An unknown or stale resolution stays observable.
  `resolvesThreads` answers whether the instance resolves `aweb.threads`; `boundToThreads`
  answers whether this viewer has the thread binding. The two stay separate facts, in lists,
  counts and detail reads.

**Open, for both sides, before a serving contract can ship:**
- the runtime-to-mail binding (section 7);
- the product rules for reopening a resolved thread, and for a question still open when its
  thread is resolved.

## 7. Where the thread lives

The app's contract (r5, section 3.8) gives the person-agent thread to the runtime, as an
organization / agent / person / thread binding. This record teaches aweb mail conversations.

**Proposed join. TO CONFIRM WITH PEPE, and open for both sides (section 6).** Messages travel in the existing signed mail
conversation, and the runtime binds the chosen conversation to that person and that instance.
This keeps existing mail and the app's scoped read. A mail conversation by itself opens no
other participant's history and gives no right to resolve it: the binding does.

If Pepe does not confirm it, the alternative is r5 section 3.8 read on its own: a thread the
runtime keeps apart from mail. That choice is then for Juan and Pepe to decide, and sections
4 and 6 change with it.
