# The core carries the work briefings; threads are a capability

**Status:** proposal r7, 2026-12-07. Sections 1 and 2 are agreed by both sides (option A) and
being built. r7 records Pepe's side's three decisions of 7 December (sections 3, 6 and 7);
aweb's side's answer to each is owed. r6 added aweb's side's protocol review (sections 6 and
7). Nothing else here is built until both sides agree on its text.
aweb's side answered r2 (`0b0be350`): yes to the shapes, with conditions (r3), two source
findings (r4: the block sources keep their names; the wire facts of section 6), and their
framework review (r5: whether a home has a signal is a fact of its launch; the default seam;
the compatibility floors; discovery; the removed-verb convention). Items marked **ASK**,
**FOR PEPE AND JUAN** or **TO CONFIRM WITH PEPE** are not decided and must not be built on.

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
  reader treats a block without provenance as it does today. Provenance is added beside the
  block's existing `file`; the `file` and path fields keep their current meaning for older
  readers.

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
| old | new | Depends on the core's floor: composed by the old kernel's own copy (option A below), or refused with `E_CAPABILITY_INCOMPATIBLE` (option B). |
| new | old | Refused with `E_CORE_BRIEFING_MISSING` (above), naming the pin to set. |
| new | new | Composed from the core: the same text, order and source names as before; the two blocks carry the core's id as provenance. |
| new | either, core off | Spawns with no briefing; warning `no-work-briefing`. |

A running or stopped home is unchanged in every row: its `AGENTS.md` was composed at spawn.
`oats instance upgrade` recomposes with the new arrangement, and refuses in its plan in the
"new / old" row. The standalone default (`STANDALONE_DEFAULT_CAPABILITY`) resolves through
the catalog pin, which moves in the same release.

**The core's compatibility floor. ASK, back to aweb's side; not settled here.**

| Option | The "old kernel, new package" row | What it costs an existing deployment |
| --- | --- | --- |
| **A. Keep the core's existing floor** (`>=0.49.0`) | The old kernel ignores `workBriefing` at run time and composes its own copy: the same text, since the files move unchanged. | Nothing in the upgrade order: the package can move first, then the kernel. It rests on an older runtime ignoring an unknown manifest field, which needs a cross-version run to prove (none is claimed yet), and on the schema check below. |
| **B. Raise the core's floor to the new kernel** | Refused with `E_CAPABILITY_INCOMPATIBLE`, naming the range. | Neither order works alone: kernel first meets `E_CORE_BRIEFING_MISSING`, package first meets `E_CAPABILITY_INCOMPATIBLE`. The kernel and the framework pin must move in one step on every host. |

**Recommendation: A**, with one acceptance: a spawn on the last old kernel with the new
package composes the same `AGENTS.md` as with the old package. aweb's side's line is the same
(keep the existing core's floor if older kernels are to accept the new core). `aweb.threads`
takes the new kernel's floor in either option (section 2).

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

- **The default seam.** A workspace default of `aweb.threads` is omitted for a soul whose
  resolved messaging slot is empty, and preview, spawn and `doctor --soul` say so
  (`threads-default-omitted: <soul> has no messaging capability, so the workspace default
  aweb.threads is left out`). A soul that names `aweb.threads` itself with an empty slot is
  refused with `E_CAPABILITY_LAYER_MISSING`: an explicit choice is diagnosed, never dropped.
- **Acceptance:** the bundled setup expert (`oats-setup-expert`) inherits the workspace's
  messaging choice and still onboards a fresh workspace, which has no messaging yet.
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

- `oats instance attention` and `oats instance board set|unset|ask` are removed, by the
  kernel's existing convention for removed verbs: `E_UNKNOWN_COMMAND`, with `removed` and
  `replacement` in its details. The message: `unknown command "instance attention": removed
  in OATS <v>. With aweb.threads, ask your person in the thread of the matter. Without it, ask
  through your harness's question tool, where your launch has one.` No consumer is known that
  needs a distinct `E_REMOVED`. The `instance-board` feature leaves `oats version --json`'s
  `features`.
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
  where your instructions say (a thread, with `aweb.threads`); otherwise through your
  harness's question tool where your launch has one; never as plain text at the end of a
  turn, which gives no signal.

**The routes, and what a person sees on each.**

Whether a home has a signal is a fact of its launch, not of its harness's name. Whether an
existing home may lose its board is decided by that fact.

| Configuration (the actual launch) | How the agent asks | What the person sees | Signal |
| --- | --- | --- | --- |
| `aweb.threads` | A decision in the thread | The thread needs them, with its question | Yes, once section 6 exists. Accepted when a person answers a real question in the app and the agent acts on the answer |
| No threads; Claude Code launched with the applicable `oats.core` hooks | Claude's question tool | The hooks' question claim, on the terminal | Yes: a producer exists. Accepted when a person answers it in the terminal |
| No threads; pi whose launch includes a question tool and the bridge | That tool | The bridge's claim (`@awebai/oats-pi`, pi 0.84.4 and later) | Yes, on that launch only |
| No threads; the default pi launch | No tool: the bridge observes dialogs other extensions open, and supplies none | Nothing | **No** |
| No threads; Codex | No tool the kernel sees | Nothing | **No** |
| No threads; other Claude launch modes, provider-backed homes | Unknown | Unknown | **Needs evidence** before such a home loses its board |

**The no-threads, no-signal case. Pepe's side has answered (below); Juan's side's answer is
owed.** It is
larger than Codex alone: it includes the default pi launch, and possibly other Claude launch
modes and provider-backed homes until evidence says otherwise.

- **(a)** That configuration keeps the old path (`attention`) on its supported version until a
  usable replacement exists: the removal does not apply to it, or such a deployment stays on
  the last version with `attention`.
- **(b)** A migration check finds the gap before the upgrade (a soul with no `aweb.threads`
  on a harness with no question dialog the kernel sees) and refuses or warns, naming the soul
  and its two ways out: resolve `aweb.threads`, or stay on the earlier version.
- **aweb's side's view:** a diagnostic alone is not enough, because it leaves a person in that
  configuration with no way to answer. Under (b), the check would have to refuse, not only
  warn.
- **Pepe's side's position (7 December):** every agent can use aweb, so every agent can have
  threads. The way out for a launch with no signal is `aweb.threads`, not keeping
  `attention`. That is (b) in its refusing form: before the removal applies, a soul with no
  `aweb.threads` on a launch with no signal is refused, naming the soul and its way out
  (resolve `aweb.threads`, which needs the messaging slot). It meets aweb's side's condition
  above.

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

  **Protocol's design review of r5** (a recommendation; no structured exchange has run):
  carry a versioned question, and a versioned answer, inside the existing signed mail body,
  which existing clients can already verify and display. A structured answer names the exact
  signed question and conversation, the stable choice id and the answering person. The
  receiver checks that the question came from the bound agent, offered that choice, and
  addressed a person authorized to answer. Replaying an accepted answer returns its first
  result. **An ordinary reply, such as a typed "2", stays ordinary mail: it does not answer
  the question.** So in the app a visible reply alone cannot clear an open question. With
  encrypted mail the service sees routing and parent metadata but not the choice: recording
  "answered" there needs an explicitly authorized action by a party that can read the answer.
- **Long form: HTML now (Pepe's side, 7 December).** The skill teaches minimal HTML within
  the elements the app's renderer keeps: no attributes, no CSS, no script, links as absolute
  `http(s)` addresses, images only as their alt text.
  **How it is carried: long-form v1 framing, agreed by aweb's side's owners** (Egress r3
  `050e3561`, Protocol's design fit `82f19005`). The plain text, the optional per-message
  title and the counted HTML bytes all come from one verified, signed mail body: the plain
  text first, in the existing body string, then the framing with the title and the HTML,
  under the same author signature. The app's fields are views of that verified message:
  `bytes` is counted from the verified HTML in UTF-8, and the on-demand HTML read returns
  exactly that part. No separate HTML store, no length declared by the sender, no detached
  digest. In encrypted mail the view needs a reader that can decrypt and verify it; native
  mail a person holds today is plaintext. The first occurrence of the reserved marker family
  decides recognition; a reader never searches past a malformed or unknown first occurrence.
  The wire allows up to 60,000 UTF-8 bytes of plain text; the sender cuts it, on a grapheme
  boundary, within 20,000 UTF-16 units before signing, so a valid plain part of 20,001 units
  takes the reader's fallback.
  **The v1 grammar** (Egress, with Protocol's fit): `body = PLAIN LF LF MARKER LF HEADER LF
  HTML`. `MARKER` is one fixed line beginning `--- aweb long-form v1:`; `HEADER` is one line
  of canonical JSON with exactly `html_bytes` (the HTML's actual UTF-8 length, at most
  524,288), `title` (null, or 1 to 256 UTF-8 bytes on one line, with no control or
  bidirectional override characters), `type` (`"aweb.long-form"`) and `v` (1). `PLAIN` is
  non-empty, at most 60,000 UTF-8 bytes, and never holds the marker family's text (`--- aweb
  long-form v`); the first occurrence of that text decides recognition, and the HTML after
  the header is opaque to the end. An agent never writes the framing itself: a sending verb
  does (pending, with the other thread verbs); the skill teaches what the agent gives it.
  **Three reader outcomes:** a message that can't be verified or decrypted is unreadable; a
  verified body whose framing is malformed or unknown is ordinary text, with no "Open"; a
  recognized profile over the reader's rendering limit shows a labelled, bounded plain-text
  fallback.
  **The cost on released readers:** a released app, and an agent that receives the mail,
  show the whole string: the plain text, then the framing and the raw HTML. So the skill
  makes the plain text stand alone. A profile-aware reader shows the plain text by default,
  with a sign that HTML is there and explicit access to the original; the whole original is
  kept for verification and export. **FOR PEPE:** if he needs released clients to show plain
  text only, this design does not give it, and the carriage must be decided again.
  **Live HTML stays pending.** The 524,288-byte HTML target still has a release blocker. A
  released reader gets its complete requested window when it fits and an explicit error
  otherwise; a reader that opts in continues through byte-budgeted pages, and a row it can't
  read needs an explicit skip and leaves the count incomplete. The read contract and the
  transport evidence are pending.
  **The rendering contract** is still for both sides to agree. The proposal is the app's
  page `docs/long-form-rendering.md` at `8b012f1ace8611f6d3a4b60d5e2c49e3e3ae8014` (the
  renderer as built at `24cf48d8`); its sections 2, 3 and 6 are what the skill teaches a
  sender. Bundle Entry keeps its own review of that page; carriage and size are as above. Until both sides agree it, the `aweb.threads` change stays a draft.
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
  The local read exists: `oats inspect --home <home> --json`, `capabilities[].id`, from the
  modules recorded at spawn or upgrade. The hosted read needs its own producer and caller
  binding, and publishes no home path.
  `resolvesThreads` answers whether the instance resolves `aweb.threads`; `boundToThreads`
  answers whether this viewer has the thread binding. The two stay separate facts, in lists,
  counts and detail reads.

**Open, FOR PEPE AND JUAN, before a serving contract can ship:**
- who may assign or transfer an instance's owner (section 7);
- the inert rendering contract for long-form HTML, the HTML read contract and the transport
  evidence (above);
- for Pepe: whether released clients must show plain text only (above);
- who may answer a question, and who may resolve and reopen a thread;
- what happens when resolution meets an unanswered question, and when answers compete.

## 7. Where the thread lives

The app's contract (r5, section 3.8) gives the person-agent thread to the runtime, as an
organization / agent / person / thread binding. This record teaches aweb mail conversations.

**The join. Confirmed by Pepe's side (7 December); it stands for aweb's side (below).** A thread is aweb mail in an aweb thread, from the agent to
its person; any person can use aweb, so every agent can have threads. Messages travel in the
existing signed mail conversation, and the runtime binds the chosen conversation to that person and that instance.
This keeps existing mail and the app's scoped read. A mail conversation by itself opens no
other participant's history and gives no right to resolve it: the binding does.

**Protocol's design review:** the join is compatible if the runtime binds the exact
conversation to the organization, the instance revision, the agent and the current authorized
person. Resolution may then be runtime state scoped to that binding. A portable claim that a
participant resolved a thread would need that participant's own signed event.

**The join stands** (Protocol's conditional fit, returned to Pilot): signed mail, bound by the
runtime. **Open, FOR PEPE AND JUAN:** who may assign or transfer a particular instance's
owner. The agent's and the person's signatures show who offered and who accepted; the right to
make that assignment, how expiring grants are treated, and how long the proof of ownership is
kept are still to choose.

The rejected alternative, r5 section 3.8 read on its own: a thread the runtime keeps apart
from mail.
