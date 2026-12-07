# The core carries the work briefings; threads are a capability

**Status:** proposal r2, 2026-12-07. Nothing here is built until both sides approve it. Items
marked **ASK** need the answer of aweb's maintainers. r2 says what an agent without threads
does once `attention` is gone, orders the release so that section 3 never ships before the
thread verbs, and says what an older home's inspection shows.

**What it is.** Three changes to what deployments rely on, decided on the OATS side on
2026-12-06, and one new capability:

1. The kernel stops composing the instance-boundary and work-mode briefings. The core
   capability carries them, as an optional default that every organization gets at
   onboarding. A soul that turns the core off gets no briefing, by its own choice.
2. A capability can say that it needs a filled layer slot (`requiresLayers`).
3. The agent-set needs-you goes: `oats instance attention` and `oats instance board`. What
   needs a person is a thread that waits on them, or the harness's own prompt.
4. A new capability, `aweb.threads`, teaches an agent to work with its person through aweb
   mail threads. It needs the messaging slot.

This supersedes the rule that work-mode briefings are kernel-owned and not overridable
(2026-07-17), and point 3 of "Operating OATS is capability content" (2026-09-20): the kernel
no longer keeps any instruction text of its own.

## 1. The briefings move into the core

**Today.** `composeInstanceAgentsMd` (`lib/core.mjs`) appends two blocks after every
capability's inject: `kernel:instance-boundary` (`injects/instance-boundary.md`) and
`work-mode:<mode>` (`injects/work-<mode>.md`).

**Proposed.**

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
  block for the instance's mode. The order and the text of an instance with the core are
  the same as before.
- Block sources become `capability:<id>:instance-boundary` and
  `capability:<id>:work-mode:<mode>` (today `kernel:instance-boundary` and
  `work-mode:<mode>`), in the composed text's markers and in the `blocks` of
  `inspect --soul`'s `composedInstructions`. A home composed before keeps its recorded
  sources: `inspect --home` shows `kernel:instance-boundary` and `work-mode:<mode>` for it
  until it is respawned or upgraded. So a reader (the Desktop, the app) accepts both forms.

**Who may change them.** Any capability may declare `workBriefing`. A soul that wants other
briefings turns the core off and names its own capability.

**Refusals and warnings.**

| When | What the kernel answers |
| --- | --- |
| Two resolved capabilities declare `workBriefing` | `E_WORK_BRIEFING_CONFLICT: <a> and <b> both carry the work briefing; a soul composes one. Turn one off in <soul>'s soul.yaml.` Composed blocks are a set; two briefings would give one instance two sets of rules. |
| The core resolves at a version without `workBriefing` (a kernel upgraded before the framework pin) | `E_CORE_BRIEFING_MISSING: oats.core <v> (oats.framework <v>) carries no work briefing, and OATS <kernel> no longer composes one itself. Pin oats.framework <first version> or later in oats-workspace.yaml and run oats sync; or turn oats.core off for the souls that should run without one.` At spawn, preview, `inspect --soul`, `doctor --soul` and `instance upgrade --plan`. |
| No resolved capability declares `workBriefing` (the soul turned the core off) | Spawn goes ahead. Preview, spawn and `doctor --soul` warn `no-work-briefing: <soul> composes no instance-boundary or work-mode briefing`. |

**What an existing deployment sees.**

- A running or stopped home is unchanged: its `AGENTS.md` was composed at spawn.
- A deployment that upgrades the kernel and the framework pin together sees the same
  `AGENTS.md` text for every soul with the core; only the markers' source names change.
- A deployment that upgrades the kernel alone meets `E_CORE_BRIEFING_MISSING` at its next
  spawn, with the pin to set.
- An older kernel with the new framework package: it ignores the unknown field and
  composes its own copy, as today. No duplicate and no loss.
- `oats instance upgrade` recomposes with the new arrangement; with an old core it refuses
  in its plan, as above.
- The standalone default (`STANDALONE_DEFAULT_CAPABILITY`) resolves through the catalog
  pin, which moves in the same release.

**Release.** One release carries the kernel, `oats.framework` (the core's major version
rises: its manifest gains a field the kernel now depends on) and the catalog pin. The
`docs/` pages that own the rule (`capabilities.md` "What an instance receives",
`souls-and-instances.md` "Work modes", `desktop-cli-api.md`) change with it.

**Order across this record.** Sections 1 and 2 can ship first, alone. Section 3 ships with,
or after, the release in which an agent with `aweb.threads` can really ask in a thread (the
serving side's verbs of section 6). Before that, removing `attention` would leave such an
agent with no way to ask: its threads can't ask yet, and its skill tells it not to use the
harness's dialog.

## 2. A capability that needs a layer

`aweb.threads` is useless without messaging, and its text would tell an agent to use mail it
does not have. The manifest's `requires` names host commands and harness packages only.

**Proposed.** A new optional manifest field, `"requiresLayers": ["messaging"]` (values:
`knowledge`, `messaging`, `tasks`). Wherever a soul resolves, a capability whose required slot
is empty is refused: `E_CAPABILITY_LAYER_MISSING: aweb.threads needs a messaging
capability, and <soul> has messaging: none. Fill the messaging slot, or turn aweb.threads
off for <soul>.`

The rejected alternative: a required spawn hook in the capability that checks for
messaging. The hook environment does not name the other capabilities' layers, so it needs a
contract change too, and it fails later (at spawn, never at preview).

## 3. The agent-set needs-you goes

**Decided on the OATS side.** Needs-you has two sources only: a thread that waits on the
person, and the harness's own detection (a permission prompt, a question dialog), shown as a
terminal signal. An agent no longer sets it itself, with or without threads.

**Proposed.**

- `oats instance attention` and `oats instance board set|unset|ask` are removed: `E_REMOVED:
  oats instance attention was removed in OATS <v>. With aweb.threads, ask your person in the
  thread of the matter. Without it, ask through your harness's own question dialog: that
  dialog is what shows your person that you wait.` The `instance-board` feature leaves
  `oats version --json`'s `features`.
- **An agent without threads** asks through its harness's question dialog (Claude Code's
  question tool, pi's extension dialog), one of the two sources. A question written as plain
  text at the end of a turn gives no signal, so the core's text tells such an agent never to
  ask that way. **An agent with threads** asks in a thread and never through that dialog.
- `oats instance waiting set|clear` stays for the harness producers (oats.core's hooks, the pi
  bridge). `--producer agent` is refused, as it already is from outside the session.
- A claim an agent set before the upgrade stays until its session's next start, restart or
  stop clears it, as today. The board file is no longer read.
- The `attention` reason stays: a failed turn's claim uses it, and that comes from the harness.
- Text: the core's inject and `oats-operate` lose "set needs-input". They say: ask your person
  where your instructions say (a thread, with `aweb.threads`); otherwise ask through your
  harness's question dialog, never as plain text. The support and setup capabilities' mentions
  change with them.
- A harness with no question dialog (Codex reports none) leaves an agent without threads no
  signal; such a soul should resolve `aweb.threads`. This is stated, not solved here.

## 4. `aweb.threads`

A capability in `oats.framework`, beside the core, a workspace default at onboarding, with
`requiresLayers: ["messaging"]`. Its inject and skills teach:

- An agent talks to its person in aweb mail threads addressed to the person who owns it. It
  replies in the thread it was asked in and starts a new thread for an unrelated matter. It
  resolves a thread when that line of work is done. Terminal output stays minimal.
- Three kinds of message, in the agent's voice: a decision (context, then one to five numbered
  options, picked by number), an FYI (short), and long form (minimal HTML, with its plain text).
- It asks in a thread, never in a harness question dialog. Permission prompts stay a terminal
  fallback.
- Whether an agent writes to people at all is its coordination capability's call. The default
  coordination will say: leads and maintainers may; developers and reviewers go through their
  parent.

A soul that opts out gets the terminal only. The app draws threads only for an agent whose
resolution holds `aweb.threads`.

## 5. Ids

Capability ids that a soul names are contracts; package ids are not.

- **ASK:** `aweb.threads` for the new capability. The serving side sets `resolvesThreads`
  from an agent's resolution by this id, so it is the contract between the app and OATS.
- **ASK:** rename `oats.core` to `aweb.core` in the new line, as its own change after this one.
  A soul or a workspace default that names `oats.core` is then refused with
  `E_CAPABILITY_RENAMED: oats.core is now aweb.core; change it in <file>#<pointer>`. Until
  then the core keeps `oats.core`, and this proposal says "the core".
- **ASK:** the messaging capability's id in the new line (`aweb.messaging`?). `aweb.threads`
  needs the slot, not an id, so this does not block it.
- Ids, teams, organizations and membership stay aweb's own; no capability defines them.

## 6. What the serving side needs to provide

These are aweb's, not OATS contracts, but the `aweb.threads` skill teaches them by name and
cannot ship before they exist. aw 1.36.58 has none of them.

- **ASK:** an agent's verb to send a decision: its context and one to five options, which open
  the thread's question; the person's pick comes back as a reply.
- **ASK:** an agent's verb to send long form: the HTML and its plain text.
- **ASK:** an agent's verb to resolve a thread.
- **ASK:** how an agent finds the id of the person who owns it (`aw who` gives the nearest
  human of its chain today, without an address to write to).
- **ASK:** how the serving side learns an agent's resolution, to set `resolvesThreads`.

Until these exist, the threads pull request stays a draft.
