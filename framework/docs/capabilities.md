# Capability packages

A **capability** is OATS's reusable unit of behaviour. It can contribute
skills, instance instructions, requirements, namespaced commands, and declared
lifecycle hooks. A soul — not the capability — decides which souls receive it,
by naming it with where it comes from (`from:`; see [workspaces](workspaces.md)).

The [official catalog policy](official-catalog.md) defines the reviewed
package list and its acceptance criteria. Finding an official package does not
declare it or give it to any soul; declaring it in `packages:` is the
workspace's trust decision, and giving it to a soul is a separate choice.

A **core capability** fills one of the three positions a soul has: knowledge,
messaging or tasks, at most one of each per soul. The manifest's `layer` field
names which core capability it is. Other capabilities claim no `layer` and
compose additively.

## Mental model

A capability lives in one of two kinds of source:

1. a **member repo** of the workspace, at `capabilities/<name>/oats.json` —
   unversioned, always the member's latest state, trusted by membership;
2. a **package** (`oats-package/` in a repo, pinned by version in the
   workspace's `packages:` — the declaration is the trust — and locked to a
   commit and integrity; [packages.md](packages.md)).

A soul says `capabilities: { <name>: { from: here | <repo key> | package } }`
(or `off`); the workspace supplies defaults. At spawn every resolved
capability is **copied whole** into the instance (`<home>/.oats/modules/<name>/`,
its skills flat into `<home>/.agents/skills/<skill>/`), and the instance's `AGENTS.md` is
generated without changing the canonical soul. Nothing is installed or
activated at a deployment.

Trust is decided once, where the workspace declares the member or the
package. When the kernel later reports a capability as trusted, it has
checked only that what it is about to run is the copy made at spawn and where
that copy came from. It judges nothing about the code, and the copy is in the
home its agent can write, so the check is no defence against that agent
([trust-model.md](trust-model.md)).

## Manifest

A self-contained package has an `oats.json`:

```json
{
  "capability": "example.team-chat",
  "command": "team-chat",
  "version": "1.2.3",
  "compatibility": { "oats": ">=0.6.2" },
  "description": "Messaging through Team Chat.",
  "layer": "messaging",
  "requires": [
    { "command": "team-chat", "why": "send and receive messages" },
    {
      "harness": "pi",
      "package": "npm:team-chat-pi",
      "why": "real-time push events in pi sessions"
    }
  ],
  "skills": ["skills"],
  "inject": "injects/team-chat.md",
  "commands": { "auth": "bin/team-chat.mjs auth" },
  "environment": ["EXAMPLE_IDENTITY_HOME"],
  "hooks": {
    "spawn": "bin/team-chat-hook.mjs spawn",
    "retire": "bin/team-chat-hook.mjs retire"
  },
  "retirement": { "disposable": { "home": [".team-chat", ".team-chat-id-*"] } }
}
```

- `capability` is a namespaced ID. Duplicate IDs are errors. A capability that
  declares launch environment must use a lowercase dotted vendor prefix such
  as `aweb.identity`, because that prefix owns the corresponding `AWEB_*`
  namespace.
- `command` is an optional, unique CLI namespace. The example exposes
  `oats team-chat auth`. Inside an instance home it runs the home's copy of
  the capability. From a deployment directory (an **operator command**) it
  resolves as a spawn of a soul would: the soul named by `--soul <name>`, or,
  without `--soul`, the first soul of the deployment by name, not disabled
  there, whose resolution provides the namespace (souls whose resolution is
  refused are skipped). The chosen soul is named on stderr, so the command's
  stdout, its `--json` envelope included, is the provider's alone:
  `oats <namespace>: using the settings and teams of soul <member>/<soul>, …`.
  The command runs with that soul's resolution (its provider settings, its
  teams, its source and its name, in the variables below) and starts no
  instance of it. When no
  soul provides the namespace, the command is refused with `E_BAD_ARGS` (`no
  soul of this deployment provides the <namespace> namespace; pass --soul
  <name>`, with any skipped souls and their codes in `details.skipped`).
  `--soul` without a name is `E_BAD_ARGS`. With `--server <id>` the same
  command runs on that server's deployment ([servers.md](servers.md#run-there)).
- `compatibility.oats` is the kernel range the capability runs on. The kernel
  refuses to compose a capability whose range does not admit it
  (`E_CAPABILITY_INCOMPATIBLE`, naming capability, range and kernel) wherever a
  soul resolves (spawn, `spawn --preview`, `inspect
  --soul`, operator commands). `oats inspect` shows each module's
  `compatibility: { ok, range, kernel }`; a home whose spawned module no longer
  admits the running kernel reports a `capability-incompatible` problem.
- `layer` is optional; when present it names which core capability this is
  (`knowledge`, `messaging` or `tasks`). A soul has at most one capability per
  slot.
- `skills` entries can be skill directories or roots containing skills.
- `inject` is optional instance instruction Markdown.
- `workBriefing` is optional: the **work briefing**, the two blocks every
  composed `AGENTS.md` closes with. `boundary` names the instance-boundary
  file (which directory is the instance's home and which its work), and
  `modes` names one file for each work mode, every one of `attached`,
  `checkout`, `directory`, `workspace` and `worktree`:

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

  Each path is relative and inside the capability, as `inject` is, and the
  file must be in the capability's copy; a missing mode, an unknown key or
  mode, or a path outside the capability is a manifest error, with its JSON
  pointer (`/workBriefing/modes`, `/workBriefing/modes/<mode>`, …).
  `oats.core` declares it. A soul composes the briefing of the one resolved
  capability that declares it ([What an instance receives](#what-an-instance-receives)).
- `requiresLayers` is optional: the core layers (`knowledge`, `messaging`,
  `tasks`) the capability is useless without, as in `"requiresLayers":
  ["messaging"]`. A capability the **soul** names whose required slot is
  empty is refused with `E_CAPABILITY_LAYER_MISSING`
  (`<capability> needs a messaging capability, and <soul> has messaging:
  none. Fill the messaging slot, or turn <capability> off for <soul>.`)
  wherever the soul is composed or checked as a spawn would be (spawn,
  `spawn --preview`, `inspect --soul`, `doctor --soul`, `readiness --soul`,
  `instance upgrade`; `oats souls` shows it not spawnable, with that code); an
  existing home of the soul still starts and restarts with the modules it
  has. A **workspace default** whose required slot is empty is left out of that
  soul instead, and preview, spawn and `doctor --soul` say so with the
  warning `threads-default-omitted: <soul> has no messaging capability, so
  the workspace default <capability> is left out`. The resolved slot counts:
  a slot the soul or a default leaves `none` is empty, and a slot any
  capability fills satisfies the requirement. A soul that turns the
  capability `off` has nothing to check. A kernel before 0.71.0 does not
  enforce the field, so a manifest that declares it must also declare
  `compatibility.oats` that admits no earlier kernel (`">=0.71.0"`, or a
  prerelease of 0.71.0 such as `">=0.71.0-rc.1"`, which enforces it too):
  otherwise its manifest is refused at `/compatibility/oats` (or
  `/compatibility` when it has none), and an older kernel refuses the
  capability with `E_CAPABILITY_INCOMPATIBLE` instead of composing it
  unchecked.
- `requiresRepository: true` is optional: the capability keeps its files in
  the repository of the soul that has it, as a knowledge capability does. It
  counts only in an organization's directory (`aweb-org.yaml`): a soul from a
  repository has that one, and a soul from a package has the first that the
  file lists under `repositories:`. A **default** that declares it is left out
  of a soul that has none, and preview, spawn and `doctor --soul` say so with
  the warning `default-without-repository`; under aweb the person who starts
  the agent reads the sentence alone, and `aweb org check` says which defaults
  wait for a repository. A capability the **soul** names is not left out: it
  says itself what it lacks.
- `requiresApp` is optional: the ID of the app that the capability teaches an
  agent to use, as `aweb.tasks` does with `tasks`. It counts only in an
  organization's directory. A start reads which apps the agent's team has
  installed, and leaves out a **default** whose app is not among them, with
  the warning `default-without-app`. When the list cannot be read, the
  default stays, with the warning `default-app-unread` and the reason, so its
  text has to tell the agent to look for itself (`aweb plugin installed`). Preview, `inspect --soul` and `doctor --soul` read no apps:
  they keep the default and say `default-app-not-asked`. A capability the
  **soul** names is not left out. An existing instance keeps what it was
  spawned with.
- The hooks are `spawn`, `launch`, `retire`, `worktree` and `upgrade`
  ([The worktree event](#the-worktree-event),
  [The upgrade event](#the-upgrade-event)). A hook is a
  command string, or `{ command, required }`. `required: true` is valid **only
  on `spawn` and `worktree`**: a required spawn hook's failure fails the spawn
  and rolls it back,
  instead of producing an instance whose capability never configured itself —
  an aweb identity that could not be minted leaves an agent believing it can be
  woken by mail. A required `worktree` hook's failure fails the spawn the same
  way, or removes the tree `oats worktree add` made. `launch` and `retire` stay
  best-effort and only warn, so advisory work never becomes a spawn blocker.
  `upgrade` has its own adoption and failure protocol and cannot be required.
  `launch` and `retire` cannot be
  required: they run outside a spawn transaction, so there is no moment to
  enforce them. A `soul-scaffold` hook is tolerated and ignored.
- An **event this kernel does not run** (a newer kernel's) is accepted from
  0.49.0 on, so a capability that adopts a new event keeps composing on an
  older host. Declared as a command string, `{ command }` or
  `{ command, required: false }`, it is ignored and never runs, and the
  capability carries the warning `hook-event-unsupported`: `capability <id>
  declares hook "<event>", which this kernel does not run`. Declared
  `required: true`, it is refused (`declares unsupported hook`), because
  skipping a hook its author declared essential would fail open. The
  tolerance covers the event's name only: its declaration is checked as for a
  known event (a non-empty command, no unknown keys, a boolean `required`, a
  script inside the capability), and a malformed one is refused. It helps
  from 0.49.0 on only: a kernel before 0.49.0 refuses every unknown event, so
  a capability that must load there declares only the events it runs.
- The warning is `{code: "hook-event-unsupported", capability, path,
  message}`. It appears in `oats sync` and `oats workspace status`, `oats
  capabilities show`, `oats inspect`, `oats readiness` and `oats doctor` (in
  their `warnings`), and as its message in the `warnings` strings of `oats
  spawn --preview` and `oats spawn` (clipped to fit their receipt), in JSON and in text
  ([desktop-cli-api.md](desktop-cli-api.md#capability-warnings-hook-event-unsupported-oats-0490)).
  `path` names the manifest that was read, in one of two forms, never an
  absolute host path:

  | Read from | `path` | Commands |
  |---|---|---|
  | the workspace (a member's or a package's manifest) | `<repoKey>:<dir>/oats.json#/hooks/<event>`, or `package:<id>:<dir>/oats.json#/hooks/<event>`; `<dir>` relative to the repository | sync, workspace status, capabilities show, inspect and readiness `--soul`, doctor, spawn |
  | an instance home's module copy | `.oats/modules/<name>/oats.json#/hooks/<event>`, relative to the home | inspect and readiness `--home` |

  Doctor without `--soul` reads every member and locked package capability
  from this machine's cache only. What the cache cannot answer is reported as
  unchecked (`hook-events-unchecked` in its information), never as no warning.
- **A retire hook must be safe to run when its spawn hook did not finish, and
  when it has run before.** It runs after a spawn that was killed while the
  spawn hook ran (below), which may have registered everything, something or
  nothing, and then gets an empty `OATS_META`: the spawn hook never answered
  its receipt. It runs again on every retry of an incomplete cleanup. It
  reads what there is to undo from the home and from the service it
  registered with, and answers `meta: { retired: false, reason:
  "nothing-to-delete" }` when there is nothing: that is a complete cleanup.
  Every other explicit `retired: false` outcome is an incomplete cleanup.
- A capability declaring a **required** spawn hook should declare a `retire` hook
  too. Without one, OATS has no way to undo what the spawn hook did and no way to
  know whether it did anything, so a failure quarantines the home rather than
  rolling it back — the operator cleans up by hand and removes it with `--force`.
- A required hook must also be **able** to run: a package capability the lock
  does not pin is refused at resolution (`E_PACKAGE_MISSING`, remedy `oats
  sync`), and drifted content is `E_PACKAGE_INTEGRITY`, so a required hook
  never silently fails to configure an instance.
- When a required hook fails and its compensation cannot finish, the instance
  home is **retained**, not deleted — it holds the credentials and metadata a
  retry needs, and removing it would turn a transient cleanup failure into
  permanent external residue. It is marked `.oats-rollback-incomplete.json`, so
  `oats status` reports it as retained state rather than a live instance
  (`rollbackIncomplete`, the marker). A marker a spawn's own rollback wrote
  has `spawn`: `idempotencyKey`, the `--idempotency-key` the spawn was given
  or `null`, and `launchDispatched`, whether the spawn had sent a launch to
  tmux or a session provider, whatever came of it. A marker written
  otherwise (a retire that did not complete, a spawn killed while it ran)
  has no `spawn`, and says neither. And
  `oats retire <instance>` retries the cleanup — re-running the retire hooks and
  the worktree removal, verifying both, and verifying (never deleting) the
  branch: no retire deletes a branch, with one exception, a spawn killed while
  its `worktree` hooks ran (below). While the branch the failed spawn created
  is still there, the retry stays incomplete with the item `the branch the
  failed spawn created is left: OATS does not delete it. Inspect it and delete
  it with Git if it is not wanted, then retry`. The item names no branch: the
  CLI prints it on the next line, from the receipt's
  `retention.recordedBranch` when the worktree step ran, otherwise from the
  `branch` the retained home's `instance.json` records. While Git cannot show
  the branch gone (a damaged ref, a failed read), the retry stays incomplete
  with `git branch <b>: could not verify whether it still exists (…)`. A retry that still cannot
  finish keeps the home again, names what is outstanding, and exits nonzero.
- **A home whose retire hooks cannot run is refused before anything is stopped,
  run or removed, children included.** The same admission rule applies to
  `oats retire --plan`, the Desktop's Remove plan and every apply path.
  `E_UNIDENTIFIED_INSTANCE_HOME` names the cause, the recorded capabilities
  that may have left state, and the manual-cleanup remedy. No current
  deployment configuration can prove what an old home registered.
  A normal home needs its recorded `capabilityRuntime` and a context repository
  to run its hooks. The context is its recorded `repo`, or the repository Git
  identifies for its own worktree when the record names none. An explicit
  capability set with no retire hooks proves that none is owed. A captured home from before 0.26 cannot run its hooks:
  only an explicit empty captured `hookOrder`, with no capability metadata,
  hook intents, hook failures or lifecycle marked `*-cleanup-required`,
  proves that no capability's spawn hook ran. Missing
  information proves nothing.
- The **escape hatch is `oats retire <instance> --force`**. This includes
  homes spawned before `capabilityRuntime`, captured homes without proof of
  no spawn hooks, a home without a usable record or cleanup descriptor, and
  a home whose recorded retire hooks have no context repository. Inspect the
  home and clean up external identities and memberships with the provider's
  tooling first. Force can remove the home while leaving that state active;
  its output keeps the warnings about hooks that did not run and state that
  was not revoked. An unreadable `instance.json` still refuses even with
  force. A forced self-retirement carries the force choice into its deferred
  completion. A usable cleanup descriptor can drive the normal retry. Usable
  means it satisfies the versioned cleanup contract the rollback writes, checked
  to the depth the retry consumes it: `version`, a context `repo`, a recognised
  `work` mode (plus a `branch` for `worktree` — an unknown mode would skip the
  rollback-owned Git cleanup and call it done), a real non-empty capability set,
  and the record of what still owes cleanup — retire hooks by capability id, plus
  the rollback-owned Git steps (`worktree`, `branch`) where the mode has them. That
  record can never be empty: a quarantine exists because something is outstanding,
  and one claiming otherwise would give the retry nothing to prove. A marker failing any of
  that is no more retryable than a missing one, and is treated as missing so the
  escape hatch works. `--force` never skips work preservation, which runs
  before the retire hooks and refuses with `E_WORK_PRESERVATION_FAILED` when
  its recovery cannot be verified.
- A retry clears the quarantine only by **proving the outstanding work happened**:
  every retire hook the marker records as owing cleanup must have run and reported
  success, and every Git step it records must be re-run and verified. A retry that resolves no
  capabilities — a hand-edited descriptor, or config drift since the spawn — is an
  incomplete cleanup, not a clean one, and the home stays.
- **A spawn in progress** (0.49.0). A spawn writes the same marker before
  the first hook whose effects a retire would have to undo, so a parent
  killed from there on (SIGKILL, a container stop, a dropped connection)
  leaves a home `oats retire` can clean up:
  - before its first **spawn hook**, in every work mode, when a capability
    with a spawn hook also has a retire hook. Until the spawn writes its
    final `instance.json`, the home's record is a stub that names neither the
    repository nor the capabilities, and the marker is the only record of
    which retire hooks to run. Its `outstanding.hooks` holds the retire hooks
    of every capability with a spawn hook; once the spawn hooks have
    answered, the marker is written again with their receipt
    (`cleanup.capabilityMeta`, a retire hook's `OATS_META`). Its `cleanup`
    also holds the record's `workspace`, `teams` and `defaultTeam`, so the
    retire hooks get the team and workspace environment a retire of a whole
    home gives them;
  - before its first [`worktree` hook](#the-worktree-event), for a `work:
    worktree` spawn that fires them. Its `outstanding` holds the retire
    hooks of the capabilities whose spawn hooks ran, plus the Git steps
    `worktree` and `branch` (a `work: worktree` marker written before the
    spawn hooks holds those Git steps too).

  It adds an optional top-level `inProgress: { pid,
  processStart, startedAt, branch?, baseOid?, hookPgid?, hookStart? }`: the
  spawning process, identified by its pid and start time, the branch of the
  work and, for a `work: worktree` spawn, the commit the spawn created it at,
  and the process group of the worktree hook running. The spawn removes the marker
  once its final `instance.json` is written, before it takes the final
  baseline; a failure's compensation replaces it in one rename.
  Such a marker satisfies every rule above, so a reader that does not know
  `inProgress` reads it as a quarantine. While the spawning process is
  verifiably alive (its pid runs with the recorded start time):
  - `oats status` gives the home's row `spawnInProgress: true` and no
    `rollbackIncomplete`;
  - `oats retire` refuses with `E_LIFECYCLE_BUSY`, `--plan` and `--force` included;
  - `oats session start` refuses it as any quarantined home
    (`E_INSTANCE_RETIRING`).

  Whether the process exists is the operating system's answer (`kill -0`:
  "no such process" is gone, another user's process exists), the same on
  every host. Only then is its start time read: from `/proc`, or with `ps`
  where there is no `/proc`, as on macOS: the system `ps`, from
  `/usr/bin:/bin` whatever the caller's `PATH` holds, in a fixed `LC_ALL=C`,
  `TZ=UTC` environment. A spawning process that has exited or was killed and
  that its parent has not reaped (a zombie) is gone, although it still has
  its pid and its start: the row shows the quarantine and `oats retire`
  completes it. A start that cannot be read is never taken to mean the process is
  gone, nor shown as alive: `oats status` shows the quarantine
  (`rollbackIncomplete`, whose `inProgress` names the pid), and `oats retire`
  refuses with `E_LIFECYCLE_BUSY`, naming the recorded pid and start for a
  check by hand. Once that check shows the spawn is gone, `oats retire
  <instance> --force` retires the home and keeps the branch
  (`spawnCompensation.reason`, `forcedIncomplete`).

  Once that process is gone (killed with SIGKILL, or its rollback cut
  short), `oats retire` finishes the spawn's own compensation, in order:
  1. it ends the hook process group the spawn left, only when the group
     was recorded in this boot and process scope (`inProgress.hookScope`)
     and its leader runs with its recorded start time. A group recorded
     elsewhere, or with no scope, is not signalled and the retire refuses
     (see below). A group whose leader has exited is not signalled, and a
     warning names it;
  2. it runs the owed retire hooks;
  3. it removes the worktree and verifies the removal;
  4. only then, it deletes `inProgress.branch` with an atomic
     compare-and-delete at `inProgress.baseOid` (`git update-ref -d
     refs/heads/<b> <baseOid>`).

  This is the one exception to "no retire deletes a branch": a branch still
  at the commit it was created at holds no work. Retire does not delete it,
  and falls back to the "branch left" item above naming the branch (the home
  is retained), when its tip moved, when it is checked out in any worktree,
  or when its ref cannot be read. Every other quarantine keeps its branch.
  The retire result's `branchDeleted` means exactly "retire's own
  `--delete-branch`" (refused, so always `false`), not whether a branch was
  deleted. This step is reported in the additive `spawnCompensation`, the one
  place a retire's branch deletion is reported: `{ branch, branchDeleted:
  true }`, or `{ branch, branchDeleted: false, reason }`, present only when
  the step was reached.
- Because some cleanups can never succeed (a capability offering no way to undo its
  own setup, a permanently unreachable remote), **`--force` also overrides
  retention**: the home is removed, and everything still outstanding is printed as
  state the operator now owns. Nothing is ever permanently unremovable through OATS,
  and nothing is silently dropped. Without `--force` that state fails closed with
  `E_UNIDENTIFIED_INSTANCE_HOME` rather than deleting whatever credentials the
  directory still holds; `--force` removes it and leaves any external state for
  the operator to clean up by hand. One home is the exception for now: a home
  whose `instance.json` is there and cannot be read is refused by every
  retire, `--force` included, until the file is restored from a copy
  ([souls-and-instances.md](souls-and-instances.md#retire); awebai/oats#896).
  Home entries declared in
  `retirement.disposable.home` (below) go with the home: recovery holds no
  copy of them.
- `retirement.disposable` declares what retirement treats as the provider's
  own state rather than the instance's work. It is a map with two optional
  keys, `home` and `work`, each an array of strings.
  - `home`: provider-owned state that is not the instance's work, left in
    place until the home is removed, and not copied to recovery. The one
    exception is the preservation of a failed spawn in directory mode, which
    copies the whole home, declared entries included. Each entry
    names top-level entries of the instance home:
    - an exact hidden name, `^\.[A-Za-z0-9_][A-Za-z0-9._-]*$` (`.team-chat`);
    - or a prefix, `^\.[A-Za-z0-9_][A-Za-z0-9._-]*-\*$` (`.team-chat-id-*`),
      meaning every top-level entry whose name starts with the text before
      `*`.

    Refused:
    - anything that is not one hidden top-level name (`notes`, `.aw/keys`,
      `.a*`);
    - an exact name that is `.oats`, `.agents` or `.claude`, or that starts
      with `.oats-events`, `.oats-stop`, `.oats-restart`, `.oats-rollback`,
      `.oats-agents-md`, `.oats-start`, `.oats-attachments`, `.oats-color`,
      `.oats-background`, `.oats-pinned`, `.oats-related-work`, `.oats-same-work` (the
      file of the flag `.oats-related-work` replaced, still read while the new one is absent) or
      `.oats-board`: the top-level entries the kernel itself writes in an instance home;
    - a prefix that starts with `.oats-`.

    An exact name such as `.oats-aweb` is allowed: it is a provider's
    directory. Entries are matched by name, without following symlinks: a
    declared entry that is a symlink is left out and never followed.

    A matching entry is left out of the home fingerprint that retire compares
    with the spawn baseline, of the home copy and of that copy's
    verification, before and after the retire hooks. A change to declared
    entries alone is therefore not "changed instance-home bytes" and causes
    no copy. When a recovery is written, its receipt names what was left out
    in `workRecovery.notCopied` (names and owners only).

    The declaration is recorded at spawn, with its owner, in the home's
    retirement baseline, and retire reads it from there only: never from the
    module copy in the home, from the capability as it is today, or from
    `instance.json`. A running instance is unaffected until it is respawned,
    and a home spawned before its capability declared the entries gains no
    exclusion from a package update: its home is copied whole. A missing or
    invalid baseline means no exclusions either.

    Exclusion means "not copied" and nothing more. Nothing is removed early:
    the entries stay in the home until the home is removed, and retire hooks
    still see them. An incomplete cleanup, or a copy or verification that
    fails, keeps the home with them. A capability that declares nothing has
    its home state copied with the rest of the home.
  - `work`: relative roots under `work/` that the capability generates. In
    worktree mode the roots are kept out of the "untracked or ignored
    worktree bytes" class, so untracked or ignored bytes under them alone do
    not cause a recovery. They are still copied when a copy is made. Like
    `home`, the roots are recorded at spawn. The other work modes do not use
    them.

    A root is read the way spawn records it: a backslash reads as `/`, one
    leading `./` and one trailing `/` are dropped (`./build/` is `build`).
    What is left must be a relative path with no empty, `.` or `..` segment
    (`build`, `node_modules/.cache`). Refused: an empty string, an absolute
    path (`/x`, `\x`, or a Windows one such as `C:/x`, on every host),
    `../x`, `a/../b`, `a//b`, `a/./b`, `.`. Two entries of one manifest that
    overlap, the same root or one inside the other (`build` and `./build/`,
    `a` and `a/b`), are refused too.

    Spawn alone can see two more cases, and refuses the spawn with
    `E_CAPABILITY_BROKEN` and rolls it back: a declared root that is a
    symlink in the work (also one whose target is missing), and roots of
    different capabilities that overlap. `oats spawn --json` answers these
    with `E_CAPABILITY_BROKEN` and the same message (`E_SPAWN_FAILED`
    before 0.56.0).

  A malformed `retirement` is refused wherever the manifest is read: member
  discovery (`E_WORKSPACE_SCHEMA`), package manifests (`E_PACKAGE_MANIFEST`)
  and the kernel loader refuse the same manifest, with a JSON pointer:
  `/retirement` (no `disposable` map, or a key other than `disposable`,
  `home` and `work`), `/retirement/disposable/<scope>` (not an array of
  strings), `/retirement/disposable/home/<i>` (an entry outside the
  grammar) or `/retirement/disposable/work/<i>` (a root outside the grammar,
  or one that overlaps an earlier entry):

  ```text
  capability <id> manifest retirement.disposable.home entry "<value>" must name one hidden top-level home entry (".name", or ".prefix-*")
  capability <id> manifest retirement.disposable.home entry "<value>" covers a kernel-owned home entry
  capability <id> manifest retirement.disposable.work entry "<value>" must be a relative path under work/ with no empty, "." or ".." segment
  capability <id> manifest retirement.disposable.work entry "<value>" overlaps entry "<earlier>": the same root, or one inside the other
  ```

  This kernel reads the field. What retire does with the entries is in
  [souls-and-instances.md](souls-and-instances.md#retire).
- `requires` declares what must exist before the capability works. Two kinds:
  - a **host command** (`command`), satisfied by a binary on `PATH`;
  - a **harness package** (`harness` + `package`, optionally `marketplace`),
    satisfied by that harness's own package manager — `npm:@scope/name` for pi,
    `plugin@marketplace` for Claude Code. It is raised only for deployments that use the named
    harness — a Claude-only deployment is never asked to install a pi package —
    and is verified in the harness's package list, never on `PATH`. A version
    selector is allowed and ignored for identity, so `@latest` and a pinned
    version are one requirement.
  A harness package is **verified at spawn, never installed there**: installing
  would mutate the operator's harness configuration without asking, in the
  middle of a spawn. A missing, uninstalled or disabled package fails the spawn
  with direct package-manager guidance for the operator
  (`E_HARNESS_RESOURCE_MISSING`; a start, a restart and a launch plan's
  `harness-packages` check answer the same code, `E_HARNESS_PACKAGE` before
  0.56.0). The command uses the
  selected harness executable and resource directory, with Claude marketplace
  registration before plugin installation. Run it in the indicated context
  with the same launch environment; spawn and restart never install packages.
  The probe runs the executable the launch's lookup selected, with the
  `PATH`, `HOME` and harness folder the launch's
  pane will have, never the calling process's in their place, and the command
  starts with that folder's variable when the launch has one. Besides
  `E_HARNESS_RESOURCE_MISSING` for a missing package, the check raises
  `E_RUNTIME_ENDPOINT_UNKNOWN` when one of those names cannot be read from
  the pane, and probes nothing
  ([the checks read the pane](execution-targets.md#the-checks-read-the-pane)).
- OATS never installs a host requirement silently. A missing host command is
  the operator's to install; `oats doctor` reports it. Consent to install is
  separate from declaring the package.
- `environment` lists the exact launch variables the capability may set;
  spawn hook output must be a subset and use the capability vendor prefix.
  A listed variable is the capability's to decide: a launch it is part of
  never inherits one its hooks leave out
  ([a declared name is the provider's](#a-declared-name-is-the-providers)).
- `triggerSources` (optional) declares the capability's
  [trigger sources](#trigger-sources-triggersources). It is checked only
  where a source is used, never when the capability loads.
- `sessionProviders` (optional) declares the session backends the
  capability supplies beside the kernel's tmux
  ([session providers](#session-providers-sessionproviders)). It is checked
  only where a provider is used, never when the capability loads.
- Target names never appear in a package manifest.

`capability` is the only manifest identity field; it may also carry
`private: true` (a **repo-owned** capability: listed, but usable only by souls
of its own repo). The machine-readable contract is
[`capability-manifest.schema.json`](capability-manifest.schema.json).

## Who gets a capability

```yaml
# oats-workspace.yaml — shared defaults
defaults:
  capabilities:
    oats.core: { from: package }
    acme-house-style: { from: github.com/acme/agents }
  knowledge: { oats.okf: { from: package } }        # slot default: a layer capability
  messaging: none
  tasks: none

# souls/release-manager/soul.yaml — the soul's own choices
capabilities:
  acme-release-tooling: { from: here }
  acme-deploy: { from: package }
  acme-house-style: off
knowledge:
  harvest: off                                        # this soul's knowledge-slot payload
```

Composition order: `defaults.<slot>` ⊕ `defaults.capabilities` ⊕
`soul.capabilities` — later wins, `off` removes, a soul `<slot>: none` drops
the workspace's slot default. Teams compose nothing, so a soul's composition
is the same for every person and machine. A resolved capability whose manifest says `layer: X` fills slot X; two for one slot are
`E_SLOT_CONFLICT`. Provider settings start from the manifest's own declared
defaults (`settings.<key>.default`, the lowest layer), then take the workspace's
`messaging` payload for the messaging slot or its `tasks` payload for the tasks
slot, the soul's slot payload, `oats-local.yaml` `settings.<cap>`, and `oats spawn --provider`,
deep-merged in that order. There are no agent types, no `global`, no
per-deployment activation or exclusion maps.

### Teams in the provider environment

A soul's teams here (the workspace's shared teams, `defaultTeam` and `souls:`, and
the deployment's `oats-local.yaml` `teams` and `defaultTeam` where the workspace
allows them — see [workspaces.md](workspaces.md#teams)) travel **beside** a
provider's settings, never inside them, in the environment of every hook, home
command and provider check:

- `OATS_DEFAULT_TEAM` — the soul's default label; `OATS_DEFAULT_TEAM_ID` — its
  provider id; `OATS_DEFAULT_TEAM_FROM` — `soul` (the soul's `souls:` default in
  the workspace file), `deployment` (the local `defaultTeam`), `workspace` (the
  workspace's `defaultTeam`) or `spawn` (the team the start chose,
  `oats spawn --team`; `OATS_TEAMS` then holds that team only).
- No default configured: none of the three is set. An **unmapped** default (a
  shared team declared without an id): `OATS_DEFAULT_TEAM` and
  `OATS_DEFAULT_TEAM_FROM` are set and `OATS_DEFAULT_TEAM_ID` is not. What a
  provider does then is its own contract; a messaging provider typically
  refuses the spawn, naming the unmapped label, or saying no team is
  configured.
- `OATS_TEAMS` — JSON `[{label, team, default, from: "shared"|"local", via}]`:
  every mapped team the soul may be in here, the default included
  (`default: true`), default first, then by label; `via` says why
  (`default`, `workspace`, `local`). Eligible to join = the rows with
  `default: false`, and no other team: a provider refuses a join outside them.
  Unset when a home's teams are unknown (none recorded, and unreadable now).
- `OATS_TEAMS_SOURCE` — `live` (the workspace and `oats-local.yaml` read now, or
  a fresh resolution) or `recorded` (the spawn-time record). **A provider leaves
  a joined team only on a `live` list**: a recorded one lacks every change since
  the spawn.

The environment is their only channel: a check's stdin request stays the
released binding wire, which providers decode strictly. Joining a team other
than the default is the provider's explicit act (a spawn choice or a command at
any time); the kernel never joins anything.

For an existing home the teams are **live** where they are acted on: its launch
hook (`oats session start|restart`), its messaging module's commands and
`messaging:` operations (`oats operation run --home`), and `oats inspect
--home` read the workspace host and the deployment's `oats-local.yaml` as they
stand now — one repository read, never a discovery; `oats readiness --home`
takes them from the discovery it already runs. The home's modules and skills
stay as spawned. Every other capability command and operation gets the teams
the spawn recorded in `instance.json` (`teams`, `defaultTeam`), marked
`recorded`, at no remote cost; so does any read where the workspace cannot be
reached. A scheduled wake's session start uses the recorded teams, so its
launch hook leaves nothing; the next operator start or messaging command is
live.

## What an instance receives

Every spawned instance gets a **full copy** of each capability its soul
resolved to, under `<home>/.oats/modules/<capability>/` (manifest, `bin/`,
injects, skills), and those skills flat under `<home>/.agents/skills/<skill>/`
beside the soul's own, one level deep where harnesses discover them. Its generated `AGENTS.md` is the
soul's `AGENTS.md`, then each module's inject, then the **work briefing**, last:
the instance-boundary block, then the block of the instance's work mode, from the
copy of the one resolved capability that declares `workBriefing` (`oats.core`,
unless the soul turns it off and names its own). The kernel keeps no briefing
text of its own. The two blocks keep their sources, `kernel:instance-boundary`
and `work-mode:<mode>`, and a home spawned since 0.71.0 records the capability
that carried them beside each block's `file` (`"capability": "oats.core"`).
Two resolved capabilities that declare it are refused with
`E_WORK_BRIEFING_CONFLICT` (`<a> and <b> both carry the work briefing; a soul
composes one. Turn one off in <soul>'s soul.yaml.`). An `oats.core` that resolves
at a version without it (a kernel upgraded before its `oats.framework` pin) is
refused with `E_CORE_BRIEFING_MISSING`, which names the version to pin. Both
refusals, as `E_CAPABILITY_LAYER_MISSING`, are a new home's: they hold at
spawn, `spawn --preview`, `inspect --soul`, `doctor --soul`, `readiness --soul`
and `instance upgrade` (`--plan` too), and `oats souls` shows such a soul not
spawnable with the code; starting, restarting or reading an existing home never
meets them, since it keeps the modules and the `AGENTS.md` it was composed with. A soul that composes no briefing at all (the core off,
and no capability of its own carrying one) spawns, and preview, spawn and
`doctor --soul` warn `no-work-briefing: <soul> composes no instance-boundary or
work-mode briefing`. The injects take the order the soul and the workspace
give them: first the capabilities the soul lists, in its `capabilities:` order (a
soul entry that re-lists a workspace default sits at the soul's place), then the
workspace defaults the soul does not list, in the order the workspace's
`defaults:` lists them (slot defaults and `defaults.capabilities` entries as they
appear in the file). A standalone soul has no workspace defaults; the kernel's
own `oats.core` default, which it gets unless it names `oats.core`, comes after
the capabilities it lists, as any default does. A capability name made only of
digits (`"123"`) is the one exception to the listing order: it comes first in its
list, ahead of the names written before it, because the parsed list puts
integer-like keys first. A capability
with no inject adds nothing, and one the soul turns `off` or a slot `none` drops
is not composed. Only the instructions take this order: modules, skills and hooks
stay in name order, and reordering a soul's list is not a composition change (no
drift). `oats instance upgrade` keeps the order a home recorded and puts the
work briefing last. Two composed skills with one name fail the spawn
(`E_SKILL_DUPLICATE`). The harness then starts normally, with its own skill
discovery; the details are in [souls-and-instances.md](souls-and-instances.md).
Change a capability's inject or skills in its repository, then spawn a new
instance: the generated files are not a source.

See what a capability ships before any instance has it:

```bash
oats capabilities show oats.okf                          # inject path and size, each skill's files, problems
oats capabilities show oats.okf --file injects/okf.md    # one listed file's text
oats capabilities show nw-house-style --member github.com/nw/agents --json
```

`oats capabilities show <name>` reads one row of `oats capabilities` at that
row's commit (a package at its locked commit, after spawn's lock check): the
inject text exactly as committed, and each skill, enumerated as a spawn
enumerates it, with its description and files. `--file <path>` prints one
file the show lists (the inject or a skill file), and no other file of the
capability. Use `--member <repoKey>` or `--package <id>` when two rows share
the name. The JSON contract is in
[desktop-cli-api.md](desktop-cli-api.md#oats-capabilities-show).

Inspect a composition before it exists:

```bash
oats spawn release-manager --preview          # modules (from / commit / changedSince), teams + default, resolution revision
oats spawn release-manager --preview --json
```

## Distribution packages

A **package** is the versioned tier: a directory with an `oats-package.json`
that enumerates one or more capabilities (schema
[`oats-package.schema.json`](oats-package.schema.json)). It is pinned once in
the workspace's `packages:`, resolved to an exact commit + integrity by
`oats sync` into `oats-lock.json` (lockfileVersion 3); declaring it is the
workspace's decision to trust it. A soul names a package capability with
`from: package`. Everything about declaring, syncing, locking and publishing
packages is in [packages.md](packages.md). There is no installed
copy at a deployment and no `oats install`/`trust`/`update`/`remove`.

One package can carry capabilities meant for **different souls**. oats.okf
ships three:

- `oats.okf` fills every working soul's knowledge slot;
- `oats.okf-harvest` is composed only into its harvester soul, a stub
  since 6.0 that refuses every spawn (kept until 7.0);
- `oats.okf-maintenance` is composed only into its maintainer soul.

Each is its own manifest with its own skills, inject and commands. One pin
versions all three, together with the package's souls
([knowledge.md](knowledge.md#who-gets-which-okf-skills)). Split a package this
way when roles need different instructions: a soul composes only the
capability it names, so no role carries another's procedure.

## Member capabilities

A capability at `<member repo>/capabilities/<name>/oats.json` is discoverable
by every soul in the workspace (`oats capabilities` lists it with origin
`member <repo key> @ <commit>`) and is named with `from: <repo key>` — or
`from: here` by souls of the same repo. It is trusted by **membership**: the
repo's access control is the boundary and its latest default-branch state is
what is copied. `private: true` in the manifest makes it **repo-owned**: still
listed (`private: true`, marked "(repo-owned)"), but usable only from its own
repo (`E_CAPABILITY_PRIVATE` elsewhere). A member's `oats-package/` is **not** a member capability: it is
reported as `publishes` and consumed only as a package.

## Agents a capability needs

A capability declares no agents (a manifest `agents:` is refused with
`E_CAPABILITY_AGENTS_REMOVED`). Ship the agent as a soul: a **package soul**
beside the package's capabilities ([packages.md](packages.md#package-souls)),
such as oats.engineering's `code-reviewer` beside `oats.code-review`, or a **member soul** in a
member repository, using the capability `from: here`.

## Commands and hooks

Operational commands resolve only when their capability is one of the current
instance's modules (or the soul's resolved set). Workspace commands (`sync`,
`package`, `workspace status`, `capabilities`, `souls`, `doctor`) are always
available.

A manifest's `helperInjection` and a hook's `inputs` are tolerated and ignored.

Hooks receive:

- `OATS_EVENT`, `OATS_CAPABILITY`, `OATS_LAYER`, `OATS_LEVEL`;
- `OATS_INSTANCE`, `OATS_INSTANCE_HOME` (the home, absolute; `OATS_HOME` is a
  compatibility alias), `OATS_AGENT`, `OATS_SOUL`, `OATS_SOUL_ID`,
  `OATS_CONTEXT`, `OATS_WORKSPACE`, `OATS_ROOT`;
- `OATS_CLI_BIN` (the running kernel's `bin/oats.mjs`);
- `OATS_NODE_BIN` (the node to write into anything that outlives the hook:
  the node running the kernel, by a path that survives a Node upgrade,
  [below](#the-node-a-hook-writes-down));
- `OATS_SETTINGS`, `OATS_SETTINGS_ORIGINS`, `OATS_META`;
- the team and workspace variables of
  [Teams in the provider environment](#teams-in-the-provider-environment),
  plus `OATS_WORKSPACE_NAME`, `OATS_WORKSPACE_KEY` and `OATS_TEAM_SCOPE`
  (the deployment directory). `OATS_TEAM_NAME` is always empty;
- `OATS_SOUL_REPOSITORY`: in an organization's directory, the repository in
  which a capability keeps this soul's files: the soul's own, or for a soul
  from a package the first that `aweb-org.yaml` lists under `repositories:`.
  It is an address that `git clone` takes, in the transport that the file
  writes: `https://github.com/acme/souls.git` for `github.com/acme/souls`,
  an `ssh` address as it stands, an absolute path for a local repository.
  It never holds a password or a token, which `aweb-org.yaml` may not
  contain, nor a branch or a folder. It is the empty string everywhere
  else, and when there is no repository. An instance keeps the one it was
  spawned with.

A spawn hook also gets `OATS_TASK`, `OATS_REPO`, `OATS_BRANCH`, `OATS_WORK`,
`OATS_HARNESS`, `OATS_KIND` and, for a spawn a trigger started,
`OATS_TRIGGER_EVENT_FILE`. A launch hook also gets `OATS_HARNESS` and
`OATS_PREVIOUS_HARNESS`, and `OATS_LAUNCH_PREVIEW=1` when it runs for a
preview (only a preview-aware hook does, below); on a real run
`OATS_LAUNCH_PREVIEW` is not set. A spawn hook and a launch hook also get
`OATS_BACKEND` (feature `session-providers`): the session
backend the instance launches on, `tmux` or the name of a
[session provider](#session-providers-sessionproviders). A spawn that launches
nothing (`--no-launch`) sets it too: it is what a later start launches on. A
kernel without the feature sets none, which means tmux. A launch hook also
gets `OATS_PREVIOUS_BACKEND`: the backend the home was last launched on, as the
kernel recorded it outside the home (its session receipt), `tmux` or a session
provider's name. It is absent at a home's first launch, and it is never read
from the home's own record, which the home's agent can write. A capability
that keeps files of its own in a home for one backend (a session provider's
settings file) removes them only when this variable names that backend, and
removes nothing when it is absent. A worktree hook also gets the tree
variables of [The worktree event](#the-worktree-event).

A spawn or launch hook also gets `OATS_HARNESS_EXECUTABLE`, for every harness
on tmux and the same way in a preview (a session provider runs the harness
itself, so the variable is absent there): the absolute real path of the executable the
pane will run, found the way the pane finds it. It is reserved, so a launch
configuration's `env` or a trigger cannot set it, and an inherited value is
dropped. It doesn't reach the harness's pane, even from an existing server's
environment. Where that lookup has no answer the variable is absent, never
guessed: a bare harness name on a spawn with `--no-launch`, or before the pane's
`PATH` is known. A hook should read its absence as "unknown".

It holds the answer at the moment the hook runs. A bare name is looked up again
on the session the launch gets, because a hook, or another creator, can create
that session with a different `PATH`, and a symlink can move under any path.
When the program has changed, the launch runs the new one and says so: a warning
in the answer and a `launch-warning` event in the home, both naming the path the
hooks were given and the path it runs.

A spawn hook also gets `OATS_SPAWNER_HOME` (feature `spawn-attribution`): the
absolute home of the instance whose session ran the spawn, as the kernel
validated it and recorded it in `instance.json` `spawnedBy`
([Spawned by](desktop-cli-api.md#spawned-by)). The hook's own
`OATS_INSTANCE_HOME` is the new instance's, so this is how a provider learns
who spawned it. Unlike `spawnOrigin`, which is informational, it selects who
signs: a messaging capability that attributes identities issues the new one
from this spawner, and from the deployment's own agent when it is absent. It is set only for a spawn
hook, and only when there is a spawner. It is absent when a person spawned (a
shell, the Desktop, an automation), when the caller's session was found gone,
when the caller's home is another deployment's, and for a `--server` spawn
whose caller is not a live home on that host. A spawner whose session cannot
be read is kept. It is independent of `--relation` and of `parentInstance`.
It is reserved like `OATS_HARNESS_EXECUTABLE`: a launch configuration, a
trigger or a hook's `env` cannot set it, an inherited value is dropped from
every hook's environment, from the environment a launch or a tmux server
starts with and from a scheduled job's, and it never reaches the harness's
pane, even from an existing server's environment. The kernel reads the caller from its environment only, so a harness that
strips its session's environment reads as a person's spawn: that changes the
recorded parent, never the human.

A spawn hook also gets `OATS_FOR_THREAD`, for a spawn that is
[tied to a thread](desktop-cli-api.md#a-spawn-tied-to-a-thread) and for no
other: the tie as one line of JSON, exactly the `forThread` that the home's
`instance.json` will hold (`{conversationId, opensThread, title, doing, task}`).
That record is written after the spawn hooks, so a spawn hook reads the tie
here, and everything later reads the record. It is reserved, and an inherited
value is dropped from every hook's environment. An older kernel can list the
feature `thread-tie`, record a tie and still never set the variable, and no
feature tells the two apart: a hook reads its absence as "no tie known", never
as proof that the spawn has none.

Read the absence of `OATS_SPAWNER_HOME` as a person's spawn only when the kernel lists
`spawn-attribution` (`oats version --json` `features`): an older kernel never
sets it, so there absence says nothing. A provider gates the behaviour that
depends on it on that feature at run time, not with `compatibility.oats`,
which would refuse every capability of the package on an older host.

A messaging capability may record, in the served identity it records
(`identity` in its hook meta), an optional `attribution: {mode:
"human"|"none"|"unknown", human: {id, label}|null, parent: {id}|null}`. The
kernel never interprets its strings; it shows the human's `label` as
`attributedHuman` on status rows, read through the messaging slot under a
waiting claim's message rule ([Attributed human](desktop-cli-api.md#attributed-human)).
Absent means today's behaviour. `spawnedBy` and `attribution` report: no
kernel decision reads them.

A dispatched command (`oats <namespace> <command>`, from an instance home or
from the deployment directory) receives:

- `OATS_CAPABILITY`;
- `OATS_CLI_BIN`;
- `OATS_NODE_BIN`: the node to write into anything that outlives the command,
  as hooks get it;
- `OATS_SETTINGS`, `OATS_SETTINGS_ORIGINS`: the home's recorded payload, or
  the soul's merged payload from the deployment;
- the team and workspace variables, as hooks get them;
- `OATS_SOUL`: the home's recorded soul directory, or from the deployment the
  soul's source at the resolved commit (the copy a spawn left under the
  agents root, else a temporary copy removed when the command ends). It is a
  per-commit or temporary path, so a provider never keys durable state on it;
- `OATS_AGENT` and `OATS_SOUL_ID` (0.43.3), with the values that soul's
  hooks get: the soul's agents-root name (`<package>--<soul>` for a package
  soul, see [Package souls](packages.md#package-souls)) and its stable id
  (`<repoKey>#<soul>`, or `package:<id>#<soul>`; for a home, the id its
  spawn recorded). One soul gives the same values from its home, from the
  deployment (with `--soul` or as the default soul) and in its hooks. Key
  durable per-soul state on `OATS_SOUL_ID`. A provider that relies on them
  declares `compatibility.oats: ">=0.43.3"`: an earlier kernel sets
  neither, so a value a command sees there is the caller's.

An `OATS_SOUL`, `OATS_AGENT` or `OATS_SOUL_ID` in the caller's environment is
removed: it names another soul (a coordinator's, an outer command's). With
no soul, the variable is absent. The kernel sets no other hook variable
(`OATS_EVENT`, `OATS_LAYER`, `OATS_LEVEL`, `OATS_CONTEXT`, `OATS_WORKSPACE`,
`OATS_ROOT`, `OATS_META`, the spawn and launch extras). `OATS_INSTANCE`,
`OATS_INSTANCE_HOME` and `OATS_HOME` are neither set nor removed: inside an
instance session they are the session's.

`OATS_SETTINGS_ORIGINS` says where each leaf of
`OATS_SETTINGS` came from: a JSON object from a JSON pointer to `{ kind, at }`,
`kind` being `manifest-default`, `workspace`, `soul`, `host`, `spawn` or
`anchor` (the last layer that set it), e.g.
`{"/harvest":{"kind":"soul","at":"soul.yaml#/knowledge"}}`. A provider tells a
soul-set value from a host-set one there, and never reads `soul.yaml` for it;
a home with none recorded gives `{}`. A final JSON line may return `meta`,
`brief`, `warning`, or harness-specific `launch` arguments; a preview-aware
launch hook's preview answer may add `volatileEnv` (below). A retire hook's
`warning` is in the retire's `warnings` and, as a `retire-warning` event, in
the instance's workspace log, readable with `oats instance events` after the
home is gone ([Events](desktop-cli-api.md#events)). A required spawn hook that
fails may return `refusal`, a sentence for whoever spawns: when it is the one
failure, the spawn's error message is that sentence alone, followed by what
could not be undone, if anything. A retire hook whose cleanup did not finish
(`meta.retired: false`) may return one too, for whoever retires: when it is
all that is left, it is what the retire says. A **spawn or
launch hook** may also return an `env` object for the launched process;
returning `env` from a retire or [worktree](#the-worktree-event) hook is an
explicit contract error.

A **spawn or launch hook** may also answer `dialogClaims`: `"reported"` (this
session's dialogs become `permission` or `question` claims) or `"none"` (this
harness has no dialog an Enter can answer). Any other value is a warning and
reads as no answer. The kernel names no harness. It records
`instance.json.dialogClaims`, one entry per capability, for example
`{"oats.core":"reported"}`, and reads it as
[`wakeHold`](execution-targets.md#inspect-input-and-attach). Only real runs
count: a preview's answer is never recorded. Every capability whose hook really
ran at this spawn or start gets its entry replaced: an answer sets it, no answer
removes it, and a failed hook removes it, so a harness switch or a downgrade
leaves no `reported` behind. A capability whose hook didn't run keeps its entry,
and a start whose preparation fails changes nothing. An answer is about the
program its hook was handed: a launch that [runs another](#commands-and-hooks)
drops the answers of the hooks that ran, as if they had answered nothing. The
answer is no part of a launch contribution, so it may differ from the preview's.
Answer `reported` only when the claims will really fire, and `none` only if you
can vouch for every dialog the session can open, extensions included.

A **launch hook** runs at every start and restart of a home for each provider
recorded at spawn (under its recorded settings). Its `launch` arguments and
`env` replace that provider's previous contribution whole. Its `meta`, when
returned, replaces that provider's entry in `instance.json.capabilityMeta`
after the start succeeds — the same record the spawn hook wrote and the retire
hook later reads as `OATS_META` — so a provider that re-issues a credential at
start (a renewed session grant, for example) leaves the CURRENT one on record. A
launch hook that answers without `meta` keeps its previous entry; a start whose
preparation fails changes nothing. A hook that has nothing to change for this
home answers `{"unchanged": true}`, with no `launch` and no `env`: what its
provider contributed before stands. It may do so only where the kernel gave it
`OATS_LAUNCH_UNCHANGED=1`: an older kernel takes that answer for an empty one,
which removes the provider's contribution. Without the word, answer the whole
contribution again.

A launch hook's `brief` is not used. A home's `TASK.md` (which carries the
spawn hooks' briefs) and `AGENTS.md` are composed once, at spawn, and no start
rewrites them. A provider whose state changes at a start records it in `meta`.
`oats inspect --home <abs> --json` reads the served identity a provider
recorded there (the messaging provider's, when it has one) as `identity`. A
spawn brief that describes such state should say it is the state at spawn and
point to that command.

A launch hook may do idempotent provider registration on a real start (an
aweb home registering with the host wake broker, for example). How the
kernel runs it depends on whether its capability declares **preview
awareness**: `"launchPreview": true` at the top level of its manifest. The
kernel reads the declaration from the home's own module copy, so a home keeps
the behaviour of the module it was spawned with.

**A preview-aware hook** must change nothing under `OATS_LAUNCH_PREVIEW=1`,
and must return the same contribution (`launch` arguments and `env`) as for
a real start. It runs twice per start:

1. **As a preview, under `OATS_LAUNCH_PREVIEW=1`.** The start's preflight uses
   this contribution: trust, environment ownership, the harness-package
   probe and the rendered command. `oats launch-config preview` (which
   Desktop's start dialog uses) runs only this pass.
2. **For real, without the flag.** This pass runs only once preflight has
   passed, including the check that the home is not already running
   (`E_SESSION_RUNNING`), and before a restart stops the running harness. A
   permanent agent's restart stops it first: that hook ends the grant which
   the running session speaks by.

The real run's `meta` and warnings are what the start records. If its
contribution differs from its preview contribution, the start is refused
with `E_LAUNCH_PREPARATION` and nothing is stopped or started.

Some values only a real run can know, such as a credential minted at start.
A preview answer may list those names in `volatileEnv` (for example
`"volatileEnv": ["AWEB_IDENTITY_HOME"]`, beside `env`). For those names:

- The start takes the values from the real run, records them, and renders
  the launch command again with them.
- The comparison leaves those values out. Everything else must still be
  identical.

Each name must be one the same hook returned in `env`. Preflight sees only
the preview's value, so a volatile name must not affect how the harness
resolves its packages. The kernel refuses (`E_LAUNCH_PREPARATION`) a volatile
`CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `PI_CODING_AGENT_DIR`. It reads
`volatileEnv` only from a preview answer and never records it.

**A hook that does not declare preview awareness** runs once per start, for
real, during preflight, before the checks that use its contribution. A
refused start may therefore already have run it. `oats launch-config preview`
never runs it. The preview shows that capability's recorded contribution, and
its `capabilities` check says the hook was not run.

`launchPreview` is a top-level key so that a kernel older than 0.37 ignores
it and runs the hook once, as it always did. A key inside the hook's
declaration would make such a kernel refuse the whole package.

Hook environment values are strings, at most 8192 UTF-8 bytes, with no NUL or
newlines. Names use the portable environment grammar and must belong to an
unambiguous vendor namespace. Only a dotted capability ID participates: its
component before the first `.` must be lowercase alphanumeric. Thus `aweb.*`
may contribute only `AWEB_*`; `aweb@evil` and `aweb/evil` are not vendor forms
for this contract. Hyphenated vendors are also excluded because translating a
hyphen to `_` would let `aweb-evil.*` collide with names already inside
`aweb.*`'s `AWEB_*` namespace.

Hook environment values must not be secrets. A codex launch also passes them
to Codex as command-line arguments (`-c shell_environment_policy.set.<NAME>=…`,
so its tool commands see them), and any local user can read those. A secret
reaches a launch through a launch configuration's environment reference.

A manifest's `settings.<key>` may carry `hostOnly: true`. Such a
key is a fact about the machine — a custody directory, a state root — and the
resolver accepts it only from the deployment's own `oats-local.yaml`
`settings.<capability>` (in an organisation's directory, also from the one key
of `aweb-org.yaml` that is a capability's setting: `memory:`, for
[`aweb.memory`](session-reader.md)); a committed workspace or soul file or a
`--provider` flag carrying it is refused (`E_WORKSPACE_SCHEMA`, reason
`host-only-key`).
Declare it for any key whose value points at something a committed file must
never be able to choose.

<a id="host-only-settings"></a>
A host setting is recorded with `oats settings set <capability> <key>
<value>` (feature `settings-set`,
[desktop-cli-api.md](desktop-cli-api.md#oats-settings)), which writes
`settings.<capability>.<key>` in the deployment's `oats-local.yaml` with the
resolver's own checks, and `oats settings unset` removes it. It is an
operator's command: an agent's session is refused
(`E_SETTINGS_OPERATOR_ONLY`), as a guard against an agent changing a host
setting by accident, not as a security boundary. It never records a secret:
a credential-shaped key is refused, and belongs in the capability's own
setup command or the host's secret store.

The mirror is `committedOnly: true`: a key that must be the same for every
deployment of the workspace, such as which shared list a tasks provider uses.
The resolver accepts it only from committed, reviewed files, and refuses it in
the deployment's `oats-local.yaml` `settings.<capability>` and in a
`--provider` flag (`E_WORKSPACE_SCHEMA`, reason `committed-only-key`). It is a
refusal, not a warning, and the key's presence is enough, even with the
committed value. Where it may be set follows the capability's layer: for a
messaging or tasks capability, `oats-workspace.yaml` under `messaging:` or
`tasks:`, or a soul's slot payload; for a knowledge capability, a soul's
`knowledge:` payload; for a capability with no layer, only its manifest
default. The refusal names the key, where it was set (`details.layer` `host` or
`spawn`, `details.at`), where it may be set (`details.allowed`) and the fix. A
key marked both `hostOnly` and `committedOnly` could be set by nothing but its
default, so the resolver refuses the manifest (`E_PACKAGE_MANIFEST` for a
package capability, `E_CAPABILITY_MISSING` for a member one, `details.why`
`settings-flag-conflict`). The kernel does not validate manifests against the
schema, so a kernel without the feature `settings-committed-only` ignores the
flag and merges the key from any layer.

A hook may return only names in its manifest's exact `environment` declaration.
For package capabilities that declaration is part of the integrity-locked tree
the workspace declared; for member capabilities it is part of what membership
trusts. Undeclared output is fatal. This positive authority is the contract
boundary — adding a new launch variable requires a visible manifest change
(and, for a package, a new version, reviewed as a new pin).

`OATS_*`, `PI_AGENT_*`, kernel launch variables, and known shell/bootstrap/loader
names are also rejected as defense in depth. The denylist includes current Node,
JVM, .NET, Python, Perl, Ruby, Lua, PHP, ELF, and dyld surfaces, but is explicitly
not the authority boundary: harness bootstrap names are open-ended, so the
manifest declaration and trust review enforce what an artifact may contribute.
Two capabilities claiming the same name is an error even when their values
match.

Environment names are sorted before shell-quoted command construction, and a
contributed value deliberately overrides an ambient value of the same name.
Invalid or colliding contributions abort before `instance.json` and session
launch. OATS enters the same rollback transaction as a required spawn-hook
failure: declared retire compensation runs in reverse, worktree-mode Git state
is removed and verified, and the home is deleted only after cleanup completes.
A failed compensation, unverifiable topology removal, or reported spawn state
without a retire hook uses the standard retryable quarantine instead. Ordinary
advisory hook execution failure itself contributes no environment.

The environment prefix applies to the harness process (pi, Claude Code or
Codex). `--no-launch` validates command preparation but launches no harness.
The fallback shell after that process exits does not inherit command-scoped
assignments; `oats session start|restart` runs the launch hooks again. The
generated command is persisted; hooks must contribute locators, selectors, or broker endpoints—not
bearer tokens or private key material. An instance-lifetime local principal may
be selected by a home locator. A replaceable execution serving a durable global
identity must instead use a custody/action broker or equivalent narrow adapter;
this mechanism must never copy or expose that global identity's root keys to the
worker process. Session-scoped execution credentials need a separate lifecycle
and must not be encoded into this persisted spawn command.

Spawn order is by capability name; retirement reverses successful
spawn order. Hooks run from the instance's own copy
(`<home>/.oats/modules/<cap>/`). The one exception is made by the installed
aweb for its own messaging: it runs its own hook for a permanent agent's launch
and retire, and for the retire of any home that a retire before it, or a failed
start, left with a cleanup that is not done.

A retire hook must be safe to run again, and safe to run beside itself. A
retire whose process is killed while one of its retire hooks runs leaves that
hook running. A later retire takes the home's claim over, does not run again
the hooks the claim records as finished
([one retire at a time](desktop-cli-api.md#retire-hooks-in-claim)), and runs
the unfinished one again, possibly while the first run of it is still going.

### A declared name is the provider's

A variable a capability declares in `environment` is the capability's to
decide, for every launch the capability is part of, from 0.56.0. A launch
starts with exactly what its capabilities' hooks return for those names:

- **Returned:** the launch has the hook's value, as before.
- **Left out** (the hook answered without it, the hook failed, or the
  capability has no hook that ran for this launch): the launch has **no**
  such variable. It is removed from the harness's environment, never
  inherited from the pane's ambient environment: the tmux server's global
  one, the session's, the login shell that started the server, or the
  Desktop's. Before 0.56.0 such a name kept whatever value the pane held, so
  one instance's value (`AWEB_DELIVERY=session`, say) could reach another
  instance launched in the same session or on the same server.
- **Set by the launch configuration's `env`:** the configuration's value,
  as before. It is the operator's explicit setting on the launch's own
  command, not an ambient value. (A configuration still cannot override a
  name a capability's hook returns: `E_LAUNCH_ENV_CONFLICT`.)

The capabilities a launch is checked against are the ones its hooks run
against: for a spawn, the soul's composed capabilities, with their spawn hooks'
answers; for a start or restart, the providers the spawn captured, with the
recorded contributions and the answers of the launch hooks that run again
then. A name two capabilities declare is removed unless one of them returns
it. Each window gets this on its own command: OATS unsets the removed names
in the window's command (as it does `COLORFGBG`), before the launch's own
assignments, for a spawn, a start, a start in place and a restart. The
persisted launch command (`instance.json` `command`) does not change. The
shell a pane falls back to when the harness exits is started by that command,
so it has none of them either.

A removed name that selects a harness's configuration folder (a capability
may declare `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `PI_CODING_AGENT_DIR` under a
namespace it names) reads as not set in the checks of that launch: the
package probe, folder trust and readiness then read the default folder under
`HOME`, as the harness will. A spawn's first package check runs before its
hooks and cannot know it yet; its check on the session it gets does
([one limit](execution-targets.md#the-checks-read-the-pane)).

A launch whose capabilities do not declare a name is unchanged: an ambient
value of that name still reaches it. The tmux server's and the session's
environment are not changed either (see
[the environment of the server and its panes](execution-targets.md#the-environment-of-the-server-and-its-panes)).
**A limit for Codex:** the removed names are not set for Codex's tool
commands (`shell_environment_policy.set`), but a Codex app-server that runs
outside the launch (a shared daemon another process started) has that
process's environment, which OATS does not reach.

### The node a hook writes down

A hook or a command that writes a `node` path into something that outlives it
(a harness's settings file, a unit, a script) writes `OATS_NODE_BIN`, never
its own `process.execPath`: on Homebrew that is the versioned keg
(`…/Cellar/node/<version>/bin/node`), which the next `brew upgrade node`
removes, and what was written then fails where nobody sees it. To run
something at once, `process.execPath` is still right.

`OATS_NODE_BIN` is the node running the kernel, and the kernel starts its
Node children with it: a hook (stored as `node '<script>' …`, its leading
`node` taken to be this node when it runs, never the first `node` on `PATH`),
an operation and a dispatched package command. To run `OATS_CLI_BIN`, run it
with `OATS_NODE_BIN`; the file's mode bit is kept, but run through its
shebang it starts the first `node` on `PATH`. The kernel computes the path
once per process:

- when the native pair's launcher started the kernel, it is that node's own
  path as the launcher ran it (`process.execPath`), with no warning: the
  native side proves that file at every start;
- when the kernel's environment holds an `OATS_NODE_BIN` that is the very path
  running it (a kernel a hook started from such a parent), that path is kept,
  with no warning: it cannot name any file but the one already running;
- otherwise by the one rule it also uses for
  [the host timer's unit](schedules.md#the-host-timers-unit):

1. the keg's `<prefix>/opt/<formula>/bin/node`, when that is the node running
   the kernel;
2. else the first `node` on the kernel's own `PATH` that is that same file.
   Entries inside an instance home and inside a versioned keg are not looked
   at;
3. else the node's own path, as it is.

The second case answers only a `node` that is the same file as the one
running the kernel. A version manager's shim is another program, so it is
never the answer: which node a shim runs depends on the directory it is run
from. With mise the answer is the version's own install, which lasts until
that version is removed (measured: mise's shim puts that directory on the
`PATH` of what it starts). Other version managers were not measured.

In the third case a spawn and a start each carry one warning, for every
harness, that the node path is not stable; a preview carries none. The hook
itself cannot report it.

A package that also runs under a kernel older than the variable falls back to
`process.execPath` when `OATS_NODE_BIN` is absent or not an absolute path.

A path written down outlives the start that computed it. oats.core writes
`OATS_NODE_BIN` into a home's Claude Code hooks at spawn and at every launch,
so a changed node (a Node upgrade, another framework node) is taken up at the
instance's next start. Until then a running session's Claude Code hooks name
the earlier path, and if that node is gone they fail. The session itself goes
on, but those hooks are the ones that write its waiting marker and the dialog
claims a scheduled wake holds on. While they fail no claim is written, so a
wake's Enter can answer a dialog open in that session, and `oats session
inspect` still reports `wakeHold: "on-claims"`: that answer comes from the
home's record, written when the session started, not from the hooks running
now. After a node changes, restart each running Claude Code session before you
trust a wake to it. No command today shows which homes' hooks name a node that
no longer exists. Hook commands the kernel keeps in a home's record name no
node, so they never go stale.

### The upgrade event

`OATS_EVENT=upgrade` lets a staged destination package module adopt the state
of a stopped instance, for `oats instance upgrade` and `--undo`. It runs from
the staged new copy (in a home on a session provider: from the kernel's own
copy of the new module, see
[What the kernel trusts in a provider home](#what-the-kernel-trusts-in-a-provider-home)),
with the usual lifecycle environment plus:

- `OATS_UPGRADE_PHASE`: `plan` or `apply`;
- `OATS_UPGRADE_DIRECTION`: `forward`, or `undo` for `--undo`. On an undo,
  `OATS_UPGRADE_TO` names the copy the undo goes back to;
- `OATS_META`: the old recorded `capabilityMeta[capability]`;
- `OATS_UPGRADE_FROM`: JSON containing the recorded `from`, `commit` and
  `digest`;
- `OATS_UPGRADE_TO`: JSON containing the locked destination entry;
- `OATS_UPGRADE_MODULE_DIR`: the module's final `<home>/.oats/modules/<cap>`
  directory. Register host artifacts against this path, never the staging path,
  which is removed after the move. In a home on a session provider, in the
  `apply` phase, it is the kernel's copy of the module, which is where the
  module's code runs from then on (in `plan`, where nothing is registered,
  it is the home's path).

`OATS_SETTINGS` and `OATS_SETTINGS_ORIGINS` hold the module's settings as the
home records them after the move. They differ from the home's current record
only where the move changes them. A `--members` upgrade in an organisation
directory names the running build's aweb client for `aweb.messaging`
([Upgrading](upgrading.md#moving-existing-homes-to-locked-package-versions)).
An undo names the settings of the record it goes back to. A moving entry of
the plan names each changed setting in `settings`, as `{from, to}`.

In `plan`, the hook is read-only. It prints `{"adopt":true}`, or
`{"adopt":false,"reason":"…","remedy":"…"}`. A module with recorded
capability metadata, or whose recorded old or destination manifest declares
`spawn` or `launch`, must declare this
hook; otherwise the plan refuses it and names respawn as the remedy. A module
with neither state nor those hooks can move without an upgrade hook.

A `plan` answer may add `"live":true`: the module's files may be replaced while
the agent's program runs, with no `apply`. Say it only when nothing that the
program loaded at its start, and nothing outside the home, belongs to the
version. Without it, a move of the module waits for a restart
([New rules while an agent runs](upgrading.md#new-rules-while-an-agent-runs)).
`aweb.memory` says it.

In `apply`, the hook may change provider state inside the home and its own
host registrations. On success it prints `{meta, warning?, env?}` and exits
zero; the kernel records `meta` as the module's new capability metadata. Apply
must be idempotent. A non-zero exit must leave no effects of its own, using
atomicity or compensation. The kernel treats that result as a hook reporting
failure; rollback restores composed home bytes only, and provider host effects
remain the provider's responsibility. The refusal error retains a bounded
provider `warning`, or stderr when no warning was reported.

`env` is optional and additive: an object of strings that sets values of the
home's launch environment. It may set only names that the module's own
recorded launch contribution already holds, which are the names its spawn hook
answered. The kernel refuses any other name, a value that is not a string, and
a value that holds a NUL. The error names the module and each refused name.
A refused `env` is the hook's refusal, as a non-zero exit is: the kernel takes
nothing of the answer, and the move rolls back whole when no hook succeeded
before it (`E_UPGRADE_REFUSED`, with `rolledBack: true`), so the home is as
before. A hook therefore decides its `env` before any effect of its own. A
hook that answers no `env` changes no launch environment, as before.
`aweb.messaging` answers `AWEB_STANDING_CLIENT` with it
([aweb.messaging](aweb-messaging.md#upgrade)).
On an undo the kernel restores the launch environment of the record it goes
back to, as data, and an `env` answer changes nothing.

A moving module's launch contribution follows its destination copy. A module
with a launch hook gets its contribution again at the next start. A module
with a spawn hook and no launch hook keeps the launch environment that its
spawn hook contributed, as recorded, on the move and on its undo: no start
runs a spawn hook again, so the launch reads it from that record. Only a
launch hook's contribution goes when the module no longer declares a launch
hook.

Before commit, a failed upgrade rolls back only if no hook succeeded and no
hook outcome is uncertain. A hook's non-zero result must be observed and
recorded in that invocation to establish that it reported failure. A killed
or interrupted hook has an uncertain outcome, even if no success was recorded;
the receipt preserves that uncertainty before retrying it. Once a hook succeeds
or becomes uncertain, the act only finishes forward. Retry may run the same
idempotent hook again; a later refusal does not permit restoring old modules.
Its `partial` receipt names the same idempotency key to retry pending work,
or respawn if it cannot finish. Start refuses a partial upgrade. See
[the operator workflow](upgrading.md#moving-existing-homes-to-locked-package-versions).
After swap and baseline commit the receipt, the kernel publishes the success
event and cleans staging. A failure after commit is retried without hooks or
copies; start is allowed with a warning naming that retry.
Undo uses the hook of the version being restored, so it requires that version
to support adoption too. One case is different: on an undo to a copy with no
upgrade hook, the hook of the copy that it leaves runs. It answers both phases,
with `OATS_UPGRADE_DIRECTION=undo` and the settings of the record it goes back
to. It adopts only by saying that it handles an undo, `{"adopt":true,
"undo":true}`: any other answer refuses, and the undo refuses whole. That copy
runs from the home's `<home>/.oats/modules/<cap>`, and it must be the bytes the
home's record names (else `E_UPGRADE_INTEGRITY`, and nothing is undone). A home
on a session provider keeps the rule above. An undo moves the settings, the
launch environment and the module's copy back together, in one swap, or none
of them. The event must never declare `required: true`.

The contract changes, in short. First: an upgrade hook gets the settings after
the move and the direction, its apply may answer `env` for its own launch
names, and a spawn hook's launch contribution survives a move. Second: on an
undo to a copy with no upgrade hook, the hook of the copy that it leaves runs.

### The spawn receipt

A spawn hook that makes something outside the home before it answers (a
registration, an issued credential) can leave it with no record if the
kernel dies first: its last line is never read, and the retire hook is
handed nothing to undo. A capability whose manifest declares
`"spawnReceipt": true` (beside `hooks`, never inside it; it needs a spawn
hook) publishes its receipt while its spawn hook runs instead (feature
`hook-receipt`). It sets its `compatibility.oats` floor to the first kernel
that lists that feature, so an older kernel refuses it with
`E_CAPABILITY_INCOMPATIBLE` before any hook. Only the spawn hook changes; its
other hooks, and every other capability's, run as above.

- **How it runs.** The hook runs, cwd the home, in a process group of its own,
  within its own time limit (240 s). It is handed **fd 3**,
  on which it writes frames, and **fd 4**, on which it reads the kernel's
  acks. A legacy hook has neither. Nothing in the environment, the marker or
  the record grants a write.
- **A frame** is one line, `{"seq": n, "receipt": {…}}`, at most 16 KiB
  without its newline: `receipt` a JSON object, `seq` from 1 up by one. For
  each frame the kernel replaces the capability's meta whole with `receipt`,
  writes it into the home's marker (`.oats-rollback-incomplete.json`)
  durably, and only then writes `{"seq": n}` on fd 4. **Durably**: the
  marker's private file is fsynced, renamed over the marker, and the home's
  directory fsynced, through Node's `fsyncSync` (on Linux `fsync(2)`; on
  macOS libuv tries `F_FULLFSYNC`, then `F_BARRIERFSYNC`, an ordering barrier
  that is no flush to media, then `fsync`, so there a fallback promises less
  against a host crash). Before its first ack a capability has no receipt:
  its retire hook is handed `OATS_META` `{}`.
- **Durability follows the data.** The capability's row carries
  `spawnReceipt: true` in the record's `capabilityRuntime` and in the
  marker's rows, so a home **bears a spawn receipt** when its rows name such
  a capability. For that home, every write of its marker and of its record
  (`instance.json`) is durable, decided by its writers from what they
  write: the marker's writes while the hook runs and after it, the
  worktree hooks' markers, every quarantine and its directory fallback, a
  quarantine's retry, and every later write of the record. That includes
  `oats instance upgrade` and its undo: the upgrade's rows carry the same
  member, and its swap never leaves the home without a whole record. The
  original is synced, and its backup is a copy whose bytes and directories,
  up to the home's `.oats`, are synced before the row counts it backed (a
  retry that finds the copy already made syncs them again). The original
  stays in place until the replacement, itself
  synced, is renamed over it, and then the home's directory is synced; a
  retry counts the record in place only once it has synced that directory.
  A swap that fails puts the original back the same way, from a synced copy
  of its backup. The backup is the witness: it goes only once the home's
  directory is synced, and a restore that cannot be made durable keeps it,
  with the upgrade's staging and receipt, and says so. A retry of that
  upgrade is never resumed forward: it rolls the move back, which makes the
  restore durable or keeps the staging and says so again. At the spawn's
  commit point the record is written durably, then the marker is removed,
  then the home's directory is synced: a witness goes only once its
  replacement is durable. A kill between the two leaves both, holding the
  same receipt; retire reads the record, a complete spawn record. Before any
  hook, the directories the spawn made for the home are synced once, up to
  the first one that already existed. A file that carries a receipt is never
  written in place: a quarantine's retry is renamed over it (for every
  home), and a retire's lineage repair, when the record of a child that bears
  a receipt cannot be written atomically, leaves it as it was and warns
  rather than write it in place. Nothing else becomes durable: not the
  materialised files, not the event log. Every other home is written as
  before, with no sync. What survives a crash of the host is a property of
  these calls, not a tested one: the tests kill processes and inject failed
  syncs.
- **Refused.** A frame that is not that object, repeats or skips a `seq`, or is
  over length is never written and never acknowledged; so is any frame whose
  write fails. The spawn fails with `E_REQUIRED_HOOK_FAILED`, the hook a
  required failure with `contract: "receipt"`, its group ended, and the
  failure names the frame's sha256, or which sync failed. A failed file sync
  leaves the marker as it was. A failed directory sync leaves the frame in
  the marker, unacknowledged: the kernel neither retries the sync nor renames
  back, and the marker may hold that frame or the one before it.
- **The hook's end is its group's end.** At the time limit, and when a
  process of its group is still there once the hook has exited, the group
  is ended and that too is a required receipt failure. A process that leaves
  the group (`setsid`) is outside what the kernel can see: the contract
  forbids it. A group that is still there after SIGTERM and SIGKILL is never
  taken as stopped: the spawn fails as required and undoes nothing. It runs
  no retire hook, removes nothing, and leaves the home with the group's
  record and the receipt in its marker, naming the group to end by hand.
- **The last line** is taken as any spawn hook's (`env`, `brief`, `warning`,
  `launch`, `dialogClaims`), except `meta`: left out, the receipt the marker
  holds stands; the same JSON value (in any key order) changes nothing; any
  other is a required receipt failure, and the receipt the marker holds is
  kept. A hook that fails as it declared is a failed hook as before, its
  retire hook handed the receipt the marker holds.
- **What the kernel holds, and what the publisher does.** The kernel holds
  that the marker shows a whole receipt: the last frame it acknowledged, or
  the one frame after it whose write it began. That frame-at-a-time
  invariant is the kernel's, and holds whatever the publisher does. The
  publisher's own guarantee is to stop and wait: it sends frame n only once
  it has read the ack for frame n-1, and starts nothing between a frame and
  its ack. One process publishes for the whole run, and every other child
  closes fd 3 and fd 4. The kernel cannot tell a frame sent early, or two
  writers taking turns, from a correct stream. An effect starts only after
  the ack of the frame that records it as `intended`; EOF or an error on
  fd 3 or fd 4 means the kernel is gone, and nothing more is started.
- **Recovery.** A spawn killed while the hook runs leaves the marker with the
  hook's group (`inProgress`: `hookPgid`, `hookStart` and `hookScope`, the
  boot and, on Linux, the PID namespace it ran in). `oats retire` ends that
  group, only in that same scope, before any retire hook, and hands the retire
  hook the receipt the marker holds. For a home that bears a spawn receipt, a
  recorded group whose leader is gone and that still has members refuses the
  retire (`E_LIFECYCLE_BUSY`), as a group whose leader's start cannot be read
  does: no retire hook runs and nothing is removed. `--force` goes on as the
  operator's own act, and says that nothing shows the group stopped; it is
  never evidence that it did. A step recorded `intended` with no result
  is **unknown**, never not done: the retire hook finds out at the far end
  whether it happened, and never repeats it blind. One that cannot leaves the
  home quarantined.
- **Where it may run.** A kernel that cannot read its own process scope (on
  Linux the boot id or `/proc/self/ns/pid`, on macOS `kern.bootsessionuuid`),
  and a home on a session provider, refuse such a capability by name with
  `E_CAPABILITY_INCOMPATIBLE`, before any hook: `details.why` is
  `process-scope` or `placement` (with the session `backend`), beside
  `capability` ([spawn errors](desktop-cli-api.md#spawn-errors)). Inside a
  container: the comparison of PID namespaces is proven by unit controls
  only. No run in a real second PID namespace has been made, so a capability
  that publishes its receipt is not supported inside a container until one
  has.
- **Moving a home.** Resolve a quarantined home on the host and boot where its
  spawn ran before moving it. Elsewhere, a recorded group is refused by name
  and never signalled. A kernel without the scope check (one that records no
  `hookScope` and reads none) does not refuse it, so a home whose spawn was
  killed must not be handed to such a kernel on another host. A home whose
  hook failed while its kernel lived holds no live group record and may move.
- **Secrets.** A receipt is read and copied: into the marker, the record,
  quarantine and recovery copies. The kernel does not filter it: a
  capability never puts a key or a token in it, and its own tests search
  those files for the actual secret values.

### The worktree event

`OATS_EVENT=worktree` (OATS 0.49.0) lets a capability set up a Git tree the
kernel has just created: install dependencies, link environment files, pin
a toolchain. The kernel runs only the hooks of the instance's own
capabilities; it runs no code from the repository.

**When it fires.** Once for each tree the kernel creates:

- `./work` of a `work: worktree` spawn, after the spawn hooks succeed and
  inside the spawn's transaction;
- each extra tree `oats worktree add` makes
  ([extra trees](souls-and-instances.md#extra-trees)).

It never fires for a `checkout`, `attached`, `workspace` or `directory`
`./work`, for a tree made with raw Git, or at start, restart, resume or
retire. `oats worktree remove` fires no hook. An `add` that finds its tree
already made (same clone, branch and base) runs no hook again.

**How it runs.** Hooks run in capability-name order, from the module copy,
like every hook. Other events keep their own behaviour (120 s, buffered,
cwd the home); this one differs:

- **cwd is the new tree.** `OATS_TREE` names it too.
- stdin is `/dev/null`, with no terminal.
- The hook is started detached, in its own process group, so a timeout or an
  interrupt ends the whole group.
- stdout and stderr go to `<home>/.oats/logs/worktree-<purpose>-<cap>.log`
  (`worktree-work-<cap>.log` for `./work`), created 0600 and truncated on each
  run. On `oats worktree add` they are also copied to the kernel's stderr,
  never its stdout: `--json` prints only the envelope. A caller that closes
  its end of stderr or stdout (a tool shell killed, Desktop gone) only stops
  the copy: the hooks and the add run to their end, and the log is whole. The log holds whatever
  the hook printed, so its content never enters any JSON answer, receipt,
  record, marker or instance event: they carry the log's path only. The
  `warning` of the hook's last JSON line is the one piece of its output that
  may surface.
- The timeout is 30 minutes, fixed. At the timeout the kernel sends the group
  SIGTERM, then SIGKILL after a short grace.
- The result is the exit status. Of the last stdout line's JSON only
  `warning` is read. Returning `env` is a contract error
  (`E_HOOK_ENVIRONMENT_CONTRACT`), as at retire; `meta`, `brief` and `launch`
  are ignored.
- A non-required hook that fails or times out is a warning; the tree is kept.
  A required one (`{ command, required: true }`) fails closed:
  - at spawn, it fails the spawn through the required-hook rollback above
    (retire hooks compensate in reverse, the worktree-mode Git state is
    removed and verified, and the home is deleted, or kept as a quarantine).
    The hook's log was in that home: once it is deleted, the answer names
    no log path (each `details.hooks` entry's `log` is `null`) and says to run
    the setup with `oats worktree add` in an existing instance to see its
    output; a quarantined home keeps its logs, and the answer names them;
  - at `oats worktree add`, the tree is removed. The branch is deleted only
    when that `add` created it, no worktree has it checked out, and it is
    still where `add` created it.

  Both exit nonzero, naming the capability and its log. `oats worktree add`
  refuses with `E_REQUIRED_HOOK_FAILED` (`E_HOOK_ENVIRONMENT_CONTRACT` for an
  `env` answer); `oats spawn` fails as for a required spawn hook.
- A hook that removes or moves the tree fails the check that follows the
  hooks: a failure when any hook is required, else a warning.
- SIGINT, SIGTERM or SIGHUP to the kernel while the hooks run ends the running
  hook's group, rolls back as for a required failure, and exits 128 + the
  signal number with `E_INTERRUPTED`. A parent killed with SIGKILL leaves a
  record the next command completes: the `creating` tree record for `add`
  (the next `oats worktree add` or `remove` of that purpose rolls it back), or
  the spawn's [in-progress marker](#manifest) for a spawn (`oats retire`).
  That recovery signals the hook process group the killed parent left only
  when the record was made in this boot and process scope, and only while
  the group's leader runs with its recorded start time. A pid and a start
  time name a process only in the boot and PID namespace that read them, so
  every record of a group carries that scope (`hookScope`, `gitScope`): on
  Linux the kernel's boot id and the PID namespace, on macOS the boot
  session id (`sysctl kern.bootsessionuuid`). A record made in another boot
  (a reboot), on another host (a home moved or restored there), in another
  PID namespace, or by an older kernel that recorded no scope is never
  signalled, whatever runs here under its ids; nor is any record where this
  host's own scope cannot be read (a restricted `/proc`, a macOS without the
  boot session id). Such a recovery refuses with `E_LIFECYCLE_BUSY`, keeps
  the record, and says the group "was not recorded in this boot and process
  scope". Never signal that id here, where a process with it is not shown to
  be the group; check where it ran that it no longer runs (ending it there if
  it does), and only then take the way out the refusal names: `oats retire
  <name> --force` for a spawn's hook, the record and what the add left for an
  extra tree's hook or git step, the claim's removal for a claim's git step.
  A group whose
  leader has exited is never signalled, because its id may already belong to
  another group. The recovery reports it in a warning, and any leftover
  processes are ended by hand. A group that still has members while its
  leader's start cannot be read (where `ps` fails) is not signalled either,
  and the recovery does not go on past it: the leader may still be that hook,
  or that git step. `add`, `remove` and `oats retire` refuse with
  `E_LIFECYCLE_BUSY` and keep the record, naming the group, its recorded
  start and the way out: check the group by hand and, if it is that hook or
  git step, end it (`kill -TERM -- -<pgid>`) and retry. If it is not, remove
  the record named in the message (for `add` and `remove`), or run `oats retire
  <instance> --force`, which then keeps the branch.

**Leave the tree clean.** `oats worktree remove` refuses a tree with
uncommitted changes (`E_WORKTREE_DIRTY`). So a hook should leave the tree
clean: an install that does not rewrite the lockfile (`npm ci`, `yarn install
--immutable`, not a plain `npm install`), and outputs that are gitignored. A
hook that has to change tracked files says so in its capability's brief.

**Environment.** The standard hook variables above, and:

| Variable | Value |
|---|---|
| `OATS_TREE` | the absolute canonical path of the new tree |
| `OATS_TREE_CLONE` | the absolute path of the clone the tree was added from |
| `OATS_TREE_REMOTE` | the clone's `origin` URL, without credentials (below) |
| `OATS_TREE_MEMBER` | the member repository key, or empty (below) |
| `OATS_BRANCH` | the branch the tree was created on |
| `OATS_TREE_BASE` | the base as given: `--base`, or the spawn's planned base ref |
| `OATS_TREE_BASE_OID` | the commit the tree's HEAD is at when the hook starts |
| `OATS_PURPOSE` | the `--purpose`; empty for `./work` |
| `OATS_TREE_ORIGIN` | `spawn` or `add` |

`OATS_TREE_MEMBER` is never inferred over the network:

- `oats worktree add --repo <key>`: that key;
- `oats worktree add` without `--repo`: the soul's member key, when the
  clone's local remotes name that repository;
- `oats worktree add --repo <path>`: empty;
- a spawn: the soul's member key, when the clone is a clone of the soul's
  repository; else empty.

`OATS_TREE_REMOTE` never carries a credential. For a URL-style remote
(`scheme://userinfo@host/...`), the whole userinfo (`user:password@` or
`token@`) is dropped; for an scp-style remote (`user@host:path`), the `user@`
is dropped. `https://user:tok@host/org/r.git` becomes
`https://host/org/r.git`, and `git@host:org/r.git` becomes `host:org/r.git`.
The kernel records, prints, logs and passes on only this form: the hook
environment, the tree record, the instance event and the receipt.

**The environment is inherited.** As for every hook, the hook runs with the
environment of whoever ran the command; inside an instance session that is
the session's own. The kernel adds no credentials. A hook that needs a
registry token or a deploy key gets it from that environment, or from its
own configuration.

**Adoption.** A kernel before 0.49.0 refuses a manifest that declares
`hooks.worktree`, and with it the whole capability. In order:

1. Upgrade the kernel on **every host that composes the capability**.
2. Only then declare `hooks.worktree`, with `compatibility.oats:
   ">=0.49.0"`, so an older host refuses with `E_CAPABILITY_INCOMPATIBLE`
   naming the release, not with a schema error.
3. The blast radius is every soul that composes the capability, on every host
   below the release: one capability can stop every developer soul of a
   workspace from spawning, as in lab-oats-workspace#22, where one capability
   took down every developer soul.
4. To limit it, put the hook in a small capability composed only by the souls
   that need the setup.
5. Declare it `required` when the tree is unusable without the setup.

## Official packages

The official packages and the capabilities and souls each carries are listed
in the [official catalog](official-catalog.md#the-packages). Each is pinned by a bare version in
`packages:`; each package repository is also a member of the OATS workspace,
carrying its expert soul. The framework's own souls say
`oats.okf: { from: package }`: membership never turns a package into a
latest-state capability.

### oats.core: needs input

oats.core (since 2.4.0, which needs kernel 0.40.0; 2.8.0 needs 0.49.0, as
"Across `oats instance upgrade`" below says) tells the deployment
when an instance is waiting on a human, in two independent ways. Each shows
on `oats status` and in `oats instance events`. The verbs' contract
(`oats instance waiting`, `oats instance attention`, the `waiting` event) is
in [desktop-cli-api.md](desktop-cli-api.md#waiting-on-you). A claim authorizes
nothing; it may only withhold an automated keystroke: a scheduled wake holds on
a live `permission`, `question` or unknown-reason claim ([A held
wake](schedules.md#a-held-wake)). `attention` never marks a screen an Enter
answers: a producer that wants one uses `question`, and review catches that.

**The agent's own claim.** The oats.core inject and `/oats-operate` teach
every instance this protocol. Whenever it needs anything from a human (a
question, a decision, an approval, a credential, any input it waits on), it runs
`oats instance attention --message "<one line>"` from its home and ends its
turn. Once it has the answer, it runs `oats instance attention --clear`. The
claim belongs to producer `agent`. Only `--clear` or the next session start,
restart or stop clears it. An instance whose human talks to its parent rather
than to it sends the question to its parent instead; the parent sets its own
claim naming the child and relays the answer. A claim is never set for
another home. The message is one line of at most 200
characters; control characters, the Unicode line and paragraph separators,
bidi controls (U+202A–202E, U+2066–2069), U+200B, U+2060, U+FEFF and tag
characters (U+E0000–E007F) are refused, and everything else (emoji ZWJ
sequences, ZWNJ, LRM, RLM, ALM) is allowed.

**The board's claim** (feature `instance-board`). An agent that needs a
decision between 2 and 4 options asks it on its board, `oats instance board
ask <question> --option <text> --option <text>`. While any board question is
open, the kernel holds a claim of producer `oats.board`, reason `attention`,
whose message is the oldest open question, and the last `oats instance board
ask --clear <id>` removes it. It sits beside the agent's own `attention`
claim and holds no scheduled wake. The board is in
[desktop-cli-api.md](desktop-cli-api.md#the-agents-board-oats-instance-board).

**The Claude Code emitter.** For a Claude instance, oats.core's spawn and
launch hooks (`bin/oats-core.mjs`, preview-aware) write Claude Code hooks
into the home's project settings, `<home>/.claude/settings.json`. Each one
runs `bin/claude-waiting.sh` from the home's module copy (in a home on a
session provider: from the kernel's copy of it), which calls
`oats instance waiting set|clear --producer oats.core`:

| Claude Code event | Matcher | Action |
| --- | --- | --- |
| `Notification` | `permission_prompt` | set `permission` |
| `Notification` | `elicitation_dialog` | set `question` |
| `PermissionRequest` | `*` | set `permission` (see "As a dialog opens" below) |
| `PreToolUse` | `AskUserQuestion` | set `question` |
| `PreToolUse` | `^(?!AskUserQuestion$).*` (every other tool) | clear, unless a subagent made the call |
| `PostToolUse` | `*` | clear, unless a subagent made the call |
| `PostToolUseFailure` | `*` | clear, unless a subagent made the call |
| `UserPromptSubmit`, `Stop`, `SessionEnd` | none | clear, not debounced (a turn boundary) |
| `StopFailure` | none | set `attention` or `question` by the error's class, the error as its message (see "A failed turn" below) |

**A failed turn** (oats.core 2.11.0,
[#1667](https://github.com/awebai/oats/issues/1667)). A turn that ends in a
provider error stops the session with nothing left to run an instruction, so
the harness adapter reports it. The claim is reason `attention`, or `question`
where the screen may be one an Enter answers (below), with the message
`Turn failed: <the error>`, cut to fit. It clears on that instance's next turn
or at a session boundary.
- **Claude Code:** `StopFailure` fires in place of `Stop` once Claude's own
  retries have run out (Claude Code 2.1.308). The message comes from the
  hook's `last_assistant_message`, else its `error` class. The event came in
  2.1.78. An older Claude Code skips a whole settings file that names it and
  stops an interactive start at a Settings Error dialog, so oats.core writes
  the entry only when `OATS_HARNESS_EXECUTABLE --version` says 2.1.78 or later,
  at each spawn and start. It runs that path alone, with a short limit. A
  missing variable, a failure, a timeout or output it cannot read all leave the
  entry out, never refuse the launch, and that home's failed turns go
  unreported until a start with an answer: a spawn with `--no-launch` and a
  bare name gets the entry at its first start, and a kernel without the
  variable never does.

  Claude's usage-limit screen is a menu an Enter answers, so `attention`, which
  never marks such a screen, can't report it
  ([#1670](https://github.com/awebai/oats/issues/1670)). The hook reads the
  `error` class from its input. `unknown`, `invalid_request`,
  `authentication_failed`, `billing_error`, `oauth_org_not_allowed`,
  `model_not_found`, `server_error` and `max_output_tokens` take `attention`:
  a provider's refusal is `unknown`. `rate_limit` takes `question`, and so does
  every other class, a new one included, and an input it cannot read, because
  none of them is known to be free of a dialog. An API-key home has no such menu, but its `rate_limit` still
  reads `question`. Choosing "Stop and wait" in the menu fires no hook, so the
  claim stays until the next prompt. A turn that fails with a dialog open, a
  background subagent's say, leaves that dialog's claim in place: an `attention`
  over it would let a wake type into the dialog.

  **A claim doesn't cover every Claude dialog.** The limit menu fires no hook of
  its own, and `/pro-trial-expired` opens the same way at startup with no failed
  turn behind it.
- **pi:** the `@awebai/oats-pi` bridge reports it as producer `oats.pi`, from
  `agent_settled`, once pi has stopped retrying and recovering. A transient
  error pi retried away raises nothing, and neither does an abort. A pi before
  0.80.4 has no `agent_settled` and reports nothing.
- **Codex:** not reported. A provider error fires neither its `Stop` hook nor
  `notify` (Codex 0.160.0), so nothing can observe the turn from outside it.

**A pi dialog** (from `@awebai/oats-pi` 0.70.2). pi has no question dialog of
its own: each blocking one is an extension's (`ctx.ui.select`, `confirm`,
`input`, `editor` or `custom`; a question tool's, say). The bridge holds a claim
of producer `oats.pi`, reason `question`, from pi's `ui_prompt_start` to its
`ui_prompt_end` (pi 0.84.4 and later), in pi's terminal UI and in RPC mode alike,
so the same holds for every pi home: a pi in a tmux pane and one a session
provider runs. The
message is the dialog's title, made one line and cut to fit as the Claude
emitter's is; a dialog with no title sets the claim with no text. pi reports
nested and overlapping dialogs as one span, with the first one's title. The
claim clears when the dialog closes, however it closes, and when the session
ends with it open: the bridge waits for that write before pi exits. A producer
holds one claim, so an open dialog is shown over a failed turn's `attention`,
which shows again once the dialog closes if no run has started since. Outside an
OATS instance the bridge reports nothing. What it does not see: a screen of pi's
own (its project trust prompt, a picker a person opened), which fires neither
event; a question a host asks outside pi (a session provider's own question
tool); and anything on a pi before 0.84.4.

**Whose claim it is.** More than one bridge can run in a home (a nested pi and
a subagent's session carry the home's `OATS_INSTANCE_HOME` too), and a pi can
die with its dialog open. So the bridge that sets the claim, a dialog's or a
failed turn's, records a mark while the claim stands: `<home>/.pi/oats-pi-claim.json`,
`{pid, start, token, reason}`, the holder's process (its pid and its start
time, so a reused pid is not taken for it), the bridge that wrote it, and the
claim's reason. A bridge tells its own claim by that mark, never by the claim's
reason, and clears only its own. A holder that is alive keeps its claim: a
second pi's first run does not clear it, and another pi's `attention` never
replaces its `question`; only a `question` replaces another live pi's
`attention`. A pi whose claim a live holder blocks looks again every second, so
a second pi's open dialog is claimed once the first pi's has closed. A claim
nobody alive holds is cleared by the home's next pi: a
`question` whose holder is gone (a pi killed with its dialog open) when that pi
starts, and a failed turn's, or a claim with no mark (a bridge from before the
mark left it), at its first run; a pi that starts and ends with no run clears
no failed turn. A pi that lives on clears a second pi's `question` whose holder
is gone when its run ends, or at its next one. A session that ends on a failed turn leaves
the claim and removes its mark. A clear the kernel does not take keeps the mark
and is tried again at the bridge's next step, and a question's by itself too, a
second later and then at growing waits up to a minute. Three limits: bridges are not fenced against each
other, so one pi's clear that lands just after another pi's set leaves that
pi's dialog with no claim until it closes; a failed turn that another pi's
question replaced is not shown again when that dialog closes; and a dialog that
opens before a pi's first run takes a failed turn an earlier session left with
it. The mark is in the agent's own home and decides
only claims the agent could set or clear itself, so it needs no protection from
the agent, in a sandboxed home either. Every write is producer `oats.pi`'s: no
other producer's claim is touched.

**A pi claim that outlives its dialog.** With no pi left running or starting in
the home, a dead pi's `question` stays, and it holds every scheduled wake: the hold reads
claims, not whether the session runs. For a home on a session provider whose
session is lost that lasts until the claim is cleared, because a wake does
not start such a home (it starts only one OATS stopped); a home's next
start voids it, as a session boundary voids every claim. A
hold that runs long is a reason to look: run `oats instance waiting clear
--producer oats.pi --home <home>` from anywhere. A mark left behind is removed
by the home's next pi.

**Whether a home is covered** (oats.core 2.11.0). Spawn and launch hooks answer
[`dialogClaims: "reported"`](#commands-and-hooks), so the home reads `wakeHold:
"on-claims"`, only when they wrote these settings and the Claude Code this launch
runs fires them: the same `OATS_HARNESS_EXECUTABLE --version` answer as
`StopFailure` above, 2.1.78 or later. Otherwise they answer nothing and the home
reads `unknown`: an older Claude Code, no executable handed, a failed or
unreadable `--version`, a settings file oats.core left alone, or a launch that
runs another program than the hooks were handed. An earlier
`reported` doesn't survive that, and a preview answers nothing. Every other
harness answers nothing too. A pi home reads `unknown`: the bridge's claims hold
a wake while one of its dialogs is open (above), but the kernel can't see
whether that bridge is loaded, on which pi, or which screens fire no event. `reported` doesn't mean every
dialog: [What a hold leaves open](schedules.md#what-a-hold-leaves-open) names what
it can't see, the Claude dialogs that fire no hook among them.

**A pi home with no provider** (oats.core 2.12.0). pi starts with no provider, takes
its prompt and shows no error, so the home reads as running while nothing happens.
On a real pass, spawn and launch hooks run `OATS_HARNESS_EXECUTABLE --list-models`,
bounded at 3 s, and warn only when pi answers "No models available". The warning
never refuses. No executable handed, a failed or slow probe, or any other answer
says nothing. The hook sees the calling process's environment, not the pane's, so
a pi folder (`PI_CODING_AGENT_DIR`) or key that only the launch or the pane has can
warn on a pi that works.

**One home per settings file.** The launch hook bakes the home it writes the
settings for into every command, as its real path (oats.core 2.4.1). The
script acts only when the session's `$OATS_INSTANCE_HOME` names that same
home, through any spelling (a symlinked deployment resolves to the same
path). A Claude process that loads one home's settings while carrying
another instance's environment (a nested `claude -p`, a `claude -p` started
with its working directory in another home, a pane that inherited the
variables) does nothing at all: no CLI call and no marker write, for either
home. Before 2.4.1 it set and cleared the claim of the home its environment
named, and its `Stop` and `SessionEnd` clears could erase that instance's
real claim.

**A set carries what the session waits on** (oats.core 2.8.0,
[#1502](https://github.com/awebai/oats/issues/1502)). The script reads the
hook's JSON input, at most 64 KiB and for at most 1 s, and its
`bin/claude-waiting-message.mjs` makes the claim's `--message` from it. On
Claude Code 2.1.300:
- an `AskUserQuestion` gives its first question's own words
  (`tool_input.questions[0].question`), with `(+N more)` when it asks
  several;
- a `PermissionRequest` carries no words, so it gives "Claude needs your
  permission to use <tool>", from `tool_name`, and no text without one;
- a `Notification` gives its `message`: "Claude needs your permission to use
  Bash" or, on 2.1.308, the bare "Claude needs your permission" for a
  permission prompt, "Claude Code needs your input" for an elicitation dialog;
- a `StopFailure` gives `Turn failed: <the error>`.

The text is made one line, the kernel's refused characters are replaced with
U+FFFD, and it is cut to 200 code points with `…`, so the kernel accepts it.
An input with no text, or a reader that fails or takes over 1 s, sets the
claim without one. A new text for the same reason is a change, so the claim
is set again. A set records its intent before it reads the text, and only
the latest event's text is ever applied. So a clear or a question that comes
while an earlier set is still reading stands, and the earlier text never
lands over it.

**As a dialog opens** (oats.core 2.11.0). `PermissionRequest` fires as a
permission dialog opens and only when one shows, so its claim lands with the
dialog, where `Notification` alone comes seconds later. It's written under the
check `StopFailure` takes, at each spawn and start, so `on-claims` means the same
hooks on every home. `Notification` stays: it's the set on a Claude below that
check, and above it a second chance that adds nothing once the claim has landed,
even in words that name no tool. The hook only withholds. It doesn't hold the
dialog back, so the claim lands after the dialog opens, and it can't answer one:
this is the hook whose output could approve a dialog, and the script writes
nothing to stdout and exits 0 whatever the CLI does (measured on 2.1.308 with a
CLI that failed and printed an approval: the dialog stayed open).

Claude Code shows an AskUserQuestion through its permission dialog, so that
dialog's own `PermissionRequest` and `permission_prompt` follow the question's
set: the script keeps the current reason in its marker (and the text beside it),
and a permission set never relabels an open question or replaces its text. A
dialog over a failed turn's claim does replace it, whatever its reason: both
reasons hold a wake, and the dialog is what a person can act on. With no usable
marker every event just calls the CLI, so there the later set replaces the
earlier one, either way. A granted tool that fails fires `PostToolUseFailure`, not
`PostToolUse`, so that clears too.

**Subagents' tool calls do not clear.** Background and parallel subagents
in the same session fire the same tool hooks, so the main thread's prompt
could be cleared while the human is still on it. On Claude Code 2.1.288 a
subagent's tool event carries a top-level `agent_id` (main-thread events
have none), so a tool clear reads the hook's JSON input and skips the clear
when it finds one. The read happens only when there is a claim to clear,
takes at most 64 KiB and 1 s, and looks only at the text before
the first `"hook_event_name"`: a string value escapes its quotes, so that
text holds top-level keys only. Anything else (no key, an input cut short,
another key order, nothing read) means the main thread, and the clear goes
ahead. A permission `Notification` carries no `agent_id` and no tool id,
even when a subagent asked, so a claim never knows who set it. `PermissionRequest`
sets whoever asked: a dialog is a dialog.

**A refused permission prompt is not observable.** On Claude Code 2.1.308,
Esc and "No" at a permission prompt each interrupt the turn and fire no hook at
all (no `PostToolUse`, `PostToolUseFailure`, `PermissionDenied`, `PostToolBatch`
or `Stop`; measured with a logger on every event). Claude then waits for the
human ("What should Claude do instead?"), and the claim stays, still labelled
`permission`, until the next prompt clears it. A claim now exists for every
dialog, so every refused one leaves it, and on an idle home a scheduled wake
holds behind it. A person sends a prompt in that session, or runs `oats instance
waiting clear --producer oats.core --home <home>` from anywhere.

- **Its own entries only.** oats.core marks its entries by the absolute
  path of its `claude-waiting.sh`. Each run removes only the entries that
  name that path (and any matcher group or event array the removal
  empties), then appends its current ones. Apart from adding `tui` when
  absent (below), every other key and entry stays as it was, in order.
  The file is written atomically, mode 0600, and only
  when its content changes. A temp file an interrupted write left behind
  (`.claude/.settings.json.oats-core-<pid>-<ms>.tmp`) is removed by the next
  spawn or start once its writer is gone, so it needs no retirement
  exclusion. If the file is a symlink, not a regular file,
  not valid JSON, or not a JSON object with a well-formed `hooks` map,
  oats.core leaves it alone and warns. The same applies when `.claude` is a
  symlink or not a directory.
- **When it writes.** It writes at spawn, because `oats spawn` runs no
  launch hook, and at every `oats session start|restart`, so the node and
  CLI paths it bakes in follow the current kernel. The node is
  `OATS_NODE_BIN` ([the node a hook writes down](#the-node-a-hook-writes-down)):
  the kernel's own node, by a path that survives a Node upgrade. Under a
  kernel that does not set the variable it is the hook's own
  `process.execPath`, which on Homebrew is the versioned keg, gone at the
  next `brew upgrade node`. With mise the variable is the version's own
  path, as the hook's own node was (other version managers were not
  measured), and a start rewrites the hooks after the version changes. The
  hook a start runs is the copy of oats.core
  in the home (`.oats/modules/oats.core`), which a start does not refresh. A
  home spawned with an oats.core that does not read the variable therefore
  writes its hook's own node path at every start: a restart repairs its
  hooks after each Node upgrade, and a respawn, or an upgrade of its
  oats.core (below), gives it the lasting path. A
  launch preview writes nothing. Every pass answers `{}`: no launch arguments and no env. Codex
  and pi homes get nothing.
- **It never hurts the session.** Claude Code reads a hook's stdout and exit
  code as decisions. So every command runs the script through `/bin/sh`
  with stdout and stderr on `/dev/null` and ends in `; exit 0`, under a 5 s
  Claude hook timeout. Stdin, Claude's JSON input, reaches the script, which
  moves it to a private descriptor and detaches its own stdin, stdout and
  stderr first. It reads the input only for a tool clear, bounded as above,
  always exits 0, and kills the CLI after 2 s: with no call starting 2 s
  after the hook began, the worst case is about 4 s, well under Claude's 5 s
  hook timeout.
- **Debounce.** The script keeps private state outside the home, in a file
  per home: `<dir>/<first 16 hex of sha256(home)>.claude` (the home's real
  path, so each spelling of a home has the same file), where `<dir>`
  is per user: `$XDG_RUNTIME_DIR/oats-waiting` when that is set and
  absolute, else `$TMPDIR/oats-waiting-<uid>` when `TMPDIR` is absolute,
  else `/tmp/oats-waiting-<uid>`. The spawn and launch
  hook computes that path and vets the directory once: it creates it 0700
  and uses it only when it is a real directory the user owns, mode exactly
  0700, with no ACL (also one macOS shows only as `@`). An existing directory
  is never changed. The hook passes the marker path to every command (or
  `''` when the directory is refused), so the script, which runs on every
  tool call, needs no `ls` or hash: it only re-checks that the directory is
  still a real directory the user owns (only the user could have changed its
  mode since). The marker holds the latest intent (`permission`, `question`
  or `clear`), `<marker>.applied` what the CLI last recorded, and
  `<marker>.lock` is the reconciler's lock. A tool clear when both say clear
  (and no forced call is due) does nothing and starts no node process, so
  the hooks that fire on every tool call cost a `/bin/sh` and a few file
  reads. The turn-boundary clears (`UserPromptSubmit`, `Stop`,
  `SessionEnd`) are not debounced: each gets a CLI call (see Order and
  retry), a node process per prompt and per stop, and one more for the turn
  record (oats.core 2.17.0, [below](#oatscore-the-turn-record)). A symlink
  is never followed. An
  unusable marker (a refused, missing or replaced directory, a state path
  that is not a regular file, a lock path that is not a directory) means no
  debounce: set and clear then always call the (idempotent) CLI. The launch
  hook resets the state at every spawn and start, as the kernel's session
  boundary voids the claims. The script runs the CLI from the home, so its
  cwd never matters.
- **Order and retry.** Each event writes its intent to the marker at once,
  so the marker is always the latest intent. Then, if the lock is free, it
  reconciles: one process at a time brings the recorded claim to the latest
  intent, re-reading it after each CLI call (at most 3), so the calls land
  in the order the events came, whatever their speed. Before each call it
  records the claim as `unknown`, and records the intent only once the call
  succeeds: a call that fails or is killed may still have written the claim
  (the kernel writes the home log before the workspace log), so the next
  event always calls the CLI after one. An event that finds the lock held
  never waits: it exits, and the holder applies its intent on its next
  read, or on the read it makes after letting the lock go. The lock is a
  directory holding its holder's token (pid and start time); one whose
  holder is gone (pid dead, or taken over 5 s ago, past Claude's hook
  timeout, which also covers a reused pid and a machine that slept) is
  broken by the next event, as is one a minute old with no pid yet.
  Reapers take turns under a second lock, `<marker>.lock.reap`, and judge
  the lock again there, so a stale judgement never removes the lock another
  reaper has just taken; a reap lock a minute old (a reaper killed in its
  instant) is removed. A holder records a call and lets the lock go only
  while the lock still holds its token. A failed call, or a reconciliation
  the time budget stops (no call starts 2 s after the hook began), leaves
  the recorded claim and the intent apart, and the next event finishes it.
  A turn-boundary clear writes `<marker>.force` beside its intent; the call
  that next applies the intent consumes it. A turn-boundary clear gets a CLI
  call: from that hook, or, if another hook holds the lock, from that holder
  if it still has time; otherwise from the next event. The state files are
  only ever deleted by the launch hook.
- **It never touches the agent's claim.** The script only ever passes
  `--producer oats.core`.
- **Not "unknown work" at retirement.** Harness project settings in the home
  are configuration, not work: the retirement fingerprint of a home ignores
  exactly `.claude/settings.json`. oats.core writes it at spawn before the
  retirement baseline is taken, and again at every start.

**Across `oats instance upgrade`.** oats.core 2.8.0 declares an `upgrade`
hook ([the upgrade event](#the-upgrade-event)), not required, so a stopped
home whose oats.core moves to it is upgraded rather than respawned. The
hook that runs is the destination's, so this covers homes spawned on any
earlier oats.core, with or without the emitter. oats.core records no
capability metadata, and its settings entries name the module copy's path,
`.oats/modules/oats.core`, which an upgrade keeps (in a home on a session
provider they name the kernel's copy, whose path an upgrade changes); the
next start's launch hook rewrites them. So `plan` adopts a home whose recorded
`capabilityMeta["oats.core"]` is absent or `{}`, or a falsy value (`null`,
`false`, `0`, `""`), which the kernel passes in `OATS_META` as `{}`. It
refuses any other value as state it cannot vouch for, with the remedy
`respawn the instance: oats retire <instance>, then oats spawn`. `apply`
returns `{"meta":{}}`, which the kernel records as
`capabilityMeta["oats.core"]`, and exits 1 with a JSON `warning` on any other
metadata. Neither phase reads the home or calls the host. oats.core 2.8.0
requires OATS 0.49.0: an earlier kernel drops a capability that declares a
hook event it does not know, so it would lose oats.core whole. Only OATS
0.68.0 and later run the hook.

**Why the project settings file, not `--settings`.** On Claude Code
2.1.288, Claude honours only the last `--settings` flag on a command line:
that file replaces earlier ones wholesale, even one with no hooks. The
project `.claude/settings.json` composes with the user's settings (under any
`CLAUDE_CONFIG_DIR`) and with a `--settings`. So any capability that needs
Claude settings uses the same managed `<home>/.claude/settings.json` with
marked entries for its hooks, never `--settings`. oats.core leaves
`.claude/settings.local.json` to Claude Code, which writes its "don't ask
again" permission rules there.

**Renderer selection.** In the same merge, at spawn and every launch,
oats.core adds `"tui": "default"` when the project's settings have no `tui`
key. Any existing value, including a non-string, is kept: a scalar has no
marker to distinguish the person's choice from oats.core's. Any `tui` in
Claude's merged settings skips its fullscreen-renderer offer, which can
otherwise stop an unattended agent before it receives a wake. `"default"`
selects the classic renderer used by the launch-prompt captures and keeps
tmux scrollback. The cost: agent panes use Claude's classic renderer even
where Claude defaults to fullscreen, and the project setting overrides a
user-level `"tui": "fullscreen"`. An existing project `tui` still wins.
A pass that changes nothing does not rewrite the file. The existing file
refusals, preview behaviour and non-Claude behaviour above apply to `tui`
too. If oats.core ever stops adding it, existing homes keep the key until
respawn.

**Limits.**

- If the user's Claude configuration sets `disableAllHooks` or
  `allowManagedHooksOnly`, the emitter's hooks never run, so there is no
  claim: the waiting state reads null, not "not waiting".
- The kernel's write is not fenced against an obsolete writer
  ([#568](https://github.com/awebai/oats/issues/568)), so two rare paths can
  leave the claim wrong while the emitter's state says it is right; the next
  tool clear then skips it. (1) A hook suspended past 5 s mid-call (the
  machine slept, the process was stopped) has its lock broken, and its call
  can land after its successor's. (2) A reaper killed at a precise instant
  can leave a reap lock that two later hooks remove at once, letting two
  reconcilers run. Either can show a claim when nothing waits, or hide a
  question. A turn-boundary clear gets a CLI call: from that hook, or, if
  another hook holds the lock, from that holder if it still has time;
  otherwise from the next event. So a wrongly shown claim lasts until the
  end of the turn, or, if the turn's last hook found a reconciliation out
  of time, until the next event (the human's next prompt). A hidden
  question lasts until the human answers it (their prompt or the answer's
  tool event clears it).
- **A permission prompt can stay hidden until it is answered**, with no
  suspension or crash: when the prompt opens while another hook's
  reconciliation is under way and that hook then runs out of time (a slow
  clear on a loaded machine: the turn's forced `Stop` clear, or a
  `PostToolUse` clear while a background subagent's prompt opens), the
  prompt's hook has already exited, leaving its intent to the holder, and
  the holder stops without applying it. The next event applies it, and
  while the prompt is open that is usually the answer itself.
- Parallel tool calls in the main thread **may** clear a claim early: if one
  waits at a permission prompt while a parallel one finishes after the
  prompt's notification, that one's `PostToolUse` is a main-thread clear.
  The notification carries no tool id, so there is no cheap fix. Not
  observed on Claude Code 2.1.288: a parallel `Read` and a backgrounded
  `Agent` call each finished before the notification (which came several
  seconds after the dialog appeared), and the claim stayed. Where
  `PermissionRequest` is written, that notification sets the claim again.
- If the marker and the claim disagree (someone deleted the marker by hand,
  say), a stale claim can remain until the turn ends, or the next set or
  clear or session boundary.
- When a subagent asks for permission and the human approves, the
  subagent's own tool events are skipped too, so the claim stays until the
  next main-thread event: the main thread's next tool call, the subagent's
  completion (Claude submits it as a `<task-notification>` prompt), a
  `Stop` or the human's prompt. A foreground subagent holds the main thread
  until it finishes, so after its prompt is approved the claim can last the
  whole subagent run. That shows "needs input" too long, never hides a real
  block. `PermissionRequest` makes it more common: every such dialog now sets
  a claim, not only one left open for seconds.
- A `Stop` or `UserPromptSubmit` always clears, even one the main thread
  produces while a subagent's prompt is open (a background subagent's
  completion is submitted as a prompt).
- The one-home rule separates homes, not two sessions of one home: a second
  Claude process started inside the same home with that home's own
  `$OATS_INSTANCE_HOME` (a `claude -p` the agent runs there) still matches,
  so its `Stop` and `SessionEnd` clears can erase the home's own live
  `oats.core` claim ([#557](https://github.com/awebai/oats/issues/557)).
- A Claude instance spawned before the upgrade gets the emitter only when
  it is respawned, or when `oats instance upgrade` moves its oats.core to
  2.8.0 or later and it starts again. Its launch hook comes from its
  recorded module copy.

### oats.core: the turn record

From oats.core 2.17.0 the same Claude Code hooks record each turn's start and
end in `<home>/.oats/turn.json`: `{"event": "turn-start" | "turn-end", "at":
"<ISO>"}`, the last boundary, replaced whole (a temporary file, then a
rename). A kernel that lists `status-activity` reads it for a tmux home whose
harness runs and shows the row as `activity: "working"` or `"idle"`
([the row field](desktop-cli-api.md#row-activity)); a boundary counts only
from the home's current start, so the record a killed session left is never
read as the next one's. The file is kernel-private: nothing else reads it, an
older kernel ignores it, and it is no work to a retire.

| Claude Code hook | writes |
|---|---|
| `UserPromptSubmit` | `turn-start`. It fires for a launch prompt too (`@TASK.md`), so a start's first turn reads working, and for a background task that ends and wakes the model |
| `Stop` | `turn-end` |
| `StopFailure` (Claude Code 2.1.78 and later) | `turn-end`: an API error ended the turn |
| `Notification`, `idle_prompt` | `turn-end`, only over a turn whose end no hook reported. It is Claude's "waiting for your input" notice, a minute after it stopped; after a `Stop` it writes nothing, and the record keeps the turn's own end |
| `SubagentStop`, a compaction, a session's start or end | nothing: the main turn goes on. A `/compact` a person types is no turn |

The entries run `claude-waiting.sh turn <boundary>`, behind the script's own
home check: a Claude process that loads these settings under another
instance's environment writes nothing. An event whose input carries
`agent_id` (a subagent's, in the same session) writes nothing either; of an
input over the 64 KiB the script reads, the keys before `hook_event_name`
decide, as for a tool clear. `bin/claude-turn.mjs` makes the write,
calls no kernel command and prints nothing, and the script kills it at 2 s: a
write that fails is dropped, and the row keeps the last boundary written.

**What it cannot see** (Claude Code 2.1.332):

- **A turn a person interrupts** (Esc) fires no hook: neither `Stop` nor,
  afterwards, the idle notice. The record says `turn-start` until the next
  prompt, so the kernel reads a Claude Code turn that started more than 30
  minutes ago with no end as `null`: a long turn reads `null` from then on
  too, until it ends.
- **A second Claude Code started inside the home** with the home's
  environment (a nested `claude -p`) fires its own `UserPromptSubmit` and
  `Stop`, and its end reads idle while the home's own turn goes on, until
  the next prompt there.
- **Codex** gets no record and no hook: Codex runs a hook only after a person
  trusts it. The kernel reads Codex's own rollout instead, the conversation a
  resume continues: its last `task_started` is a turn start, its last
  `task_complete` or `turn_aborted` a turn end, under the same rule of
  counting from `startedAt`; a rollout with none reads `null`. A rollout
  Codex records for a helper (`codex exec`, Codex serving MCP, a subagent:
  its `session_meta` source) is never the agent's, for its turn or its
  resume, whatever its cwd. pi's record
  is the pi bridge's ([@awebai/oats-pi](../packages/pi/README.md)).

## Operations a capability declares

A manifest may declare `operations`: named actions or views that a GUI, a
schedule or an operator invokes without knowing the provider.

```json
"operations": {
  "checkpoint": { "kind": "action", "command": "checkpoint", "context": "home", "description": "Record this instance's checkpoint" },
  "inspect": { "kind": "view",   "command": "inspect", "context": "home", "description": "Show this instance's working knowledge" }
}
```

- `command` names one of the manifest's `commands`. `kind` is `action`
  (default) or `view`; `context` is `home` (default: runs in an instance
  home) or `scope`.
- Optional `args` declare `{ name, flag, required, description }`; the runner
  passes `--arg name=value` as those flags and refuses unknown or missing
  required ones.
- A view answers `{ documents: [{ label, kind: "markdown"|"text", path?, text? }], summary? }`;
  the kernel validates that shape and relays it.

`oats inspect --json` lists each operation with its availability.
`oats operation run <layer>:<name> (--home <abs> | --soul <name>) [--arg k=v …] --json`
resolves the provider that fills `<layer>` for the subject and runs its
command exactly as `oats <namespace> <command>` would, with the hook
identity variables of that subject and the invoking process's own identity
removed. It refuses an undeclared operation (`E_OPERATION_UNKNOWN`), a slot
with no provider or a home operation without `--home`
(`E_OPERATION_UNAVAILABLE`), and a missing host command
(`E_CAPABILITY_REQUIRES`).

The provider must exit 0 with exactly one JSON envelope on stdout. Otherwise
the outcome is **unconfirmed**: `E_OPERATION_TIMEOUT` (after 240 s) or
`E_OPERATION_RESULT`, with `error.details { unconfirmed: true, exit, envelope?, stderr? }`.
A provider's own `ok: false` is relayed with its code and full envelope. When
the provider sets `error.details.unconfirmed: true` (the boolean), the operation
wrapper also sets its outer `error.details.unconfirmed: true`. Providers should
set that marker when dispatched effects or their compensation cannot be
confirmed, and preserve it through wrappers. Producers should leave ordinary
refusals and fully compensated failures unmarked: naming a home or retained
evidence is not itself uncertainty. The operation wrapper and scheduler still
apply their existing message-based compatibility checks during this additive
migration, including for copied providers in older homes; their text-based
false positives are not removed by this change.

The kernel marks incomplete keyed spawns (`E_SPAWN_INCOMPLETE`) and spawn
failures whose rollback cannot finish with the same field, through the CLI.
A completed rollback remains an unmarked failure. This adds structural evidence;
it does not remove text fallbacks or change scheduler slot and retry rules.
A schedule of kind
`operation` runs the same command ([schedules.md](schedules.md)). The JSON
shapes are in [desktop-cli-api.md](desktop-cli-api.md#inspect-readiness-and-operation-run-on-the-workspace-model-operationsapi-2-soulsapi-2-readinessapi-2-oats-0260).

## Readiness check (`binding.check`)

A slot provider (knowledge, messaging, tasks) that declares `binding` in its
manifest is asked by `oats readiness` whether it is ready for the subject. The
subject is an instance home (`--home`) or a soul (`--soul`). The command named
by `binding.check` receives one request and answers once. The kernel relays
that answer to consumers as it came: readiness `providers` items. For the
consumer side, see [desktop-cli-api.md](desktop-cli-api.md#oats-readiness---home-----soul----dir----policy---json--readinessapi-2).
This check reads configuration only; it binds nothing and does not change a
spawn's fail-closed hooks.

```json
"commands": { "binding-check": "bin/my-provider.mjs binding-check" },
"binding": { "version": 1, "normalize": "binding-normalize", "bind": "binding-bind", "check": "binding-check" }
```

**Invocation.** The kernel runs the command's script with `node`, from the
module directory. That is the home's module copy for `--home` (the kernel's
copy of it, for a home on a session provider), or the
deployment's verified module store for `--soul`. The script must resolve inside
the module and be a regular file. The command's words after the script are
passed as arguments; no shell is involved.

**Request** — one JSON document on stdin:

```json
{"schemaVersion":1,"phase":"check","slot":"messaging","capability":"my.provider",
 "settings":{"root":"/srv/aw"},
 "input":{"context":{"kind":"workspace","workspace":"github.com/acme/agents","deployment":"/srv/acme",
                     "soul":"release-manager","instance":"release-manager-1",
                     "home":"/srv/acme/agents/release-manager/instances/release-manager-1"},
          "action":{"kind":"readiness"}}}
```

- `slot` is the manifest's `layer`.
- `settings` is the merged provider payload: the one the spawn recorded for a
  home, or the one the resolution computes for a soul.
- The request has exactly these keys; a provider may decode it strictly. The
  soul's teams (see [Teams in the provider environment](#teams-in-the-provider-environment))
  are not on stdin: the check reads them from `OATS_DEFAULT_TEAM*`, `OATS_TEAMS`
  and `OATS_TEAMS_SOURCE`.
- `instance` and `home` are `null` for a soul subject.

**Environment:**
- Every ambient `OATS_*`, `OAS_*` and `PI_*` variable is removed. Other
  variables pass through.
- The kernel sets:
  - `OATS_CAPABILITY`, `OATS_SETTINGS` (the payload as JSON) and
    `OATS_SETTINGS_ORIGINS` (where each leaf came from, as hooks get it);
  - `OATS_CLI_BIN`;
  - `OATS_NODE_BIN` (the node to write into anything that outlives the check,
    as hooks get it);
  - `OATS_WORKSPACE` (the deployment);
  - the team variables `OATS_DEFAULT_TEAM`, `OATS_DEFAULT_TEAM_ID`,
    `OATS_DEFAULT_TEAM_FROM`, `OATS_TEAMS`, `OATS_TEAMS_SOURCE` (see
    [Teams in the provider environment](#teams-in-the-provider-environment)),
    `OATS_TEAM_SCOPE`, `OATS_TEAM_NAME`, `OATS_WORKSPACE_NAME` and
    `OATS_WORKSPACE_KEY`;
  - `OATS_AGENT` and (0.44.0) `OATS_SOUL_ID`, the soul's name and stable id
    with the values its hooks and dispatched commands get (see
    [Commands and hooks](#commands-and-hooks)). For `--soul` on a package
    soul, `OATS_AGENT` is its agents-root name `<package>--<soul>`
    ([Package souls](packages.md#package-souls)), as its hooks get it (before
    0.44.0, the bare soul name). A check that relies on them declares
    `compatibility.oats: ">=0.44.0"`;
  - `OATS_SOUL`, the soul directory: a home's recorded one, or for a soul
    (`readiness --soul`, `inspect --soul`) its copy at the resolved commit,
    which the kernel materialises first as a spawn would (0.30; a copy that
    cannot be made fails readiness under `installed`, producer `soul copy`).
    An operator command (`oats <namespace> … --soul <name>` from the
    deployment) gets the soul's source at the resolved commit too: the copy a
    spawn left under the agents root, else a temporary copy removed when the
    command ends. A soul that cannot be read refuses the command; it never
    runs without `OATS_SOUL`;
  - for a home, `OATS_INSTANCE` and `OATS_INSTANCE_HOME`.
- `OATS_TEAM_SCOPE` is the deployment directory; `OATS_TEAM_NAME` is always
  empty.

**Answer** — exit 0, and exactly one JSON document on stdout (whitespace
around it is fine; progress text is not):

```json
{"schemaVersion":1,"phase":"check","slot":"messaging","capability":"my.provider","ok":true,
 "result":{"status":"ready","problems":[],"warnings":[{"code":"e2ee-disabled","message":"end-to-end encryption is off for this team"}]}}
```

- **The envelope** has exactly these keys. `schemaVersion`, `phase`, `slot`
  and `capability` echo the request.
- **A refusal** is `{…, "ok": false, "error": {"code", "message"?}}`.
  Readiness shows it as `unknown`, with your code.
- **`status`** is one of four values, and maps to the readiness item as
  follows:

  | `status` | readiness item | use it when |
  |---|---|---|
  | `ready` | `pass` | nothing is missing; `problems` must be `[]` |
  | `needs-configuration` | `fail` | a setting or host resource is missing |
  | `authorization-required` | `fail` | the operator must log in or grant access |
  | `unavailable` | `unknown` | you cannot tell right now (a service is down) |

- **`problems`** is a list of `{code, message}` strings. The codes are yours;
  they are not matched against `binding.reasons`. The first message becomes
  the item's reason.
- **`warnings`** is optional: `{code, message}` strings, relayed as they come.
  A warning never changes the status or the readiness summary.
- **Anything else is `unknown`** (`provider-unavailable`): a nonzero exit, two
  documents, unknown keys, a wrong echo, or `ready` with problems.

**Time.** Each check gets at most 30 s and is killed after that. All provider
checks in one readiness read share 60 s, and checks the budget does not reach
are not run (`unknown`, `time-budget-exhausted`). Answer from configuration
and local state. A provider that must call a remote service should bound that
call well inside the 30 s.

## Trigger sources (`triggerSources`)

A capability may declare **trigger sources**: each is one of its own commands
that, at each poll, lists the events that are due now. A
[trigger](schedules.md#capability-sources) names one as `on.source:
"<capability>:<source>"`, and the kernel keeps everything after the list:
event keys, at-least-once recording, pending events, concurrency, the
instance name, the event file and the spawn.

```json
"commands": { "review-source": "bin/graph.mjs review-source" },
"triggerSources": {
  "harvest-branches": {
    "command": "review-source",
    "description": "Ready harvest/* branches, one event per judged head",
    "events": ["opened", "updated"],
    "parameters": { "prefix": { "default": "harvest/", "description": "Branch prefix", "pattern": "^[A-Za-z0-9._/-]{1,80}$" } },
    "fields": { "graph": { "pattern": "^[a-z0-9-]{1,40}$" }, "branch": {} },
    "urlHosts": ["graph.example.org"]
  }
}
```

- **The source name** is 1 to 40 lowercase letters, digits and dashes,
  starting with a letter or digit. At most 16 sources.
- **`command`** names one of `commands`. Its script must resolve to a regular
  file inside the module directory.
- **`description`** (optional): one line of at most 200 characters.
- **`events`**: 1 to 16 distinct names, each 1 to 40 lowercase letters,
  digits and underscores, starting with a letter.
- **`parameters`** (optional, at most 16), named with a letter then letters,
  digits and underscores (at most 40): `{ required?, default?, description?,
  pattern? }`. A value is a string of at most 200 characters matching
  `pattern`, by default `^[A-Za-z0-9._/:@ ,*-]{0,200}$`; a `default` must
  match it too. Parameters reach the source only, never a task.
- **`fields`** (optional, at most 16, named as parameters): `{ pattern? }`, by
  default `^[A-Za-z0-9._/:@-]{1,200}$`. A trigger's template may name a
  declared field as `{fields.<name>}`; the value is the event's, validated.
  Whatever the pattern admits (`.*` included), a value longer than 200
  characters (code points), or carrying a control character, a line or
  paragraph separator, a bidi control, U+200B, U+2060, U+FEFF or a tag
  character, makes its event invalid, and the pattern is never run on one.
- **Patterns** are JavaScript regular expressions with the `u` flag (the flag
  JSON Schema's `pattern` uses), compiled once and always matched whole: the
  kernel wraps each as `^(?:…)$`. One that does not compile makes the source
  malformed.
- **`urlHosts`** (optional, at most 16): the exact lowercase hostnames an
  event's `url` may name. With none declared, an event's `url` is invalid.
  The allow-list lives here, never on an event. An event's `url` must also be
  printable ASCII with no space (`0x21`–`0x7e`) as written: percent-encode
  anything else.

**Containment.** A malformed `triggerSources` **never refuses the
capability**. It is not part of the manifest contract that spawn, discovery
and the lock check: they ignore it. It is validated only where a source is
used, by `trigger add`, a poll, `trigger test` and `trigger poll`, **per
source**: a malformed source fails only the triggers naming it
(`E_TRIGGER_SOURCE`, `details: { capability, source, pointer }`, the pointer
into the manifest), and a well-formed sibling keeps working. A malformed top
level (not an object, or more than 16 sources) fails every trigger naming the
capability. `oats capabilities show <name> --json` adds `triggerSources`,
exactly as declared, and, when the declaration has any, the problems a trigger
would get as `triggerSourceProblems: [{ source, pointer, message }]`
(`source` `null` for the top level); it never refuses the command. The
closed sub-schema is in
[`capability-manifest.schema.json`](capability-manifest.schema.json); what a
schema cannot say (a pattern compiles, `command` names a command, a default
matches its pattern) is checked at use only.

**Schema tooling.** The runtime ignores manifest keys it does not know, but
until this release the published `capability-manifest.schema.json` was closed
at the top level (`additionalProperties: false`). A tool validating a manifest
against an older copy of the schema flags `triggerSources`: the repository's
own `validate-project`, the package dry-run checks, a provider's CI that pins
the schema. Validate against this release's schema, or declare the key once
your tooling uses it. A provider declaring `triggerSources` does not need to
raise `compatibility.oats`: every workspace-model kernel ignores the key, and
only the host that runs a trigger naming the source needs this release.

**Invocation.** A poll runs the command's script with `node`, from the
capability's directory in the deployment's verified module store (the
capability at its resolved commit, digest-verified, for a member capability
as for a package one), with the command's words after the script as
arguments and no shell. The host tick runs it through a child `oats trigger
poll <id> --run-source --max-age 600`; a person, through `oats trigger poll
<id> --run-source` or `oats trigger test <id> --run-source`. Those
**execute the capability's source command** whatever the host's trust and
the trigger's `runsOn` say, and so only with `--run-source`: without it they
are refused (`E_TRIGGER_SOURCE_RUN`) before anything of the capability runs
or is written. The flag is caller intent, never trust consent: see
[schedules.md](schedules.md#capability-sources). A poll records nothing on
its own; the tick records what it folds.

**Request** — one JSON document on stdin, with exactly these keys:

```json
{"schemaVersion":1,"phase":"poll","capability":"acme.graph","source":"harvest-branches","trigger":"local/harvest-review",
 "params":{"prefix":"harvest/"},"settings":{"store":"~/.graph"},
 "input":{"context":{"kind":"workspace","workspace":"github.com/acme/agents","deployment":"/srv/acme",
                     "soul":"graph-reviewer","host":"kb-bot-server"}}}
```

- `trigger` is the qualified trigger id.
- `params` are the trigger's, with the declared defaults applied (a parameter
  with neither a value nor a default is absent).
- `settings` is the merged provider payload the trigger's soul resolves for
  the capability.
- `host` is this host's `host.name`, or `null`.

**Environment:** the one a `--soul` [readiness check](#readiness-check-bindingcheck)
gets, for the trigger's soul: every ambient `OATS_*`, `OAS_*` and `PI_*`
variable removed, the rest inherited, and the kernel's `OATS_CAPABILITY`,
`OATS_SETTINGS`, `OATS_SETTINGS_ORIGINS`, `OATS_CLI_BIN`, `OATS_NODE_BIN`
(the node to write into anything that outlives the run, as hooks get it),
`OATS_WORKSPACE`, the team variables, `OATS_AGENT`, `OATS_SOUL_ID` and
`OATS_SOUL`. There is no
`OATS_INSTANCE` or `OATS_INSTANCE_HOME`, and the kernel passes no credential.
Under the host timer, the inherited environment is the timer's (only `PATH`
and `OATS_HOME_DIR`): keep the source's login in its own store under `HOME`,
not in an exported variable.

**Answer** — exit 0, and exactly one JSON document on stdout, at most 1 MiB
(whitespace around it is fine; progress text is not):

```json
{"schemaVersion":1,"phase":"poll","capability":"acme.graph","source":"harvest-branches","ok":true,
 "result":{"events":[{"key":"harvest/x:9f2c41d","subject":"harvest/x","event":"opened",
                      "url":"https://graph.example.org/x","fields":{"graph":"kb","branch":"harvest/x"}}],
           "skipped":[{"subject":"harvest/y","why":"not judged yet"}]}}
```

- **The envelope** has exactly `schemaVersion, phase, capability, source, ok,
  result`; `schemaVersion`, `phase`, `capability` and `source` echo the
  request. `result` is `{ events, skipped? }`, exactly.
- **A refusal** is `{…, "ok": false, "error": { "code", "message"? }}`.
- **An event** is `{ key, subject, event, url?, fields? }`: the rules are in
  [schedules.md](schedules.md#capability-sources). An invalid event is
  dropped alone; the others go on.
- **`skipped`** (optional) is `[{ subject, why }]`: what the source looked at
  and chose not to list, shown in `trigger status` and `trigger test`.

| Outcome | `E_TRIGGER_POLL` `details.cause` | recorded |
|---|---|---|
| nonzero exit or a signal | `exit` | nothing; pending events kept |
| not exactly one JSON document, unknown keys, a wrong echo, a malformed `result`, over 1 MiB | `result` | nothing |
| more than 500 events, or more than 100 skipped | `too-many-events` | nothing |
| over 30 s (killed) | `timeout` | nothing |
| `ok: false` | `refused`, with `details.source: { code, message? }` | nothing |
| the soul does not resolve | `resolution` | nothing |
| the trigger's meaning does not hold | (`E_TRIGGER_SOURCE` / `E_TRIGGER_INVALID`) | nothing; the source does not run |

**Your text is untrusted.** A skipped item's `why`, a refusal's `message` and
its `code` are never composed into a task or any kernel sentence. They are
kept only in fields that name the source and printed under `source says:`,
capped (`why` 200 characters, `message` 500, `code` 128) and with every
control character, line or paragraph separator, bidi control, U+200B,
U+2060, U+FEFF and tag character replaced by U+FFFD. What a task may carry
(`{subject}`, `{key}`, `{url}`, `{fields.<name>}`) is refused rather than
replaced: an event whose `url` is not printable ASCII, or whose field value
is longer than 200 characters or carries one of those characters whatever
its pattern admits, is an invalid event.

**Time.** A source gets at most 30 s and is killed after that; the tick's
whole poll, resolution included, gets 35 s, and polls run only while they can
end within 50 s of the tick's start. Answer from a cache or a quick query: a
source slower than that should cache.

## Session providers (`sessionProviders`)

A kernel that lists the feature `session-providers` in `oats version --json`
has this contract. tmux is the kernel's own session backend. A capability can supply another one, a
**session provider**: the instance's agent then runs wherever the provider
runs it (a thread of another product, a remote runner), and the kernel reaches
it through four of the capability's own commands. The kernel keeps what a
backend must not own: the receipts and the authority check, the lifecycle
claims, the refusals and the JSON answers. What an operator sees is in
[execution-targets.md](execution-targets.md#session-providers).

```json
"commands": { "session-launch": "bin/session.mjs launch", "session-inspect": "bin/session.mjs inspect",
              "session-input": "bin/session.mjs input", "session-stop": "bin/session.mjs stop",
              "session-inspect-many": "bin/session.mjs inspect-many" },
"sessionProviders": {
  "bb": {
    "description": "Runs the agent as a bb thread",
    "wire": "1.3",
    "harnesses": ["claude"],
    "commands": { "launch": "session-launch", "inspect": "session-inspect", "input": "session-input",
                  "stop": "session-stop", "inspectMany": "session-inspect-many" }
  }
}
```

- The **name** is 1 to 40 lowercase letters, digits and dashes, starting with
  a letter or digit. `tmux`, `session-provider` and `herdr` are reserved. It
  is what `--backend` takes, and what a hook reads in `OATS_BACKEND`. At most
  16 providers.
- **`commands`** names `launch`, `inspect`, `input` and `stop`, and optionally
  `inspectMany` and `check`. Each value is a key of the manifest's
  `commands`.
- **`harnesses`** lists the harnesses the provider runs (1 to 16 names). A
  spawn or a start on another one is refused `E_BACKEND_HARNESS`.
- **`description`** is optional: one line of at most 200 characters.
- **`launchChoices`** is optional: the choices of one launch that you take,
  by name ([Launch choices](#launch-choices-launchchoices)).
- **`wire`** is the version of this wire the provider speaks: `"1.3"`. The
  kernel calls only a provider that declares its own version. One that
  declares another, or none (a provider written before the key: wire 1.2),
  is refused `E_BACKEND_WIRE`, naming both versions, before anything is
  created, recorded, stopped or started: a spawn, a start, a stop (an
  operator's and the host's) and an input alike. Its homes' sessions read
  unavailable, and are never recorded as stopped by a provider that was not
  asked. A retire of such a home cannot ask it either: it goes on when no
  process works in the home, with a warning that names the provider's own
  tooling. Every request carries the kernel's version (`"wire"`), so refuse
  a request that carries none or another, with the same code.
- No other key.

<a id="launch-choices-launchchoices"></a>
### Launch choices (`launchChoices`)

A kernel that lists the feature `launch-choices` in `oats version --json` has
this. A launch choice is a choice a person makes for one launch that only
your provider understands: a reasoning level, a service tier. **The kernel
knows no choice's meaning and no value's.** It checks that the home's
provider declares the name, records the value, and hands it to you as data.
The next such control costs you a manifest line and your own handling, and
the kernel nothing.

```json
"sessionProviders": {
  "bb": {
    "…": "…",
    "launchChoices": {
      "reasoning-level": { "description": "How hard the model thinks before it answers" },
      "service-tier": { "description": "Which service tier the session asks for" }
    }
  }
}
```

- **Declared.** At most 8 choices. A name is 1 to 40 lowercase letters,
  digits and dashes, starting with a letter. Each has a `description` and no
  other key: one line of at most 200 characters, safe text (no control or
  bidi character). A client may show it as text; nothing parses it. A
  declaration outside these rules makes the provider malformed, as any other
  problem in it does (Containment, below).
- **Chosen.** `oats spawn`, `oats session start` and `oats session restart`
  take `--launch-choice <name>=<value>`, any number of times, each name
  once. A value is 1 to 40 lowercase letters, digits, underscores and
  dashes. Values are data: they are argv elements wherever a command line
  is made, never a shell's words.
- **Handed to you.** The planned launch your `check` is asked about, and
  your `launch` input, carry `"choices": { "<name>": "<value>" }`, present
  only when at least one is chosen, in the order you declared the names.
  You get only names you declared. **Refuse in your `check` a value you do
  not take**, with an `E_BACKEND_*` code: the kernel does not know your
  values, and a restart's check runs before its stop.
- **Recorded.** A spawn's choices are kept in the home's launch record and
  reused by a later plain start or restart. A flag replaces that name's
  value. The reserved value `default` clears a recorded choice
  (`--launch-choice reasoning-level=default`): your own default then
  applies. `default` is never recorded and never passed to you, so never
  take a value spelled `default`.
- **Refused, never dropped.** A choice reaches your launch or the command is
  refused `E_BAD_ARGS`, before anything is created, stopped or started:
  - a name the home's provider does not declare (the refusal names the ones
    it does);
  - a tmux home: `the tmux backend takes no launch choices yet; for pi, the
    model's own :level sets its thinking`;
  - a recorded choice the provider no longer declares (another release of
    yours dropped the name): a plain start or restart is refused with the
    way to clear it (`--launch-choice <name>=default`), never started
    without it;
  - with `--resume`, which runs the recorded launch as it is.

  A routed spawn or start (`--server`) to a host that does not list the
  feature is refused `E_REMOTE_INCOMPATIBLE` before anything is sent.
- **Nowhere else yet.** A launch configuration, a soul, a host default, a
  schedule's job and a trigger's spawn carry no launch choice: only the
  three commands' flag does.
- **An older kernel refuses the declaration.** A kernel from before the
  feature reads a provider that declares `launchChoices` as malformed
  (measured on OATS 0.70.5): `--backend <name>` answers `E_BACKEND_UNKNOWN`,
  `capability <id> declares it malformed: session provider "<name>": unknown
  key "launchChoices"`, and `oats capabilities show` lists it under
  `sessionProviderProblems`. The capability itself still loads (a tmux spawn
  of its soul goes on). So a package that declares
  `launchChoices` raises its `compatibility.oats` to the release that lists
  `launch-choices`, and is pinned only once every host runs that kernel.
- **The downgrade cost.** A kernel moved back below `launch-choices` does
  not know the record's `choices`: it starts a home that holds recorded
  choices **without them**, and says nothing. That is the one place a
  choice can drop, and only by moving a kernel back; the rollout order
  above is what prevents it.

**Containment.** A malformed `sessionProviders` never refuses the capability:
it is validated where a provider is used. A problem inside one provider
disables that provider only, and `--backend <name>` then answers
`E_BACKEND_UNKNOWN` with the problem. `oats capabilities show <name> --json`
adds `sessionProviders` (as declared) and, when there is one,
`sessionProviderProblems: [{provider, pointer, message}]`.
[`docs/capability-manifest.schema.json`](capability-manifest.schema.json)
carries the same shape; that a verb names one of the manifest's commands is
checked by the kernel only.

**One name, one meaning.** A provider is selected among the capabilities of
the instance being spawned. Two of them declaring the same name is
`E_BACKEND_AMBIGUOUS`: compose only one.

### The call

Every call runs the **kernel's copy** of the home's capability, kept outside
the home, never the home's own copy
([What the kernel trusts in a provider home](#what-the-kernel-trusts-in-a-provider-home)):
`node <instances>/.oats-retirement/modules/…/<capability>/<script> <args>`. **Its working
directory is not the home** (it is the filesystem root): read the home from
the request (`input.home`) or `OATS_INSTANCE_HOME`, and leave
nothing of the call's own running in the home (the session's processes work
there; a helper of your command must not). OATS looks for
processes working in a home before it resumes a lost session and before it
retires the home, and a provider's call must never be one of them.

- **Environment:** what a lifecycle hook of the capability gets in that home
  ([Commands and hooks](#commands-and-hooks)): `OATS_INSTANCE`,
  `OATS_INSTANCE_HOME`, `OATS_SETTINGS` (the settings captured at spawn),
  `OATS_META`, `OATS_CLI_BIN` and the rest, with `OATS_EVENT=session` and
  `OATS_BACKEND=<name>`.
- **stdin:** one JSON request,
  `{ "schemaVersion": 1, "wire": "1.3", "phase": "session", "capability": "<id>", "provider": "<name>", "verb": "<verb>", "input": { … } }`.
- **stdout:** exactly one JSON document of at most 1 MiB, the same five header
  keys echoed, then `"ok": true, "result": { … }` or
  `"ok": false, "error": { "code": "E_…", "message": "…" }`. No other key.
  A refusal's code is `E_` followed by capitals, digits and underscores.
- **Exit status 0**, for a result and for a refusal.
- **Timeouts:** launch 120 s, stop 20 s plus the grace it is given, every
  other verb 20 s. The command is killed at its timeout.
- **Process group:** OATS runs each command in a process group of its own,
  and ends the whole group (SIGKILL) at the timeout, and when the `oats`
  command that ran a `launch`, an `input` or a `stop` was itself killed
  while it waited (the next stop, start, input or retire of the home does
  it, before it calls you again). A stop also waits for an `input` that is
  being sent, up to its timeout, before it asks you to `stop`. That group is
  recorded with its boot and process scope, and a later command ends it only
  in that same scope: a group recorded in another boot or PID namespace, or
  with no scope, is never signalled, and the call is reported as not ended.
  Once you have checked where it ran that it no longer runs, remove both of
  the call's records the report names (the call's `.json` and its `.group`)
  and the next command goes on. **Run your helpers inside that group and never detach
  them** (no `setsid`, no daemon): a helper that escapes it can start a
  session OATS has no record of.
- stderr is never read.

A call that does not end that way (another exit status, a signal, the
timeout, no or malformed JSON, a wrong envelope, a result that breaks its
verb's rules) is a **failed call**. A failed call is never read as an answer:
an inspect that failed is never "stopped".

| Verb | A failed call, or a refusal the kernel does not relay |
|---|---|
| `inspect`, `inspectMany` | `E_SESSION_UNAVAILABLE`; the status row reads `running: null`, `runtimeState: "unreachable"` |
| `check` | the readiness item reads `unknown`; a launch is refused `E_BACKEND_NOT_READY` |
| `input` | `E_SESSION_INPUT_FAILED` |
| `stop` | `E_SESSION_STOP_FAILED` |
| `launch` | `E_SESSION_START_FAILED` |

The kernel relays these refusals under the provider's own code: from
`launch`, any `E_BACKEND_*`; from `input`, `E_SESSION_PROMPT_OPEN` and
`E_SESSION_INPUT_QUEUED`. The message of any refusal is carried into the
kernel's, made safe to print and cut to 500 characters.

### launch

In:

```json
{ "home": "/abs/home", "instance": "dev-a", "harness": "claude", "model": "id-or-null", "yolo": true,
  "env": [ { "name": "OATS_INSTANCE", "value": "dev-a", "source": "kernel" },
           { "name": "AWEB_IDENTITY_HOME", "value": "/abs/…", "source": "capability", "capability": "oats.aweb" },
           { "name": "REGION", "value": "eu", "source": "launch-config" },
           { "name": "API_KEY", "value": "…", "source": "launch-config-reference", "secret": true } ],
  "unset": ["NAME"],
  "pathPrepend": ["/abs/home/.oats/bin"],
  "pathAppend": ["/abs/node/bin"],
  "args": ["--flag", "value"],
  "promptFile": "/abs/home/TASK.md",
  "previous": null,
  "sandbox": { "domains": [], "write": [ { "path": "/abs/deployment/.agents/events", "reason": "oats events" } ], "missing": [] },
  "trees": ["/abs/home/work", "/abs/home/.work-docs"],
  "protected": ["/abs/deployment/agents/dev/instances/.oats-retirement"] }
```

- `env` is every variable the launch sets, in the order a tmux launch sets
  them. `source` says where each comes from: `kernel` (the instance's
  identity, a trigger's event file), `capability` (a hook's `env`, with the
  `capability` that owns it), `launch-config` (a launch configuration's
  literal value) or `launch-config-reference` (a launch configuration's
  `fromEnv` or `fromFile`: a secret source, marked `secret: true`, its value
  read on this host).
- `unset` lists the names the launch removes: declared by a capability and
  left out of this launch.
- `pathPrepend` is the home's kernel shim directory. Put it first on the
  agent's `PATH`, so its plain `oats` is the kernel that launched it.
- `pathAppend` is the directory of the Node that runs the kernel. Put it last
  on the agent's `PATH`, so that its channel, its hooks and its `oats` find a
  `node` where nothing before it has one.
- `args` is the launch configuration's arguments, then the capabilities'
  launch arguments for the harness, as the words a shell would hand it
  (arguments the kernel cannot read as words are refused,
  `E_BACKEND_LAUNCH_ARG`, naming the capability). The kernel's own choices are never in
  it: they are `model` (null: the harness's default), `yolo` (`true`,
  `false`, or `null` when nobody chose) and the prompt.
- `promptFile` is the home's `TASK.md`: the briefing a fresh conversation
  starts on.
- `choices` (feature `launch-choices`) is the launch's choices,
  `{ "<name>": "<value>" }`, of names you declared
  ([Launch choices](#launch-choices-launchchoices)). The key is there only
  when at least one is chosen.
- `previous` is the endpoint of the session a start or a restart replaces;
  `null` for the home's first launch. The kernel has asked you to stop it
  just before, always (a restart's stop, once more for a home OATS had
  stopped, and for a session you answered as gone too: an input that reached
  it since may have had you restart it).
- `sandbox` is what you may widen your harness's sandbox by, and nothing
  else: [Sandbox allowances](#sandbox-allowances-sandboxdomains-the-launch-inputs-sandbox).
- `trees` is the home's trees, as absolute paths: `<home>/work`, always and
  first, then every extra tree of the home (`oats worktree add`). An extra
  tree is what Git itself says is one, a registered linked worktree of a
  repository outside the home, read with the kernel's own hardened Git;
  nothing in the home's `instance.json` names a tree. A provider that runs
  its harness in a sandbox keeps each tree's `.git` pointer, and the
  `config` and `hooks` of its Git directory and of its common directory,
  unwritable from the session, and refuses a launch it would sandbox without
  `trees`. One limit to know: the list of a repository's worktrees is in its
  common Git directory, so a session that can write there can take a tree
  off the list, and that tree is then no longer sent. `<home>/work` always
  is.
- `protected` is the kernel's own state for this home, as absolute paths of
  directories: **paths a sandboxed agent must never write, and that a
  provider must not block reading or executing.** Today it is one entry,
  `<instances>/.oats-retirement/`, which holds the kernel's copies of the
  home's modules (what it runs, and what the home's hooks hand the harness
  to run), the receipts, the lifecycle claims and the records of provider
  commands in flight
  ([What the kernel trusts in a provider home](#what-the-kernel-trusts-in-a-provider-home)).
  The kernel makes each directory before it asks you anything, so one that
  is missing is a fault, not a first launch. It is never derived from the
  home. A provider that runs its harness in a sandbox denies writes to each
  entry, leaves it readable and executable at the same path, and refuses a
  launch it would sandbox when `protected` is absent or an entry is not an
  absolute path of a directory. (`trees` and `protected` were added to wire
  1.3 without a new version only because no release carries a provider yet.)

**A provider that cannot carry an env entry, an argument or `unset`
refuses, naming it** (`E_BACKEND_LAUNCH_ENV`, `E_BACKEND_LAUNCH_ARG`). It
never drops one silently, and it never stores a `secret` value where others
can read it.

Out: `{ "endpoint": { … } }`. The endpoint is a JSON object whose canonical
JSON is at most 4 KiB (4096 bytes). **It names one session: answer an
endpoint you never answered before for that home** (a new thread id, not a
locator a later session takes over). The kernel stops a session by its
endpoint, also after a newer one was launched. The kernel records it as given, in the
home's `instance.json` and its receipt, and hands it back on every call. It
holds **locators only, never a credential**.

The kernel refuses, before anything is created, a launch configuration that
declares `executable` for a provider backend (`E_BACKEND_LAUNCH_ARG`): the
provider runs the harness itself.

### inspect and inspectMany

`inspect` in: `{ "home", "endpoint" }`. Out:
`{ "present": true|false, "state": "unknown"|"shell"|"stopped", "running": true|false|null, "open"?: { "label", "url" }, "activity"?: "working"|"idle"|null }`,
exactly those keys.

| The session | present | state | running |
|---|---|---|---|
| a turn or a start is in progress | true | `unknown` | true |
| there, and the provider cannot tell a live idle session from a settled one | true | `unknown` | null |
| gone: missing, deleted, or in error with nothing running | false | `stopped` | false |
| the harness ended and something else holds the session, as a terminal left at its shell | true | `shell` | false |

A session that is not there (`present: false`) is `stopped` and runs nothing:
any other answer with `present: false` is outside the table, and is read as
no answer (unavailable), like a word outside the contract.

Map only what the product shows; never infer. **A session that is gone on a
home OATS did not stop is a lost session**: OATS resumes it through `input`,
under its cap ([below](#what-the-kernel-does-around-the-verbs)). So answer a
session whose run ended in error as gone, not as `shell`, when your product
restarts it on the next input. `open` is what a client may
show instead of a terminal: a one-line `label` of at most 100 characters and
an `http` or `https` `url` of at most 2000, without credentials.

`activity` (optional; feature `status-activity`) is the turn fact, read live
from your product at that call: `"working"` while a turn runs (it is
starting, running or stopping, or an input waits in its queue), `"idle"`
when the last turn ended and none has started, `null` when your product
does not say. The kernel relays it as the row's
[`activity`](desktop-cli-api.md#row-activity) wherever you answer the
session present, in a state other than `shell`, on a home OATS started,
whatever `running` is: answer `"idle"` for an idle session whose harness you
unloaded (`state: "unknown"`, `running: false`). A `shell` session's harness
ended, so its row carries no turn. It stores nothing,
so the value is as fresh as your answer; no act reads it. Without the key
the row reads `null`. Any other value is outside the contract, as is a
value other than `null` with `present: false`, and the answer is then read
as no answer.

**An optional answer key is added without a wire bump only when a kernel
that accepts it ships first and the provider's floor is raised to that
kernel.** The kernel reads an answer's keys exactly, and a provider cannot
tell per call which kernel asks. So the kernel release that accepts the key
(it lists the key's feature in `oats version --json`) is published first,
and the provider release that sends the key raises its `compatibility.oats`
to that kernel release: no provider release below that floor sends it. That
is how `activity` was added, and the rule for any optional answer key after
it.

**What it costs.** From the kernel release that lists `status-activity` on,
wire 1.3 accepts one more optional key. A kernel moved back below that
release while a provider that sends the key is in the homes (a newer
oats-bb) reads every row of that provider as unreachable (`running: null`,
`runtimeState: "unreachable"`): the answer has a key that kernel does not
know, and is read as no answer. Pins can move back, so move the provider
package back with the kernel.

`inspectMany` (optional) in:
`{ "homes": [ { "home", "instance", "endpoint" } ] }`, at most 200. Out:
`{ "results": [ … ] }`, one per home in the same order, each an inspect
result or `{ "error": { "code", "message" } }`. `oats status` calls it once
per group of homes that share the capability's module copy (the same
source, as each home's receipt records it),
the provider and the settings; the call's environment is the group's first
home's. Each entry is judged as one `inspect` answer would be. A batch that
fails or is not one result per home, and an entry that is neither a result
nor a refusal, fall back to that home's own `inspect`, never to "stopped".
Without `inspectMany`, status calls `inspect` per home.

**A home OATS stopped is read by its record, and you are still asked what
is there.** `oats status` includes a stopped home in your `inspectMany`
call, with the endpoint of its last session (beside the running homes of
its group, or in one call where none of your homes runs; never in an
`inspect` of its own): answer it as any other, by what is there. A session your product
started again without OATS (`present: true`, `running: true`):

- in a home an operator stopped, is reported on the home's row as running
  outside OATS. The row stays stopped, and the kernel acts on nothing else
  of that answer;
- in a home stopped with the host, which OATS means to run, reads running,
  and its resume adopts it
  ([below](#what-the-kernel-does-around-the-verbs)).

`oats instance upgrade` asks `inspect` once for a stopped home, to refuse an
upgrade under a harness that runs, and the resume of a home stopped with the
host asks it once before its notice. `oats session inspect` never asks you
about a stopped home.

**Answer `running` for a stopped home's session as exactly as you can:**
`true` only when its harness runs, `false` when you know it does not, and
`null` when you cannot tell. The kernel acts on `true` alone: with `null` a
home stays as OATS recorded it (no report, no adoption, and an upgrade goes
on), so a provider that answers `null` for every idle session never shows a
harness that was restarted and sits idle.

### input

In: `{ "home", "endpoint", "text" }`. Out: `{ "submitted": true, "verified": true|false }`
**only when the text was dispatched** to the session. `submitted` is never
`false` in a result: an input that was not dispatched is a refusal.

- A session with a prompt open (a permission prompt, a question) is not
  answered by an input: refuse `E_SESSION_PROMPT_OPEN` and send nothing.
  Otherwise any mail could approve a permission.
- An input the product queued instead of dispatching is not a submission:
  withdraw it and refuse `E_SESSION_INPUT_QUEUED`.

Both reach the caller as they are, with `ok: false`. The messaging broker
leaves such a mail unread; a scheduled wake records it not delivered.

### stop

In: `{ "home", "endpoint", "graceSeconds", "launchSent"?, "reason"? }`. Out: `{ "stopped": true }`.
`endpoint` is `null` when the kernel has no endpoint for a session you may
have started: a launch whose answer was lost, and a launch it sent whose
spawn or start ended before recording your answer (it was killed while you
launched). Then stop whatever live session is rooted at the home, and answer
`stopped: true` also when there is none. The input then also carries
`"launchSent": "<instant>"`, the time the kernel recorded for that launch,
when it has one: what the launch started was created at or after it, so you
can leave alone what was in the home's place before (a person's own session
there). **The kernel relies on this stop**: it is the only way a session
started by a killed spawn is ever stopped.

`"reason": "host"` is on every stop of a recorded session after which the
home stays stopped with the host: the stop that `oats host run`'s shutdown
gives, the stop the kernel asks again when the resume notice of such a home
failed without your refusal, the one it asks again when an input crossed a
stop with the host, and the recorded session's stop when the host's
shutdown settles a home that was stopped with the host already. A stop with `endpoint: null` never carries
it, at the host's shutdown either: it stops what a launch that was never
recorded started, which no resume brings back. No other stop carries a `reason` (an operator's, a restart's, a
start's, a retire's). An ordinary start of a home stopped with the host is
its person's own act: the kernel first records that stop as an operator's,
so the stop it then asks carries no `reason`, and a launch that fails
leaves the home stopped by OATS, with no resume owed through that session.
The kernel resumes that home later through `input` to this same endpoint, so
**leave a session stopped with `reason: "host"` able to take that input**: a
provider that archives or deletes what it stops does not do so for this one.
The key is optional and only read: never refuse a stop that lacks it (a
kernel before it sends none), and the result is `{ "stopped": true }` either
way. The wire version is unchanged.

### check (optional)

The provider's readiness. In: `{ "home": "/abs/home" | null, "soul": "<name>" | null, "settings": { … } }`:
a home, or, before any home exists, a soul; and, before a launch,
`"launch": { "harness", "model", "yolo", "args", "choices", "sandbox", "trees", "protected" }`, the launch that is
planned: the harness, yolo, the allowances, the trees and the protected paths as its launch input will
carry them, and in `args` the launch configuration's own arguments. **The
arguments a capability's hooks contribute are not in it**: the check runs
before any hook, and those reach the launch input only. **`choices`**
(feature `launch-choices`) is the launch's choices, as the launch input will
carry them, there only when one is chosen
([Launch choices](#launch-choices-launchchoices)). **`model`** (a kernel
that lists the feature `launch-model-and-check-warnings` in
`oats version --json`) is the model the launch input will carry, a non-empty
string, and is there only when the launch names one: with no key, the
harness is left to its own default, which the kernel does not know. So
refuse here a model your harness cannot resolve: a restart's check runs
before its stop, and a refusal at your `launch` comes after it. A kernel
without the feature never sends the key: its absence there says nothing
about the model. Out:
`{ "status": "ready" | "needs-configuration" | "authorization-required" | "unavailable", "problems": [ { "code", "message" } ], "warnings": [ { "code", "message" } ] }`
(`warnings` optional; no problem on `ready`). Say where a credential comes
from, never print it.

- `oats readiness` relays the answer as a `providers` item, the shape a
  binding check's answer has: for a home, its own backend's, required; for a
  soul, each provider its capabilities offer, not required (the soul can
  launch on tmux).
- **The kernel asks it before every launch, and before any hook runs** (a
  spawn's before its spawn hooks, a start's and a restart's before their
  launch hooks and before a restart's stop). A status other than `ready`
  refuses the launch: with the first problem's code when that is an
  `E_BACKEND_*` code, else `E_BACKEND_NOT_READY`, the message carrying your
  problems. A refused spawn runs no hook and leaves no home; a refused
  start or restart runs no hook and stops nothing. A check that fails or
  answers outside these words is not ready.
- **The `warnings` of a `ready` answer reach a person** (feature
  `launch-model-and-check-warnings`): the kernel relays each in the
  `warnings` of the spawn's, the start's and the restart's answer and of
  their previews, as one line that names your capability and the verb, with
  your code and your message as you gave them (the message made safe to
  print, at most 500 characters)
  ([desktop-cli-api.md](desktop-cli-api.md#relayed-check-warnings)). At most
  32 per launch are relayed, and fewer where the answer's own warnings
  leave less room (512 entries in all, four of them kept free). No client parses them: write each message as a
  sentence a person can act on. The warnings beside a status other than
  `ready` are not relayed: say what refuses the launch in `problems`.
- **A preview asks it too, with the same planned launch**, so that a launch
  you would refuse does not read clean in its preview. `check` must only
  read, and must answer for a home that is not there:
  - A spawn's preview (`oats spawn --preview`) hands you the home's
    **planned path, which does not exist yet**, `trees` with its one planned
    tree and `protected` by name, none of them made. Treat an absent home
    and absent files as absent, not as an error. Your environment is the
    spawn's too; `OATS_SOUL` and `OATS_LEVEL` may name directories that are
    not there yet. Your script then runs from
    your package's tree in the deployment's module store, as it does for
    `oats readiness --soul`, not from a home's copy. A refusal fails the
    preview with the code the spawn would be refused with, and nothing is
    created. You are given what is left of the preview's budget, and never
    more than the spawn gives its check. A provider that lives in a member module, which runs only from
    a spawned home, is not asked: the preview says so in its `warnings`.
  - A launch's preview (`oats launch-config preview --home`) hands you the
    home as a start would. A refusal is a failed `backend` item in its
    `preflight`.

### What the kernel trusts in a provider home

A provider may run its harness in a sandbox that still lets the agent write
its own home. The kernel that runs the home's hooks and your commands runs
outside any sandbox, as the operator, while that agent runs. So, for a home
on a session provider, **the kernel runs nothing that is in the home, and
takes no capability setting from it**:

- **The kernel keeps its own copy of the home's modules, outside the home,**
  at `<instances>/.oats-retirement/modules/<hash of the home>/<store>/<capability>/`,
  beside the home's receipt. The spawn makes it from the copies it
  materialised, once, before it asks you anything and before any hook of
  the spawn runs. Every lifecycle hook
  and worktree hook, every one of your commands, every capability's
  readiness check and every command or operation dispatched in the home is
  run from that copy, and the home's manifests are read there. The copies
  under `<home>/.oats/modules/` stay where they are, for the agent and its
  harness (its skills, what the harness runs inside its sandbox). The kernel
  never runs them, and reads nothing it acts on from them, so nothing the agent does to them,
  at rest or while the kernel is running a command, changes what the kernel
  runs. (A copy in the home that is checked and then run can be exchanged
  between the two by the session that writes the home. That is why the
  kernel keeps a copy instead of checking the home's.)
- **The receipt records the home's composition.** The home's receipt
  (`<instances>/.oats-retirement/baselines/`) carries `composition`: which
  store holds the kernel's copies, which modules the home has and where each
  came from, and the capability rows the spawn resolved from the deployment
  (each capability's settings, their origins, its level, and its hook
  commands, which name the kernel's copy).
- **A capability's settings and hook commands are the receipt's.**
  `OATS_SETTINGS`, `OATS_SETTINGS_ORIGINS`, which hooks a capability has and
  the command of each come from the receipt's rows, never from
  `instance.json` (`capabilityRuntime`, `capabilities`, `providers`, the
  settings recorded with each launch contribution) nor from a rollback
  marker. A capability the home's record adds is no capability of the
  home, at a launch, at a retire and at an upgrade alike.
- **Retirement removes the kernel's copy** with the home, and so does the
  rollback of a spawn that fails. A home that is kept (a retire that could
  not finish, a quarantined spawn) keeps its copy, so that its cleanup can
  run. A spawn takes away whatever an earlier home left at its path, the
  receipt and the copies, before anything reads them.
- **An upgrade** (`oats instance upgrade`) makes the kernel's copies for the
  upgraded home in a new store beside the old one, before any upgrade hook
  runs: each moved module from the upgrade's staged copy, once that is found
  to be the one the upgrade verified against the lock, and every other
  module from the kernel's own current copy. Each upgrade hook runs from the
  kernel's copy. The receipt is then written once, naming the new store and
  the new rows together, and keeping the pair it replaced as `previous`.
  **An upgrade that fails or is interrupted before that write leaves the old
  copy and the old capability rows, together**; after it, the new ones.
  There is no moment at which the rows name one version and the kernel runs
  another. A store is removed only once a move is complete, after the
  receipt's write: the one before the previous. A move that fails after
  that write and is rolled back puts the earlier receipt back whole, from
  the kernel's own memory of it and never from a copy kept in the home,
  with the stores it names still there.
- **An undo** (`oats instance upgrade --undo`) writes the receipt once,
  naming the previous store and the previous rows again; the newer store is
  removed after that write. The hook an undo runs is the kernel's previous
  copy's. The home's own copies are restored from what the home kept, as
  for every home: they are the agent's. One previous move is kept, so one
  undo is possible.
- **An upgrade that was interrupted is not resumed** for such a home: its
  journal is in the home, where the agent can write. The kernel's side is
  whole either way (the old pair, or the new one once the receipt was
  written); the home's own copies may be half moved, which
  `moduleCopy.homeCopy` on its status row then says. Such a home is not
  started again: the remedy is to retire it and spawn it again. The upgrade
  takes its module set and each module's source from the receipt: a module
  only the home's record names refuses it.
- **When the kernel has no copy.** A home whose receipt has no
  `composition` (a kernel from before this spawned it), or whose kernel
  copy of a module is gone, runs nothing of that module. The call is
  refused with a sentence that names the module; a read (`oats session
  inspect`, a status row, the sweep's plan, readiness) shows the home
  **unavailable** (`E_SESSION_UNAVAILABLE`; `running: null`,
  `runtimeState: "unreachable"`), never stopped; a hook of that module that
  an event has, and that cannot run, counts as a failed required hook, so a
  retire names it and removes the home only with `--force`. The home's own
  copy is never run in its place. The remedy is to retire the instance and
  spawn it again: with `--force` for a home whose receipt has no
  `composition` (none of its retire hooks can be identified), and for one
  that lacks the kernel's copy of a capability that has a retire hook; a
  plain retire where that capability has none.
- **What `oats status` and drift report.** The drift rows (`modules`) read
  the home's own record of which modules it holds, from where and at which
  version, as for every home. A provider home's status row also carries
  `moduleCopy`: that the kernel runs its own copy (`runs: "kernel-copy"`),
  and whether the home's record of its modules is the kernel's
  (`homeCopy: "same" | "differs"`, with the modules that differ). That
  compares records, not files: `oats readiness --home` compares the files
  (`kernelCopies.differing`). Both are added, optional keys
  ([desktop-cli-api.md](desktop-cli-api.md)). After an upgrade both are the
  new version. After an upgrade that was interrupted between moving the
  home's copies and writing the receipt, drift can say `current` while the
  kernel still runs the earlier copy: `moduleCopy.homeCopy` then says
  `differs`, naming the modules.

Your own part, if you sandbox: **keep `<instances>/.oats-retirement/`
unwritable from the session**, by the harness's shell and by its file tools
alike, and **keep it readable, and its `modules/` executable**, from the
session, at the same path: a hook records paths of its own files there for
the harness to run (as `oats.core`'s launch hook hands Claude Code the
script its hooks run), and the harness runs them inside the sandbox. The
launch input names the directory in `protected` ([launch](#launch)). The
directory holds the kernel's copies of the modules, the receipts (the
composition above, the session's endpoint), the lifecycle claims and the
kernel's records of provider commands in flight. A session that can write
there can make the kernel run anything. The kernel cannot check this for
you: it does not run your sandbox.

What this does not cover: other fields of `instance.json` still reach hooks
and your commands (the recorded teams, the harness, the soul directory,
`OATS_META`, and the recorded launch: its harness, its arguments and
environment, and the launch arguments and environment names each
capability's hooks contributed). Nothing here makes a provider's sandboxed
mode a security boundary between an agent and the operator's account.

**For a capability's author.** In a provider home your hooks and commands
run from the kernel's copy of your capability, not from
`<home>/.oats/modules/<your capability>/`. Find the home by
`OATS_INSTANCE_HOME`, never by your own location, and never write beside
your own code: what your code writes belongs in the home. A file of your
own that you find by your own location is the kernel's copy of it. When a
hook hands such a path to the harness (as `oats.core`'s launch hook hands
Claude Code the script its hooks run), the harness runs what the kernel
keeps, which the agent cannot rewrite where the provider keeps that
directory unwritable. The path changes at an upgrade (the copies move to a
new store), so write it again at every launch, as a launch hook does.

A tmux home is unchanged, and why: its agent already runs unsandboxed as
the operator, and can do directly whatever a module it rewrote could. Its
receipt gains no key, the kernel keeps no copy of its modules, and they are
run from the home as before.

Every Git the kernel runs over a provider home's trees, or over their
repository, runs with the repository's hooks and its file monitor off
(`-c core.fsmonitor=false -c core.hooksPath=/dev/null`): the reads and a
retire, as for every home, and also the spawn's `git worktree add`, its
rollback, and `oats worktree add` and `remove`.

### Sandbox allowances (`sandboxDomains`, the launch input's `sandbox`)

A provider may run its harness in a sandbox. What an instance needs from
outside that sandbox is decided by the kernel, from the deployment's
configuration, and handed to the provider with every launch:

```json
"sandbox": { "domains": [ { "host": "app.example.org", "capability": "oats.aweb", "setting": "services" } ],
             "write":   [ { "path": "/abs/deployment/.agents/events", "reason": "oats events" } ],
             "missing": [ { "capability": "oats.aweb", "setting": "services", "team": "ops:acme.example", "defaultTeam": false } ] }
```

- **`domains`** are exact hosts (`host` or `host:port`, lower case; never a
  wildcard, a scheme or a path), each with the capability and the setting
  that asked for it. **Only the capability that fills the instance's
  messaging, knowledge or tasks slot can ask**, and only through its
  manifest:

  ```json
  "layer": "messaging",
  "sandboxDomains": [ { "setting": "services" }, { "setting": "registryHost", "optional": true } ]
  ```

  Each line names one of the capability's own settings. Its value is a URL
  (its host is taken), a bare host, or a map from team id to one of those,
  of which only the entries of the instance's own teams are read (the teams
  a spawn preview shows for the soul). A value that is set and gives no plain
  host refuses the launch, `E_BACKEND_SANDBOX_HOST`, naming the capability
  and the setting. So does the line on a capability that fills none of the
  three slots: it is never dropped. `"optional": true` says the session
  works without that host.

  A line may instead name a file: `{ "settingFile": "<setting>", "urls":
  "<JSON pointer>" }`. The setting's value is the path of a JSON file of the
  deployment, and each string at the pointer (one segment may be `*`: every
  key, every element) that is a URL or a git remote (`git@host:path`) gives
  its host. The file is the deployment's own: inside the deployment, never
  inside an instance home or a path the allowances make writable, reached
  through no symbolic link anywhere along its path (otherwise
  `E_BACKEND_SANDBOX_HOST`); a regular file with one name (a file that has a
  second hard link when it is read is not read; keep the file where a
  session cannot link or write it) of at most 64 KiB, strict JSON, at most
  16 hosts. An absolute path may spell the deployment's own directory
  through a link; from the first place it enters the deployment, no link is
  allowed. A file that is missing or is none of that gives no host,
  is named in the answer and in readiness (`unread`), and the launch goes on.
  **A host of a general forge opens that whole forge to the agent**, not
  only the repository named: say so where you document your line.
- **`write`** are exact absolute paths, the kernel's own, never a
  capability's: the deployment's events directory, where `oats instance
  attention` appends. The kernel creates each before your launch: an
  allowance on a path that does not exist does not let a sandboxed agent
  create it. Each is a real directory at exactly that path: one reached
  through a symbolic link refuses the launch (`E_BACKEND_SANDBOX_HOST`).
- **`missing`** is always there, `[]` when nothing is missing: what a line
  names and the deployment's configuration does not hold. `team` is the id
  of a team of the instance with no entry in a map, or `null` for a setting
  with no value at all. `defaultTeam` is `true` on the row of the soul's
  default team and on a row with `team: null`, `false` on another team's.
  A row of an optional line carries `"optional": true`. The kernel adds no
  host for these and refuses nothing.

**Nothing else adds a host or a path:** not hook output, not an environment
variable, not a launch argument, not a task. A setting given to one spawn
(`oats spawn … --provider <capability> <setting>=…`) is such an argument: a
spawn that gives a setting a `sandboxDomains` line names is refused
(`E_BACKEND_SANDBOX_HOST`), so that no host comes from it and the next start
does not quietly resolve another. The values come from the
deployment's configuration as a spawn preview resolves it (the workspace,
the deployment's own settings, the soul's payload), **never from a file in
the instance home**, which a sandboxed agent can write.

**What the provider does with it** is its own rule, because only it knows
whether it sandboxes this launch: widen the sandbox by exactly `domains` and
`write`; **refuse a launch you would sandbox** when `missing` holds a row
that is not optional and whose `defaultTeam` is `true` (the other rows are
for your readiness: say what the agent cannot reach), or when `sandbox` is
`{ "unavailable": "<why>" }`
(below), with an `E_BACKEND_*` code; write nothing for a launch you do not
sandbox. Answer those refusals in `check` too, which is handed the planned
launch (`"launch": { "harness", "yolo", "args", "sandbox" }`, absent on a
readiness read): the kernel asks it before any hook runs and before a
restart stops anything.

**A start or a restart of an existing home** resolves the deployment's
configuration again, for the home's soul, **without reaching any remote**:
the workspace and each repository are read **as this host last read them**
(the commits any `oats` command that reads the workspace last saw here, from
this host's cache), and the deployment's own `oats-local.yaml` and lock as
they are now. So a launch never waits on the network or fails with it; a
setting a person or a setup command writes to `oats-local.yaml` reaches the
home at its next launch; and a change committed to the workspace reaches it
once a command on this host has read the workspace (`oats status`, a spawn
preview). A soul disabled for spawning on
this machine (`souls.disabled`) still has its homes' allowances. **Which
deployment and which soul that is comes from where the home is, never from
what is in it**: the deployment is the
directory four levels above the home (`<deployment>/agents/<agent>/instances/<instance>`,
as its real path) and must hold its own `oats-local.yaml`; the soul is the
one the workspace offers whose agent directory is `<agent>`. The home's
`instance.json` decides neither. Hosts are taken only for capabilities that
are also the home's modules, as the home records them: that record can only
leave a host of the deployment's list out, never add one. A slot's provider
of the deployment that is not one of them adds none and is named (`skipped`,
and a warning of the start). When
the deployment's configuration cannot be resolved (a member repository that
this host's cache does not hold, a soul the workspace no longer offers, two
souls of the workspace that share the home's agent directory (the same bare
name: rename one, or take one out of the workspace), a home whose real
path is not under a deployment because its agents root is reached through a
link), the launch input
carries `"sandbox": { "unavailable": "<the cause>" }` in place of the three
lists, and the kernel refuses nothing: a provider that would sandbox the
session does.

`oats spawn --preview`, a start's and a restart's answer and `oats readiness
--home` list each host with who asked for it and each path with its reason.
A host taken from a map is listed with its team: a team the instance **may
join** (one the deployment allows its soul), which is not to say it has
joined it. The launch input carries no team.
A tmux launch has no `sandbox`, and reads no `sandboxDomains`.

**A kernel from before session providers ignores `sandboxDomains`**: it
neither refuses the manifest nor acts on the line. The line costs an older
deployment nothing and gives it nothing.

### Requirements by backend (`requires[].backends`)

A harness-package requirement (`requires: [{ harness, package, … }]`) is for
the harness install on this host. A row may say which backends it is for:
`"backends": ["tmux"]`, `["session-provider"]` (any session provider) or
both. Without the key it applies to every backend, a provider's launch
included, where it is probed on this host. It is a key of its own, never
inside `when`, whose keys are the capability's settings. A kernel without
`session-providers` knows no such key and applies the row to every launch:
a package that uses `backends` raises its OATS floor to a kernel that lists
the feature.

### What the kernel does around the verbs

- **Stop stays stopped.** At every OATS stop (`oats instance stop`, a
  restart's stop, a retire, `oats host run`'s shutdown) the kernel records
  `stoppedAt` in the home's receipt **before** it calls `stop`, and a start
  clears it. While it is set, inspect answers stopped (`present: false`,
  `running: false`) without calling the provider, the status row of a home an
  operator stopped is stopped whatever the provider answers (a live harness
  there is reported beside it, as `outsideOats`, and changes nothing), and
  every input (a
  person's `oats session input`, a scheduled wake's delivery, a client, the
  messaging broker) is refused `E_SESSION_NOT_RUNNING` before any call. A
  provider whose product restarts a session on its next input can rely on
  this. A due wake to such a home starts it instead, unattended, as a
  person's `oats session start` does: your `check`, your `stop` asked once
  more, the launch hooks, then `launch` with `previous`, a new session
  ([schedules.md](schedules.md#kinds); a kernel that lists the feature
  `wake-starts-provider-home`). A home stopped with the host is not started
  that way.
- **Hooks first.** The capabilities' spawn hooks (at a spawn) and launch
  hooks (at a start or a restart) run before `launch`, as before a tmux
  window, with `OATS_BACKEND`.
- **Retire** records `stoppedAt`, calls `stop`, then runs the retire hooks
  and removes the home. The retire hook is not handed the endpoint: a
  provider that archives its session finds it by the home.
- **A launch that fails** leaves the home as it was (stopped, or never
  launched; a spawn is rolled back). When its answer was lost, the kernel
  calls `stop` with `endpoint: null` first.
- **A launch that was sent and never recorded.** The kernel writes in the
  home's receipt that a launch is being sent, right before it calls you, and
  takes that away when it has recorded your endpoint. A spawn or a start
  that is killed while you launch leaves it there: the home then reads as
  unknown, and the next stop, start or retire first calls `stop` with
  `endpoint: null`.
- **Which stop it was** is on the home's stop receipt: `oats host run`'s
  shutdown is a loss that the sweep resumes, an operator's stop is the
  intent that keeps the home down. The kernel tells you the first with
  `reason: "host"` on its stop ([stop](#stop)); it never reads that from you.
- **A home stopped with the host whose session runs again** (you answer it
  there, with `running: true`: a person's message reached it, or it came
  back) is one OATS means to run. Status reads it running from your
  answer, and the resume adopts it: the stop is cleared and **no resume
  notice is sent into a session that already runs**.
- **A lost session is resumed through `input`.** A home whose session you
  answer as gone, and that OATS did not stop, is resumed by the sweep with
  one notice, and any other input to it is a resume too. The kernel counts
  each against the home's cap before it calls `input` (at most 3 in an hour,
  within one boot), refuses at the cap with `E_SESSION_NOT_RUNNING` without
  calling you, and first waits (a resume) or refuses (an input) while a
  process still works in the home. So an `inspect` precedes every `input` to
  a home OATS did not stop, and one precedes the resume notice of a home
  stopped with the host, which is sent when you answer the session gone or
  cannot say.
  An input you refuse (`ok: false`: nothing was sent) is not counted. One
  whose call fails or answers outside the rules stays counted: you may have
  restarted the session on it.
- **`stop` is idempotent.** The kernel calls it again wherever it needs the
  session gone: an operator's stop of a home that is already stopped (how a
  stop you did not confirm is finished), a start of a stopped home before
  its launch, and after an input that crossed a stop (an input holds no
  claim: when a stop or a restart lands while one is being sent, the kernel
  asks you to stop that session again and does not deliver the input,
  whatever you answered to it, a refusal included). After a restart it asks
  that only when the new session has another endpoint: where you hand a
  restart the same locator again, that locator is the new session's, and the
  kernel tells the two apart by its own record of the start. An input that
  is in flight when a start begins its launch is such a crossing too.
  Answer `stopped: true` for a session that is already stopped.
- **A spawn holds the home while you launch.** From before the home can be
  acted on until your launch's endpoint is recorded (or the spawn is undone),
  the spawn holds the home's lifecycle claim: a stop, a start or a retire
  that arrives meanwhile is refused as busy, never answered as if there were
  nothing to stop.
- **Nothing of your endpoint leaves the host.** A status row carries the
  capability and, on its own host only, the endpoint's `threadId` when it
  is a string; the endpoint is on local inspect, spawn and start answers.
  `open` is relayed: make its `url` one a viewer may open, never your API's
  address off its host, and put no token in either.
