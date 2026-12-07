# Evidence packet: aweb.core probe at 375ded6e

> **Revision 2 (sanitizer only; no evidence changed).** Revision 1 (orphan commit 67fb03b) left one person's
> name in place: the login name, in the LOGNAME value of `raw/live-20261207T154911Z-08131a/harness-env.json`.
> Revision 2 is the same 188 raw files from the same sources (the same runs, nothing re-run), passed through a
> revised `raw/scripts/sanitize.mjs`. It changes 20 files, and each change is a redaction:
> - the user id in 18 files' tmux socket paths;
> - in `harness-env.json`, LOGNAME, `__CF_USER_TEXT_ENCODING` and the user id;
> - the sanitizer script itself.
>
> No host, computer or full name appeared in revision 1. The scan for each of them, and for the login, the uid
> and the git identity, finds none in revision 2.

- **Probe head:** `375ded6e5a95266d311211fe2632bd7fe5dd94a5`, branch `agents/core-briefings-developer-aweb-core-probe`. No PR.
- **Kernel under test:** that head (0.71.0, a scratch version).
- **Packages:** a local scratch package repository with `oats-package/` at its root. Its tags prove **no release**:

| Tag | Commit | Package tree | Content |
|---|---|---|---|
| `v1.32.0` (PRE) | `502058e3` | `de177245` | before #414: oats.core 2.17.0, no workBriefing |
| `v1.32.9` | `6cd7dae8` | `3a65d153` | PRE with oats.setup at 9.9.9; the core is unchanged |
| `v1.33.0` (P1) | `a79142eb` | `e36e9c4d` | the probe head's own package tree: aweb.core 3.1.0 (floor `>=0.71.0-0`) and the oats.core 3.1.0 copy |
| `v1.33.1` | `8f6b9f19` | `b2563cd3` | P1 with both cores at 3.1.1, so an upgrade has something to move |

**Placeholders.** Every file here went through `raw/scripts/sanitize.mjs`:
- `<home:NAME>` is an instance home and `<dep>` the deployment.
- `<kernel:NEW|K414|OLD>` is a kernel entry point and `<node>` the node binary.
- `<waiting-dir>` is the waiting emitter's marker directory.
- `<tmp>` is the system temporary directory, and `<tmux>` the probe's private tmux directory.
- `<probe>` and `<scratch>` are the probe's scratch, `<developer-home>` the developer instance's home, and `<user-home>` the host user's home.
- The hash path of the kernel's module store is kept, under `<dep>/agents/<agent>/instances/.oats-retirement/modules/`.
- The only host-path-shaped strings left are the patterns inside `sanitize.mjs` itself.
- From revision 2, the names of the machine and of its person are replaced too:
  - `<user>`: the login name;
  - `<host>`: the host, computer and local host names;
  - `<user-name>` and `<user-email>`: the full name and the git identity;
  - `<uid>`: the numeric user id, in socket paths such as `tmux-<uid>`.
  - In an environment capture, the values of USER, LOGNAME, USERNAME, HOSTNAME, HOST, SSH_*, TERM_SESSION_ID, ITERM_SESSION_ID, `__CF_USER_TEXT_ENCODING`, XPC_*, SECURITYSESSIONID and DISPLAY become `<redacted>`.

**Isolation.**
- Each run used `env -i`, with a private HOME, OATS home, remote cache, git config and tmux socket. No login shell was run (`OATS_TEST_LOGIN_SHELL` points at a shell that does not exist).
- The harness `claude` is a stub (`raw/scripts/claude`). It records the environment the pane gave it, then stays in the foreground.

**Hook receipts.** A `NODE_OPTIONS=--require` logger (`raw/scripts/hooklog.cjs`) appends one line per run of a core hook script (`oats-core.mjs`) by any node: time, pid, `OATS_INSTANCE`, the event (argv), `OATS_LAUNCH_PREVIEW`, `OATS_EVENT`, `OATS_UPGRADE_PHASE`, and the script path. The `upgradePhase` field exists only in the fresh capture.

## Runs, and which files are original

| Run id | Time (UTC) | Head | What it is |
|---|---|---|---|
| `original-roundall-375ded6e` | 2026-12-07 15:33–15:36 | 375ded6e | **The original run** of the corrective round, as reported. Only its log survives (`roundall.log`): its homes were retired at the end, and its hook log was truncated by the next step of the same pass. |
| `cap-20261207T155000Z-8ea8b5` | 15:50:00–15:50:43 | 375ded6e | **A fresh capture** for this packet: its own instance names (suffix `8ea8b5`), its own hook log, every answer kept. **Not the original.** |
| `live-20261207T154911Z-08131a` | 15:49:12–15:49:17 | 375ded6e | The live Notification and Stop demonstration (below). |
| `attempt-failed-live-20261207T154824Z-a2f3cf` | 15:48:25–15:48:30 | 375ded6e | A first live attempt that set no claim. It ran the hook commands without the harness's environment, so the emitter correctly did nothing: it acts only when `OATS_INSTANCE_HOME` names its own home. Kept for the record. |
| `superseded-cap-20261207T154719Z-b3d6f5` | 15:47:20–15:48:04 | 375ded6e | An earlier fresh capture, replaced by `8ea8b5`. Its `steps.log` `exit=` column is wrong (a logging bug: the shell's `$?` was reset before it was read), and its hook log has no `upgradePhase`. Its answers (`out/*.json`) are correct. Kept, not used. |

## 1. d9: a new aweb.core home (P1 → v1.33.1)

| Item | Status | File | Lifecycle stage | Package |
|---|---|---|---|---|
| retained `.claude/settings.json` after the final start | original **MISSING** (the home was retired with the original run; never copied) | n/a | n/a | n/a |
| retained `.claude/settings.json` after the final start | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/d9-8ea8b5.settings.json` | after `session start` that follows the upgrade | v1.33.1 (`b2563cd3`) |
| the home's record after the final start | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/d9-8ea8b5.instance.json` | same | v1.33.1 |
| receipt lines | original: excerpt in `raw/original-roundall-375ded6e/roundall.log`, section "# the receipts" (the raw hook log is **MISSING**) | | spawn, restart, upgrade, start | v1.33.0, then v1.33.1 |
| receipt lines | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/hook-log`, lines with `instance=d9-8ea8b5` | below | below |

**The settings file (fresh capture):**
- 12 hook entries, as 7 distinct command strings, over 7 events: Notification ×3, PreToolUse ×2, PostToolUse, PostToolUseFailure, UserPromptSubmit, Stop and SessionEnd.
- Every path is under `<home>/.oats/modules/aweb.core/`. One top-level key besides `hooks`: `tui`.

**Correction to my earlier reports:** where I wrote "24 command entries", I was counting the text `"command"`, which appears twice per hook (`"type": "command"` and `"command": …`). The real count is 12 entries.

**Fresh receipts, d9-8ea8b5** (`script` is relative to `<home:d9-8ea8b5>` unless shown):

| Time | Lifecycle step | event | preview | upgradePhase | script |
|---|---|---|---|---|---|
| 15:50:02.191 | launched spawn (v1.33.0) | spawn | 0 | – | `.oats/modules/aweb.core/bin/oats-core.mjs` |
| 15:50:05.621 | `session restart` | launch | 1 | – | `.oats/modules/aweb.core/bin/oats-core.mjs` |
| 15:50:05.722 | `session restart` | launch | 0 | – | `.oats/modules/aweb.core/bin/oats-core.mjs` |
| 15:50:13.224 | `instance upgrade --plan` (to v1.33.1) | upgrade | 0 | plan | `<tmp>/oats-upgrade-plan-…/package-0/capabilities/aweb-core/bin/oats-core.mjs` |
| 15:50:14.546 | `instance upgrade` apply: its plan check | upgrade | 0 | plan | `<tmp>/oats-upgrade-plan-…/package-0/capabilities/aweb-core/bin/oats-core.mjs` |
| 15:50:14.645 | `instance upgrade` apply | upgrade | 0 | apply | `.oats/.staging-upgrade-…/modules/aweb.core/bin/oats-core.mjs` |
| 15:50:14.974 | `session start` | launch | 1 | – | `.oats/modules/aweb.core/bin/oats-core.mjs` |
| 15:50:15.073 | `session start` | launch | 0 | – | `.oats/modules/aweb.core/bin/oats-core.mjs` |

The original's "# the receipts" excerpt shows only the apply-phase upgrade run. It filtered on the home path, which leaves out the plan-phase runs from the plan's temporary copy. That is why I earlier reported "upgrade ×1". By phase, it is 1 apply run, plus 1 plan run per plan computed.

## 2. c4 and c4m: sandboxed homes (session provider acme.fake, backend `fake`)
- **c4:** soul prov-dev, acme.fake plus the default aweb.core from P1.
- **c4m:** soul prov-mixed, acme.fake plus oats.core from the member's own capability. That is one core, oats.core, from the member.

| Item | Status | File | Lifecycle stage | Package |
|---|---|---|---|---|
| core-hook receipt lines | original **MISSING** (the original printed only acme.fake counts; the raw hook log was truncated) | n/a | n/a | n/a |
| acme.fake call counts | original: `roundall.log`, "acme.fake receipts" | | spawn plus two restarts | v1.33.0 |
| core-hook receipt lines | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/hook-log`, `instance=c4-8ea8b5` and `instance=c4m-8ea8b5` | spawn, restart | v1.33.0 |
| acme.fake calls | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/acme-fake-calls.log` | spawn, restart | v1.33.0 |
| c4m readiness before the workspace names both ids | original **MISSING** (never captured; the original took c4's readiness after only) | n/a | | |
| c4m readiness before | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/out/c4m-8ea8b5-readiness-before.json` | spawned and running; workspace default aweb.core | v1.33.0 |
| c4m readiness after | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/out/c4m-8ea8b5-readiness-after.json` | the same home, after the workspace names `oats.core` and `aweb.core` at one level, synced | v1.33.0 |
| c4 readiness before and after; c4 and c4m restart answers; the refused new spawn `c4x-8ea8b5` | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/out/c4-8ea8b5-readiness-*.json`, `…-restart.json`, `c4x-8ea8b5-spawn.json` | as named | v1.33.0 |

**c4m readiness, before (15:50:20.782) and after (15:50:22.874):**
- Both read `summary.ready: true`, with 3 of 3 required checks passing.
- Both read `sandbox: {domains: [], write: [{path: "<dep>/.agents/events", reason: "oats events"}], missing: []}`. The sandbox objects are byte-equal.
- After that, c4 and c4m restarted with the same allowances.
- The new spawn `c4x-8ea8b5` was refused with `E_CAPABILITY_ALIAS_CONFLICT: oats-workspace.yaml names both oats.core and aweb.core; keep aweb.core.`

**Fresh core-hook receipts.** A provider home runs the kernel's copy in its module store, not the home's copy:

| Time | Home | Step | event | preview | script |
|---|---|---|---|---|---|
| 15:50:19.613 | c4 | spawn | spawn | 0 | `<dep>/agents/prov-dev/instances/.oats-retirement/modules/<store>/aweb.core/bin/oats-core.mjs` |
| 15:50:20.165 | c4m | spawn | spawn | 0 | `<dep>/agents/prov-mixed/instances/.oats-retirement/modules/<store>/oats.core/bin/oats-core.mjs` |
| 15:50:23.250 / .298 | c4 | restart (after both ids) | launch | 1 / 0 | same as c4's spawn |
| 15:50:23.866 / .907 | c4m | restart (after both ids) | launch | 1 / 0 | same as c4m's spawn |

**acme.fake calls, per home:** spawn hook ×1, launch hook ×1, provider launch ×2 (spawn and restart), stop ×1, inspect ×1.

## 3. d8: an old home, another module upgraded (case 8)
- 0.70.8 (OLD) spawned soul with-setup on PRE: oats.core 2.17.0 plus oats.setup.
- With the lock at v1.32.9 (only oats.setup moves), under NEW:
  - inspect works, and a restart works;
  - `upgrade --plan` is refused: `E_CORE_BRIEFING_MISSING: oats.core 2.17.0 (oats.framework 1.32.9) carries no work briefing …`;
  - AGENTS.md is unchanged throughout (sha256 `5f367409…` at spawn, after the restart, and after the refused plan; see `steps.log`).
- With the lock at P1, the plan moves `oats.core` (1.32.0 → 1.33.0, the copy, core 3.1.0) and `oats.setup`. It is applied, and the home started.

| Item | Status | File | Lifecycle stage | Package |
|---|---|---|---|---|
| receipt lines | original **MISSING** (only counts were printed) | n/a | | |
| receipt lines | fresh capture `8ea8b5` | `raw/cap-…-8ea8b5/hook-log`, `instance=d8-8ea8b5` | below | below |
| the refusal, the plan, the apply | fresh capture `8ea8b5` | `out/d8-8ea8b5-plan-v1.32.9.json`, `-uplan.json`, `-uapply.json` | as named | v1.32.9, v1.33.0 |
| the home after the final start | fresh capture `8ea8b5` | `d8-8ea8b5.instance.json`, `d8-8ea8b5.AGENTS.md` | after `session start` | v1.33.0 |

| Time | Step | event | preview | upgradePhase | script |
|---|---|---|---|---|---|
| 15:50:25.778 | spawn by OLD (PRE) | spawn | 0 | – | `<home>/.oats/modules/oats.core/bin/oats-core.mjs` |
| 15:50:30.397 / .500 | NEW restart (v1.32.9) | launch | 1 / 0 | – | same |
| 15:50:36.759 | `upgrade --plan` at v1.32.9, then **refused** | upgrade | 0 | plan | `<tmp>/oats-upgrade-plan-…/package-0/capabilities/oats-core/bin/oats-core.mjs` |
| 15:50:38.985 | `upgrade --plan` at P1 | upgrade | 0 | plan | `<tmp>/…/oats-core/bin/oats-core.mjs` |
| 15:50:40.221 | apply: its plan check | upgrade | 0 | plan | `<tmp>/…/oats-core/bin/oats-core.mjs` |
| 15:50:40.337 | apply | upgrade | 0 | apply | `<home>/.oats/.staging-upgrade-…/modules/oats.core/bin/oats-core.mjs` |
| 15:50:40.663 / .767 | NEW start | launch | 1 / 0 | – | `<home>/.oats/modules/oats.core/bin/oats-core.mjs` |

An observation, not a change from the probe: the plan-phase upgrade hook ran at 15:50:36.759, before that plan was refused with E_CORE_BRIEFING_MISSING. The plan runs the hook before the composition check. The probe does not change `lib/instance-upgrade.mjs`.

## 4. Live demonstration: the recorded Notification (permission_prompt) and Stop commands
Run `live-20261207T154911Z-08131a`; the home `live-08131a` is retired.
- **Home and package:** a new aweb.core home at 375ded6e on P1 (`v1.33.0`, `e36e9c4d`), launched in a stub session, running.
- **Commands:** taken from its `.claude/settings.json` (`settings.json`):
  - `notification-commands.txt`: the one command of the Notification group whose matcher is `permission_prompt`;
  - `stop-commands.txt`: the two commands of the Stop group.
- **How they ran, as Claude Code runs them:** `/bin/sh -c <command>`, the event JSON on stdin, from the home, and with the harness process's own environment. The stub recorded that environment from the pane (`harness-env.json`); its OATS names are OATS_HOME_DIR, OATS_INSTANCE, OATS_INSTANCE_HOME, OATS_REMOTE_CACHE and OATS_TMUX_SESSION.

```
/bin/sh '<home:live-08131a>/.oats/modules/aweb.core/bin/claude-waiting.sh' set permission '<node>' '<kernel:NEW>' '<waiting-dir>/6bd5ff5fd624d31c.claude' '<home:live-08131a>' >/dev/null 2>&1; exit 0
```
stdin (`event-notification.json`):
```
{"session_id":"302915ff-1ba4-42d6-a16d-8c5372118416","transcript_path":"<home:live-08131a>/.claude/probe-transcript.jsonl","cwd":"<home:live-08131a>","hook_event_name":"Notification","message":"Claude needs your permission to use Bash","notification_type":"permission_prompt"}
```
```
/bin/sh '<home:live-08131a>/.oats/modules/aweb.core/bin/claude-waiting.sh' clear '<node>' '<kernel:NEW>' '<waiting-dir>/6bd5ff5fd624d31c.claude' '<home:live-08131a>' >/dev/null 2>&1; exit 0
/bin/sh '<home:live-08131a>/.oats/modules/aweb.core/bin/claude-waiting.sh' turn turn-end '<node>' '<kernel:NEW>' '<waiting-dir>/6bd5ff5fd624d31c.claude' '<home:live-08131a>' >/dev/null 2>&1; exit 0
```
stdin (`event-stop.json`):
```
{"session_id":"302915ff-1ba4-42d6-a16d-8c5372118416","transcript_path":"<home:live-08131a>/.claude/probe-transcript.jsonl","cwd":"<home:live-08131a>","hook_event_name":"Stop","stop_hook_active":false}
```

**Read-backs** (`oats session inspect --home <home> --json`, in `readbacks.log` and `inspect-*.json`):
```
before:                 {"at":"2026-12-07T15:49:16.025Z","running":true,"waitingOnYou":null}
after the Notification: {"at":"2026-12-07T15:49:16.540Z","running":true,"waitingOnYou":{"since":"2026-12-07T15:49:16.339Z","producer":"oats.core","reason":"permission","message":"Claude needs your permission to use Bash"}}
after the Stop:         {"at":"2026-12-07T15:49:16.914Z","running":true,"waitingOnYou":null}
```

**The home's events** (`events.json`):
- 15:49:16.339Z: producer oats.core, `waiting`, `{waitingOnYou: true, reason: "permission", message: "Claude needs your permission to use Bash"}`.
- 15:49:16.683Z: producer oats.core, `waiting`, `{waitingOnYou: false}`.

Every command exited 0 (`steps.log`). As the record says, the emitter's comments still begin "oats.core:" during the window, because the files are byte-identical.

## Scripts
`raw/scripts/` holds the scripts that made these runs:
- `setup.sh`, `setup2.sh`, `setup3.sh`, `ws.sh`: the scratch;
- `oats.sh`: the isolated CLI;
- `cap.sh`: the fresh capture;
- `live.sh`: the live demonstration;
- `hooklog.cjs`: the receipts;
- `claude`: the stub harness;
- `sanitize.mjs`.
