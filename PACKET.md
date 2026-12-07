# Evidence packet: aweb.core at 31100c63

The spec's two real runs at the implementation head `31100c63980a60cd28af2115d2760602fa71fcc1`
(branch `agents/core-briefings-developer-aweb-core-id`), in a scratch deployment of its own (private
HOME, OATS home, remote cache and tmux directory; `env -i`). Every file is sanitized (the probe
packet's sanitizer, revision 2, with this scratch's kernel paths; `scripts/sanitize.mjs`): host paths,
the login, the host and the person's names are placeholders. The sanitizer flags its own source
(its pattern for the temporary-directory prefix) as a host path; that is the only such line.

## The scratch

| Package tag | From | Package commit | What it is |
|---|---|---|---|
| `v1.32.10` | `4ec836e5` (one-organisation, the prior package) | see `raw/case3-20261207T173739Z-b5fc88/steps.log` | `oats.core` 3.0.0 |
| `v1.33.0` | `31100c63` (this head) | see `raw/case3-20261207T173739Z-b5fc88/steps.log` | `aweb.core` 3.1.0 (floor `>=0.71.0-0`) and its `oats.core` 3.1.0 copy |

Kernels: **OLD**, the published `@awebai/oats` 0.70.8 from npm; **IMPL**, this head's `framework/`
exported with `git archive`, its `package.json` version set to `0.71.0-0` in the export only (never
committed: versions are the release lane's), so `aweb.core`'s floor admits it.

## 1. Case 3: the last released kernel with the prior package and with this one

`raw/case3-20261207T173739Z-b5fc88/`. With OLD and a workspace naming `oats.core`, each soul gets one home on
`v1.32.10` and one on `v1.33.0`, under one instance name (the first retired before the second).

- `dev` (the core alone): AGENTS.md **identical, byte for byte** (5881 bytes, sha256 `c94016e6…`).
- `with-setup` (the core and `oats.setup`): AGENTS.md **identical, byte for byte** (15397 bytes, sha256 `ffc61af5…`).
- The workspace naming `aweb.core` on `v1.33.0`: OLD refuses preview and spawn with
  `E_CAPABILITY_INCOMPATIBLE aweb.core requires oats >=0.71.0-0; this kernel is 0.70.8 — pin a release of
  oats.framework whose range admits 0.70.8 …`; no home is left.

Files: `steps.log` (every step, its exit and the lock's capabilities), `c3-*-v1.32.10.AGENTS.md`,
`c3-*-v1.33.0.AGENTS.md`, the homes' `instance.json`, and every answer under `out/`.

## 2. A new aweb.core home: its recorded Notification and Stop commands set and clear the claim

`raw/live-20261207T173753Z-bc4296/`. IMPL, workspace default `aweb.core` on `v1.33.0`; `oats spawn dev --harness claude`
launched a stub harness in the private tmux server (it records the pane's environment and waits).
The home's one module is `aweb.core` (`modules.txt`, `instance.json`). Its `.claude/settings.json`
(`settings.json`) records the commands; the Notification group of matcher `permission_prompt` and the
Stop group run as Claude Code runs them (`/bin/sh -c`, the event JSON on stdin, from the home, with
the pane's environment). Both run `.oats/modules/aweb.core/bin/claude-waiting.sh`.

| When | `session inspect` reads |
|---|---|
| before | `waitingOnYou: null` |
| after Notification | `{ producer: "oats.core", reason: "permission", message: "Claude needs your permission to use Bash" }` |
| after Stop | `waitingOnYou: null` |

Files: `steps.log`, `readbacks.log`, `inspect-*.json`, `notification-commands.txt`,
`stop-commands.txt`, `event-*.json`, `harness-env.json` (its names redacted), `events.json`; the home
was retired at the end.

## Scripts

`scripts/`: `setup.sh <head>` (the scratch), `ws.sh`, `oats.sh` (the two kernels, isolated),
`case3.sh`, `live.sh`, `hooklog.cjs`, `sanitize.mjs`.
