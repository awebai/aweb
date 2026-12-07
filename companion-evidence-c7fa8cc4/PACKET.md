# Evidence packet: the version proof at c7fa8cc4 (aweb.core companion, not merged)

`c7fa8cc4ad5fa54206aef5e543cc6f2e3ca95336` (branch `agents/core-briefings-developer-aweb-core-companion`,
stacked on #417 at `31100c63`) raises the integration kernel to the prerelease `0.71.0-0` and changes
nothing in the core-id implementation. It stays pushed and unmerged: release-maintainer chose to set the
version in the release's own prep instead (no prerelease version on a branch). This packet is its proof
that **the kernel's version, not the change, closes the restart refusal**: with #417's own package locked,
a sandboxed home's restart is handed its allowances under the `0.71.0-0` kernel and
`{unavailable: "E_CAPABILITY_INCOMPATIBLE …"}` under #417's own `0.70.8`.

Runs in a scratch deployment of its own: private HOME, OATS home, remote cache and tmux directory; `env -i`;
no other instance's state. Every file is sanitized (`scripts/sanitize.mjs`, the earlier packets' sanitizer,
revision 2, with this scratch's kernel paths): host paths, the login, the host and the person's names are
placeholders. The sanitizer flags its own source (its pattern for the temporary-directory prefix) as a host
path; that is the only such line.

## The scratch (`scripts/setup.sh <head>`)

| Item | What it is |
|---|---|
| `v1.32.10` | the package tree of one-organisation at `4ec836e5` (the prior package: `oats.core` alone) |
| `v1.33.0` | the package tree at `c7fa8cc4` (source tree `7a082201`, the same as #417's): `aweb.core` 3.1.0, floor `>=0.71.0-0`, and its `oats.core` copy |
| **COMP** | `c7fa8cc4`'s `framework/`, exported with `git archive`, unchanged: it reports `0.71.0-0` |
| **B31** | `31100c63`'s `framework/` (#417), exported, unchanged: it reports `0.70.8` |
| **OLD** | the published `@awebai/oats` 0.70.8 from npm |
| member | souls `dev`, `names-aweb` (`aweb.core: { from: package }`), `names-oats` (`oats.core: { from: package }`), `layered`, `prov`; fixture capabilities `acme.msg` (fills the messaging layer; its `server` setting is a sandbox domain), `acme.threads` (`requiresLayers: ["messaging"]`), `acme.fake` (the kernel's test session provider, `test/helpers/session-provider-fixture.mjs`) |
| standalone | a second deployment whose `oats-local.yaml` says `standalone: <the member>`; `OATS_PACKAGE_CATALOG` points `oats.framework` at `v1.33.0` (the shipped catalog pins a release; its pin is the release's) |

`scripts/cases.sh <run>` runs the four cases; `raw/<run>/steps.log` is each run's own record.

## Run `raw/c7fa8cc4-20261207T182439Z-cc8332/`: the four cases, all hold

1. **A spawn for each spelling** (workspace default `aweb.core` from the package; lock: `oats.framework` 1.33.0
   listing `aweb.core` and `oats.core`). `names-aweb`: one core, `aweb.core (package 1.33.0)`, no warning.
   `names-oats`: one core, `aweb.core (package 1.33.0)`, with `capability-renamed: souls/names-oats/soul.yaml
   names oats.core, which is now aweb.core; rename it there`. (`1-*.json`, `1-*-modules.txt`)
2. **The standalone default**: sync locks `oats.framework` 1.33.0; `dev` (no capabilities named) spawns with
   `aweb.core (package 1.33.0)`. (`2-*.json`)
3. **A filled messaging slot and `requiresLayers: ["messaging"]`**: `layered` names `acme.msg` (the messaging
   layer) and `acme.threads`; it spawns with `acme.msg`, `acme.threads` and `aweb.core`, and its AGENTS.md
   carries `acme.threads`'s inject. `acme.threads` declares `compatibility.oats >=0.71.0-0`. (`3-spawn.json`)
4. **An existing sandboxed provider home's restart.** `prov` (`oats.core` from the package, `acme.fake`,
   `acme.msg`) is spawned by OLD with `v1.32.10` locked: modules `oats.core (package 1.32.10)`, `acme.fake`,
   `acme.msg`; its launch's sandbox has the `app.example.org` domain and the events directory. Then:

   | Restart | Lock | The launch request's `input.sandbox` (`4-calls-*.log`) |
   |---|---|---|
   | OLD 0.70.8 | `v1.32.10` (control) | its allowances |
   | B31 0.70.8 (#417) | `v1.33.0` | `{"unavailable":"E_CAPABILITY_INCOMPATIBLE: aweb.core requires oats >=0.71.0-0; this kernel is 0.70.8 — …"}` |
   | COMP 0.71.0-0 | `v1.33.0` | its allowances: `{"domains":[{"host":"app.example.org","capability":"acme.msg","setting":"server"}],"write":[{"path":"<dep>/.agents/events","reason":"oats events"}],"missing":[]}` |

   Each restart answers `ok: true`; only the sandbox it hands the provider differs.

## Run `raw/c7fa8cc4-floor0710-20261207T183725Z-ee4683/`: the documented floor on a prerelease kernel

The same scratch with `acme.threads` declaring the floor the docs name, `>=0.71.0` (`THREADS_FLOOR`). Case 3 is
refused on the `0.71.0-0` kernel: `E_CAPABILITY_INCOMPATIBLE acme.threads requires oats >=0.71.0; this kernel
is 0.71.0-0` (a prerelease ranks below its release). The capability contract admits `>=0.71.0-0` (it checks
`requiresLayers` ranges against `${REQUIRES_LAYERS_SINCE}-0`), and that floor composes (the run above). The
official package declares no `requiresLayers`, so `REQUIRES_LAYERS_SINCE` need not move for it. The other
cases of this run hold as in the first.

## What this head is not

CI at `c7fa8cc4` (run 47889632479) is red for a reason of its own. The clients' prerelease policy
(`packages/client` `acceptProbe`, unchanged) refuses a `0.71.0-0` kernel, so `oats tui` refuses its own
kernel (`E_TUI_KERNEL`) and the Desktop refuses the kernel it ships with. That is why the version is set in
the release's prep, not on a branch.
