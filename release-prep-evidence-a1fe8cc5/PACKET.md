# Evidence packet: the aweb.core release prep at a1fe8cc5

The candidate `a1fe8cc5ad2b53e1f0e6f89c75466b0446684521` (branch
`agents/core-briefings-developer-aweb-core-release-prep`, stacked on #417 at `31100c63`): kernel 0.71.0,
oats.framework 1.33.0. One run, `raw/a1fe8cc5-20261207T191300Z-bc4d20/`, its own record in `steps.log`. Scratch deployments of their own
(private HOME, OATS home, remote cache and tmux directory; `env -i`); a DISPOSABLE local bare remote, never
`awebai/aweb`. Every file is sanitized (`scripts/sanitize.mjs`, the earlier packets' sanitizer, revision 2,
with this scratch's kernel paths). The sanitizer flags its own source (its pattern for the temporary-directory
prefix) as a host path; that is the only such line.

## The scratch (`scripts/setup.sh <head>`)

| Item | What it is |
|---|---|
| remote `aweb.git` | a local bare repository holding the aweb repository's commits as they are: `a1fe8cc5` with the annotated tag `framework/v1.33.0`, and one-organisation's `4ec836e5` with `framework/v1.32.0` (its manifest's version); the package at path `framework/oats-package` |
| remote `aweb-untagged.git` | a mirror of it without `framework/v1.33.0` |
| catalog override | `OATS_PACKAGE_CATALOG`: a1fe8cc5's shipped `package-catalog.json` with only `oats.framework`'s `url` set to the disposable remote (`ref` `framework/v1.33.0`, `path` `framework/oats-package`, as shipped) |
| workspace | pins the bare version `oats.framework: v1.33.0` (and `v1.32.0` for case 4's prior package), resolved through the catalog |
| **CAND** | `a1fe8cc5`'s `framework/`, exported with `git archive`, unchanged: 0.71.0 |
| **B31** | `31100c63`'s `framework/` (#417), exported, unchanged: 0.70.8 |
| **OLD** | the published `@awebai/oats` 0.70.8 from npm |
| member | souls `dev`, `names-aweb`, `names-oats`, `layered`, `prov`; fixture capabilities `acme.msg` (the messaging layer; its `server` setting is a sandbox domain), `acme.threads` (`requiresLayers: ["messaging"]`, `compatibility.oats >=0.71.0`, the floor the docs name), `acme.fake` (the kernel's test session provider) |

## 0. The package-resolution receipt

- **The tag missing** (the catalog override's url is `aweb-untagged.git`): `oats sync` exits 1, verbatim
  `E_REMOTE_UNREADABLE: remote <evidence>/remotes/aweb-untagged.git has no ref matching framework/v1.33.0`; no
  lock is written. (`0-sync-untagged.json`)
- **The tag present**: `oats sync` is ok, no warning. The lock's `oats.framework` entry (`0-oats-lock.json`):
  source `catalog:oats.framework`, path `framework/oats-package`, version `1.33.0`, commit
  `a1fe8cc5ad2b53e1f0e6f89c75466b0446684521` (the tag `framework/v1.33.0` peels to it), integrity
  `sha256-3294c42d5d14ae6e4d8b0da6423c5cab2086f478b1552efe8a910211630f3f64`, capabilities `aweb.core`,
  `oats.coordination-setup`, `oats.core`, `oats.knowledge-theory`, `oats.onboarding`, `oats.setup`,
  `oats.support`. The package tree at the tag is `6eefbc867cdc47895b3b7fdfd448b5d410f19631`.

## The five framework results (CAND, the package above)

1. **`names-aweb`** (`aweb.core: { from: package }`): spawns with one core, `aweb.core (package 1.33.0)`, no
   warning.
2. **`names-oats`** (`oats.core: { from: package }`): spawns with one core, `aweb.core (package 1.33.0)`, warning
   `capability-renamed: souls/names-oats/soul.yaml names oats.core, which is now aweb.core; rename it there`.
3. **The standalone default** (`standalone:` the member; no capability named): sync locks `oats.framework`
   1.33.0; `dev` spawns with `aweb.core (package 1.33.0)`.
4. **A filled messaging slot and `requiresLayers`**: `layered` names `acme.msg` and `acme.threads` (floor
   `>=0.71.0`); it spawns with `acme.msg`, `acme.threads` and `aweb.core`, and its AGENTS.md carries
   `acme.threads`'s inject.
5. **An existing sandboxed provider home's restart.** `prov` (`oats.core` from the package, `acme.fake`,
   `acme.msg`), spawned by OLD 0.70.8 with `framework/v1.32.0` locked: modules `oats.core (package 1.32.0)`,
   `acme.fake`, `acme.msg`. Then (`4-calls-*.log`, the launch request's `input.sandbox`):

   | Restart | Lock | Sandbox handed to the provider |
   |---|---|---|
   | OLD 0.70.8 | `v1.32.0` (control) | its allowances |
   | B31 0.70.8 (#417 alone) | `v1.33.0` | `{"unavailable":"E_CAPABILITY_INCOMPATIBLE: aweb.core requires oats >=0.71.0-0; this kernel is 0.70.8 — …"}` |
   | **CAND 0.71.0** | `v1.33.0` | **its allowances**: `{"domains":[{"host":"app.example.org","capability":"acme.msg","setting":"server"}],"write":[{"path":"<dep>/.agents/events","reason":"oats events"}],"missing":[]}` |

   Each restart answers `ok: true`.

Every home was retired at the end of the run, and the private tmux server was stopped.

## The version proof

`c7fa8cc4` (branch `agents/core-briefings-developer-aweb-core-companion`, unmerged) and its evidence (branch
`agents/core-briefings-developer-aweb-core-companion-evidence` at `9cc87bdc`) show the same restart with the same
package under a 0.71.0-0 kernel and no other change: the version, not the change, closes the refusal.
