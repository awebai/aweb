// The core under its two ids (docs/design/2026-12-07-aweb-core-id.md): `aweb.core`, and its former id
// `oats.core`, as fixture framework packages and member capabilities of a v2Deployment's one repository.
// Each core is the briefing-only fixture core (test/helpers/briefing-core.mjs), plus a spawn hook that leaves
// a receipt in the home, so a test counts how many cores a spawn composed and ran. A package's lock entry is
// written as `oats sync` writes it: its capabilities as the package lists them.
//
// The fixture cores carry no `compatibility`: the source kernel reports 0.70.8, below aweb.core's real floor
// (lib/work-briefing.mjs CORE_ALIAS_SINCE), which the release sets; `npm run validate` holds the real
// package's floor (scripts/check-knowledge-theory-package.mjs checkCoreWindowCopy).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { briefingCore } from "./briefing-core.mjs";
import { git } from "./v2-deployment.mjs";
import { contentDigest } from "../../lib/remote.mjs";
import { writeLock } from "../../lib/packages.mjs";

export const FRAMEWORK = "oats.framework";
/** Where each id's capability lives in a package, as in the real framework package. */
export const CORE_DIRS = Object.freeze({ "aweb.core": "aweb-core", "oats.core": "oats-core" });

/** A fixture core's spawn, launch and upgrade hook. Each run appends `<capability> <event>` to
 *  <home>/core-receipts, but an upgrade's plan, which writes nothing and adopts any move, as the real core's does. */
const RECEIPT = `import { appendFileSync } from "node:fs";
import { join } from "node:path";
if (process.env.OATS_EVENT === "upgrade" && process.env.OATS_UPGRADE_PHASE === "plan") { console.log(JSON.stringify({ adopt: true })); process.exit(0); }
appendFileSync(join(process.env.OATS_INSTANCE_HOME, "core-receipts"), process.env.OATS_CAPABILITY + " " + process.env.OATS_EVENT + "\\n");
console.log(process.env.OATS_EVENT === "upgrade" ? JSON.stringify({ meta: {} }) : "{}");
`;
/** The receipts of `home`'s core hooks, one line per run: ["aweb.core spawn", …]. */
export const coreReceipts = (home) => { try { return readFileSync(join(home, "core-receipts"), "utf8").trim().split("\n").filter(Boolean); } catch { return []; } };

/** A fixture core under `id`: `{ manifest, files }` for v2Deployment's `capabilities`. `briefing: false` is a
 *  core from before the work briefing moved into it (#414), as oats.framework 1.32.0 ships it. */
export function fixtureCore(id, { version = "3.1.0", briefing = true } = {}) {
  const { manifest, files } = briefingCore({ id })[id];
  const { workBriefing, ...rest } = manifest;
  return {
    manifest: { ...rest, version, description: `Fixture core ${id}`, ...(briefing ? { workBriefing } : {}), hooks: { spawn: "receipt.mjs", launch: "receipt.mjs", upgrade: "receipt.mjs" } },
    files: { ...(briefing ? files : {}), "receipt.mjs": RECEIPT },
  };
}

/** The files of an oats.framework package at `dir` of the fixture's repo, providing `ids`. */
export function frameworkPackage(dir, { version = "1.33.0", ids = ["aweb.core", "oats.core"], coreVersion = "3.1.0", briefing = true } = {}) {
  const files = { [`${dir}/oats-package.json`]: { json: { package: FRAMEWORK, version, capabilities: ids.map((id) => `capabilities/${CORE_DIRS[id]}`) } } };
  for (const id of ids) {
    const { manifest, files: more } = fixtureCore(id, { version: coreVersion, briefing });
    files[`${dir}/capabilities/${CORE_DIRS[id]}/oats.json`] = { json: { capability: id, ...manifest } };
    for (const [rel, text] of Object.entries(more)) files[`${dir}/capabilities/${CORE_DIRS[id]}/${rel}`] = text;
  }
  return files;
}

/** The lock entry of the package at `dir` of the fixture's repo at its HEAD, as `oats sync` writes it. */
export function packageEntry(fx, dir) {
  const pkg = JSON.parse(readFileSync(join(fx.member, dir, "oats-package.json"), "utf8"));
  const capabilities = pkg.capabilities.map((p) => JSON.parse(readFileSync(join(fx.member, dir, p, "oats.json"), "utf8")).capability);
  return { source: `git:${fx.key}@main`, url: fx.ref, path: dir, version: pkg.version, commit: git(fx.member, "rev-parse", "HEAD"), integrity: contentDigest(join(fx.member, dir)), capabilities };
}

/** Write the deployment's lock: `{ <package id>: entry }`. → the packages written */
export function lockPackages(fx, packages) {
  writeLock(fx.dep, { lockfileVersion: 3, packages });
  return packages;
}

/** Commit the workspace file: these default capabilities, these packages declared (every one from the
 *  fixture's repo). */
export function workspaceWith(fx, capabilities = {}, packages = [FRAMEWORK]) {
  fx.commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], teams: { global: { description: "Fixture team" } },
    defaults: { knowledge: "none", messaging: "none", tasks: "none", capabilities },
    packages: Object.fromEntries(packages.map((id) => [id, `git:${fx.key}@main`])) } } }, "the workspace");
}
