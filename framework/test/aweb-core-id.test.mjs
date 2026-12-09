// The core's id becomes aweb.core (docs/design/2026-12-07-aweb-core-id.md, shape II): one core across its two
// ids, over real workspace-model deployments (test/helpers/v2-deployment.mjs), fixture framework packages and
// member cores (test/helpers/core-id.mjs), real spawns, previews, upgrades and `oats doctor`. Section 1b's
// cases 1, 2, 5, 6, 7, 8, 9 and 10, a resolution's same-level conflict across a copy and a JSON round trip,
// and the stationary pre-#414 core. A sandboxed provider home's restart is in
// test/session-providers-sandbox.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { packageRepo } from "./helpers/package-repo.mjs";
import { WORK_BRIEFING } from "./helpers/briefing-core.mjs";
import { FRAMEWORK, coreReceipts, fixtureCore, frameworkPackage, lockPackages, packageEntry, workspaceWith } from "./helpers/core-id.mjs";
import { KERNEL_VERSION, assertComposable, resolveCapabilityChoice, resolveSoul, revisionOf } from "../lib/resolve.mjs";
import { CORE_ALIAS_FRAMEWORK_SINCE, WORK_BRIEFING_FRAMEWORK_SINCE } from "../lib/work-briefing.mjs";
import { contentDigest } from "../lib/remote.mjs";
import { readLock } from "../lib/packages.mjs";
import { readEvents } from "../lib/instance-events.mjs";
import { planUpgrade, applyUpgrade } from "../lib/instance-upgrade.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const markers = (text) => [...text.matchAll(/^<!-- oats:(\S+) src=(\S+) -->$/gm)].map((m) => [m[1], m[2]]);
const PKG = () => ({ from: "package" });
const renamed = (file) => ({ code: "capability-renamed", file, message: `${file} names oats.core, which is now aweb.core; rename it there` });
const conflictMessage = (file) => `${file} names both oats.core and aweb.core; keep aweb.core.`;

/** A deployment whose repository holds the framework packages a test locks: `fw` (both ids, the briefing),
 *  `fw-old` (oats.core 2.17.0 alone, no briefing: oats.framework 1.32.0, before #414) and `fw-briefed` (oats.core
 *  alone, with the briefing). `member: true` adds a member core that provides oats.core alone, and `member:
 *  "aweb.core"` one that provides aweb.core alone; `local` goes into oats-local.yaml. */
function deployment(t, souls, { member = false, local = {} } = {}) {
  const memberId = member === true ? "oats.core" : member;
  const fx = v2Deployment({ t, souls, local,
    capabilities: memberId ? { [memberId]: fixtureCore(memberId) } : {},
    files: {
      ...frameworkPackage("fw"),
      ...frameworkPackage("fw-old", { version: "1.32.0", ids: ["oats.core"], coreVersion: "2.17.0", briefing: false }),
      ...frameworkPackage("fw-briefed", { version: "1.32.5", ids: ["oats.core"] }),
    } });
  /** Commit the workspace with these defaults, and lock oats.framework from `dir`. */
  fx.use = (defaults, dir = "fw") => { workspaceWith(fx, defaults); lockPackages(fx, { [FRAMEWORK]: packageEntry(fx, dir) }); return fx; };
  return fx;
}
const resolutionOf = async (fx, soul) => (await fx.prepare(soul)).prepared.resolution;
const coresOf = (r) => r.modules.filter((m) => m.name === "aweb.core" || m.name === "oats.core").map((m) => [m.name, m.from.kind]);
const warningsOf = (r, code) => r.warnings.filter((w) => w.code === code);
async function refusedAt(promise, code) {
  let caught = null;
  try { await promise; } catch (e) { caught = e; }
  assert.ok(caught, `expected ${code}`);
  assert.equal(caught.code, code, caught.message);
  return caught;
}
/** What startup resolves for `soul`, and what the source reader (`resolveCapabilityChoice`, behind `aw org check`)
 *  answers for its one choice of `name`: the two must agree on the source. */
const startupAndReader = (fx, soul, name) => fx.inEnv(async () => {
  const { loadLocal } = await import("../lib/workspace.mjs");
  const { discoverOrStandalone, soulCandidates } = await import("../lib/instance-resolution.mjs");
  const local = loadLocal(fx.dep).local, lock = readLock(fx.dep);
  const discovery = await discoverOrStandalone(local, { deployment: fx.dep, lock, remoteOptions: fx.remoteOptions });
  const { entry } = soulCandidates(discovery).find((c) => c.entry.name === soul);
  const startup = await resolveSoul(discovery, entry, { local, lock, remoteOptions: fx.remoteOptions });
  const { integrity, ...reader } = await resolveCapabilityChoice(discovery, entry, { name, from: entry.definition.capabilities[name].from, via: "soul" }, { lock, remoteOptions: fx.remoteOptions });
  void integrity;
  return { startup, reader };
});
/** No home of `soul` was made. */
const noHome = (fx, soul) => assert.deepEqual(existsSync(join(fx.root, soul, "instances")) ? readdirSync(join(fx.root, soul, "instances")).filter((n) => !n.startsWith(".")) : [], [], `no home of ${soul}`);
const briefingMarkers = (home) => markers(readFileSync(join(home, "AGENTS.md"), "utf8")).filter(([source]) => !source.startsWith("capability:"));

test("case 1: a default of one id and a soul of the other, both directions: one core, one boundary and one mode block, its spawn, upgrade and launch hooks each run once", async (t) => {
  const fx = deployment(t, { named: { soul: { capabilities: { "aweb.core": PKG() } } }, former: { soul: { capabilities: { "oats.core": PKG() } } } });
  // The workspace default names oats.core, the soul aweb.core: the default is read as aweb.core (its package
  // provides it) and the soul's declaration replaces it.
  fx.use({ "oats.core": PKG() });
  let r = await resolutionOf(fx, "named");
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("oats-workspace.yaml")]);
  const a = await fx.spawn("named", { name: "a", noLaunch: true });
  assert.deepEqual(briefingMarkers(a.home), [
    ["kernel:instance-boundary", join(a.home, ".oats/modules/aweb.core", WORK_BRIEFING.boundary)],
    ["work-mode:directory", join(a.home, ".oats/modules/aweb.core", WORK_BRIEFING.modes.directory)],
  ]);
  assert.deepEqual(coreReceipts(a.home), ["aweb.core spawn"], "one core's spawn hook, once");
  assert.deepEqual(Object.keys(json(join(a.home, "instance.json")).modules).sort(), ["aweb.core"]);
  // The reverse: the default names aweb.core, the soul oats.core from the same package: read as aweb.core.
  fx.use({ "aweb.core": PKG() });
  r = await resolutionOf(fx, "former");
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("souls/former/soul.yaml")]);
  const b = await fx.spawn("former", { name: "b", noLaunch: true });
  assert.deepEqual(coreReceipts(b.home), ["aweb.core spawn"]);
  assert.deepEqual(briefingMarkers(b.home).map(([source, file]) => [source, file.slice(b.home.length + 1)]), [
    ["kernel:instance-boundary", `.oats/modules/aweb.core/${WORK_BRIEFING.boundary}`],
    ["work-mode:directory", `.oats/modules/aweb.core/${WORK_BRIEFING.modes.directory}`],
  ]);
  assert.ok(b.warnings.includes(`capability-renamed: ${renamed("souls/former/soul.yaml").message}`), `the spawn says it: ${JSON.stringify(b.warnings)}`);
  // The preview and `oats doctor --soul` say it too, and `oats doctor` for every soul it can read.
  const preview = fx.cli(["spawn", "former", "--preview", "--no-launch", "--json"]).json();
  assert.equal(preview.ok, true, JSON.stringify(preview));
  assert.ok(preview.result.warnings.includes(`capability-renamed: ${renamed("souls/former/soul.yaml").message}`), JSON.stringify(preview.result.warnings));
  const soulDoctor = JSON.parse(fx.cli(["doctor", "--soul", "former", "--json"]).stdout);
  assert.ok(soulDoctor.warnings.some((w) => w.code === "capability-renamed" && w.file === "souls/former/soul.yaml"), JSON.stringify(soulDoctor.warnings));
  const doctor = JSON.parse(fx.cli(["doctor", "--json"]).stdout);
  assert.deepEqual(doctor.warnings.filter((w) => w.code === "capability-renamed"), [renamed("souls/former/soul.yaml")], "plain doctor: the one file that names oats.core");
  const text = fx.cli(["doctor"]);
  assert.match(text.stdout, /warning {2}capability-renamed {2}souls\/former\/soul\.yaml names oats\.core, which is now aweb\.core; rename it there/);
  // Each home's upgrade (both cores to 3.1.1) runs the one core's upgrade hook once, and its start the one
  // core's launch hook once. The workspace still names aweb.core and soul `former` oats.core.
  fx.commit(frameworkPackage("fw", { version: "1.33.1", coreVersion: "3.1.1" }));
  lockPackages(fx, { [FRAMEWORK]: packageEntry(fx, "fw") });
  for (const [home, instance] of [[a.home, "a"], [b.home, "b"]]) {
    const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, instance, { remoteOptions: fx.remoteOptions }));
    assert.deepEqual(plan.modules.map((m) => [m.capability, m.to.version]), [["aweb.core", "1.33.1"]], instance);
    const applied = await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, instance, { remoteOptions: fx.remoteOptions, planRevision: plan.planRevision, idempotencyKey: `up-${instance}` }));
    assert.equal(applied.status, "complete", instance);
    const started = fx.cli(["session", "start", "--home", home, "--json"]);
    assert.equal(started.status, 0, `${instance}: ${started.stdout}${started.stderr}`);
    assert.deepEqual(coreReceipts(home), ["aweb.core spawn", "aweb.core upgrade", "aweb.core launch"], `${instance}: one core's hooks, once each`);
    assert.deepEqual(Object.keys(json(join(home, "instance.json")).modules), ["aweb.core"], instance);
  }
});

test("case 2: a soul's oats.core: off under a default aweb.core composes no core, warns no-work-briefing, and is read as aweb.core: off", async (t) => {
  const fx = deployment(t, { quiet: { soul: { capabilities: { "oats.core": "off" } } } }).use({ "aweb.core": PKG() });
  const r = await resolutionOf(fx, "quiet");
  assert.deepEqual(coresOf(r), []);
  assert.deepEqual(r.warnings.map((w) => w.code).sort(), ["capability-renamed", "no-work-briefing"]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("souls/quiet/soul.yaml")]);
  assert.deepEqual(r.turnedOff, [{ name: "aweb.core", reason: "off", overrides: "workspace" }], "the default it turned off, under the id it has");
  const { home } = await fx.spawn("quiet", { name: "q", noLaunch: true });
  assert.deepEqual(briefingMarkers(home), []);
  assert.deepEqual(coreReceipts(home), []);
});

test("case 5: both ids at one level are refused before any home exists (E_CAPABILITY_ALIAS_CONFLICT), a soul's file or the workspace's; a package with oats.core alone resolves it with no alias and no warning", async (t) => {
  const fx = deployment(t, { both: { soul: { capabilities: { "oats.core": PKG(), "aweb.core": PKG() } } }, dev: {} }).use({ "aweb.core": PKG() });
  let e = await refusedAt(fx.prepare("both"), "E_CAPABILITY_ALIAS_CONFLICT");
  assert.equal(e.message, conflictMessage("souls/both/soul.yaml"));
  let cli = fx.cli(["spawn", "both", "--name", "both-one", "--no-launch", "--json"]).json();
  assert.equal(cli.ok, false);
  assert.equal(cli.error.code, "E_CAPABILITY_ALIAS_CONFLICT");
  assert.equal(cli.error.message, conflictMessage("souls/both/soul.yaml"));
  noHome(fx, "both");
  // The workspace's defaults naming both.
  fx.use({ "oats.core": PKG(), "aweb.core": PKG() });
  e = await refusedAt(fx.prepare("dev"), "E_CAPABILITY_ALIAS_CONFLICT");
  assert.equal(e.message, conflictMessage("oats-workspace.yaml"));
  cli = fx.cli(["spawn", "dev", "--name", "dev-one", "--no-launch", "--json"]).json();
  assert.equal(cli.error?.code, "E_CAPABILITY_ALIAS_CONFLICT", JSON.stringify(cli));
  noHome(fx, "dev");
  // A locked package that provides oats.core alone (one with the briefing): resolved as named.
  fx.use({ "oats.core": PKG() }, "fw-briefed");
  const r = await resolutionOf(fx, "dev");
  assert.deepEqual(coresOf(r), [["oats.core", "package"]]);
  assert.deepEqual(r.warnings, [], "no alias, no warning");
});

test("case 6: a package from before #414 with oats.core alone: oats.core, by default or by name, is E_CORE_BRIEFING_MISSING; aweb.core from it is E_PACKAGE_MISSING naming the release; no home. One with the briefing composes", async (t) => {
  const fx = deployment(t, { dev: {}, named: { soul: { capabilities: { "oats.core": PKG() } } }, fresh: { soul: { capabilities: { "aweb.core": PKG() } } } });
  const missing = `oats.core 2.17.0 (oats.framework 1.32.0) carries no work briefing, and OATS ${KERNEL_VERSION} no longer composes one itself. Pin oats.framework ${WORK_BRIEFING_FRAMEWORK_SINCE} or later in oats-workspace.yaml and run oats sync; or turn oats.core off for the souls that should run without one.`;
  fx.use({ "oats.core": PKG() }, "fw-old");
  assert.equal((await refusedAt(fx.prepare("dev"), "E_CORE_BRIEFING_MISSING")).message, missing, "by default");
  fx.use({}, "fw-old");
  assert.equal((await refusedAt(fx.prepare("named"), "E_CORE_BRIEFING_MISSING")).message, missing, "by name");
  const e = await refusedAt(fx.prepare("fresh"), "E_PACKAGE_MISSING");
  assert.equal(e.message, `aweb.core: no locked package provides it — oats.framework provides it from ${CORE_ALIAS_FRAMEWORK_SINCE}: pin oats.framework ${CORE_ALIAS_FRAMEWORK_SINCE} or later in the workspace's packages: and run \`oats sync\``);
  assert.equal(e.details.since, CORE_ALIAS_FRAMEWORK_SINCE);
  for (const soul of ["named", "fresh"]) {
    const cli = fx.cli(["spawn", soul, "--name", `${soul}-one`, "--no-launch", "--json"]).json();
    assert.equal(cli.ok, false, soul);
    noHome(fx, soul);
  }
  // oats.core alone but carrying the briefing: the new id's absence is no reason to refuse.
  fx.use({ "oats.core": PKG() }, "fw-briefed");
  const { home } = await fx.spawn("dev", { name: "d", noLaunch: true });
  assert.deepEqual(coreReceipts(home), ["oats.core spawn"]);
  assert.equal(briefingMarkers(home).length, 2);
});

test("case 10: one core across sources: the soul's declaration wins, from its own source under its own id, both directions; both opt-outs; each source alone resolves as it supplies", async (t) => {
  const fx = deployment(t, {
    mine: { soul: { capabilities: { "oats.core": { from: "here" } } } },
    packaged: { soul: { capabilities: { "aweb.core": PKG() } } },
    "former-off": { soul: { capabilities: { "oats.core": "off" } } },
    "new-off": { soul: { capabilities: { "aweb.core": "off" } } },
    dev: {},
  }, { member: true });
  // Default aweb.core from the package; the soul's oats.core from its member, which provides oats.core alone.
  fx.use({ "aweb.core": PKG() });
  let r = await resolutionOf(fx, "mine");
  assert.deepEqual(coresOf(r), [["oats.core", "member"]]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [], "its source provides oats.core alone");
  const mine = await fx.spawn("mine", { name: "m", noLaunch: true });
  assert.deepEqual(coreReceipts(mine.home), ["oats.core spawn"]);
  // oats.core: off over the default aweb.core.
  r = await resolutionOf(fx, "former-off");
  assert.deepEqual(coresOf(r), []);
  // The default alone.
  r = await resolutionOf(fx, "dev");
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(r.warnings, []);
  // The reverse: default oats.core from the member (not mapped: the member provides oats.core alone); the
  // soul's aweb.core from the package.
  fx.use({ "oats.core": { from: fx.key } });
  r = await resolutionOf(fx, "packaged");
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(r.warnings, []);
  const packaged = await fx.spawn("packaged", { name: "p", noLaunch: true });
  assert.deepEqual(coreReceipts(packaged.home), ["aweb.core spawn"]);
  // aweb.core: off over the unmapped default oats.core.
  r = await resolutionOf(fx, "new-off");
  assert.deepEqual(coresOf(r), []);
  assert.deepEqual(r.turnedOff, [{ name: "aweb.core", reason: "off", overrides: "workspace" }]);
  // The member alone.
  r = await resolutionOf(fx, "dev");
  assert.deepEqual(coresOf(r), [["oats.core", "member"]]);
  assert.deepEqual(r.warnings, [], "no alias, no warning");
});

test("standalone, the soul file's oats.core is read as the core its source selects: from here, over a member that provides aweb.core alone, it resolves aweb.core with the warning; off turns the kernel's default aweb.core off, with the warning", async (t) => {
  const fx = deployment(t, {
    mine: { soul: { capabilities: { "oats.core": { from: "here" } } } },
    "former-off": { soul: { capabilities: { "oats.core": "off" } } },
    dev: {},
  }, { member: "aweb.core" }).use({});
  writeFileSync(join(fx.dep, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${fx.ref}\nstandalone: ${fx.ref}\n`);
  let r = await resolutionOf(fx, "mine");
  assert.deepEqual(coresOf(r), [["aweb.core", "member"]]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("souls/mine/soul.yaml")]);
  const mine = await fx.spawn("mine", { name: "m", noLaunch: true });
  assert.deepEqual(coreReceipts(mine.home), ["aweb.core spawn"]);
  r = await resolutionOf(fx, "former-off");
  assert.deepEqual(coresOf(r), []);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("souls/former-off/soul.yaml")]);
  r = await resolutionOf(fx, "dev");
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), []);
  // A framework lock with oats.core alone: the default is read as oats.core, and off names the core it has.
  fx.use({}, "fw-briefed");
  r = await resolutionOf(fx, "former-off");
  assert.deepEqual([coresOf(r), warningsOf(r, "capability-renamed")], [[], []]);
  // Two locked packages that list aweb.core: the default's lookup is ambiguous and refused, never read as oats.core.
  const other = frameworkPackage("acme-core", { ids: ["aweb.core"] });
  other["acme-core/oats-package.json"] = { json: { ...other["acme-core/oats-package.json"].json, package: "acme.core" } };
  fx.commit(other);
  lockPackages(fx, { [FRAMEWORK]: packageEntry(fx, "fw"), "acme.core": packageEntry(fx, "acme-core") });
  const e = await refusedAt(fx.prepare("dev"), "E_PACKAGE_MISSING");
  assert.match(e.message, /"aweb\.core" is provided by 2 locked packages \(acme\.core, oats\.framework\)/);
});

test("a soul's floor on oats.core holds for the one core it composes, under either id; oats-local.yaml naming both ids is refused even where the soul turns the core off", async (t) => {
  const fx = deployment(t, { floored: { soul: { capabilities: { "oats.core": PKG() }, compatibility: { "oats.core": ">=9.0.0" } } } });
  for (const [dir, version] of [["fw-briefed", "1.32.5"], ["fw", "1.33.0"]]) {
    fx.use({}, dir);
    const e = await refusedAt(fx.prepare("floored"), "E_COMPATIBILITY");
    assert.deepEqual([e.details.capability, e.details.version, e.details.range], ["oats.core", version, ">=9.0.0"], dir);
  }
  noHome(fx, "floored");
  const settings = deployment(t, { "new-off": { soul: { capabilities: { "aweb.core": "off" } } }, dev: {} },
    { local: { settings: { "oats.core": {}, "aweb.core": {} } } }).use({ "aweb.core": PKG() });
  for (const soul of ["new-off", "dev"]) {
    const e = await refusedAt(settings.prepare(soul), "E_CAPABILITY_ALIAS_CONFLICT");
    assert.equal(e.message, conflictMessage("oats-local.yaml"), soul);
  }
  // --provider naming both ids: the conflict too, the core off or not.
  const flags = deployment(t, { "new-off": { soul: { capabilities: { "aweb.core": "off" } } }, dev: {} }).use({ "aweb.core": PKG() });
  for (const soul of ["new-off", "dev"]) {
    const e = await refusedAt(flags.prepare(soul, { providers: { "oats.core": {}, "aweb.core": {} } }), "E_CAPABILITY_ALIAS_CONFLICT");
    assert.equal(e.message, conflictMessage("--provider oats.core"), soul);
  }
});

test("a package soul's oats.core from here, over its own package that provides aweb.core alone, resolves aweb.core from that package, with the warning", async (t) => {
  const core = fixtureCore("aweb.core");
  const pkg = packageRepo({
    souls: { keeper: { soul: { capabilities: { "acme-tool": { from: "here" }, "oats.core": { from: "here" } } } } },
    manifest: { capabilities: ["capabilities/acme-tool", "capabilities/aweb-core"] },
    files: { "capabilities/aweb-core/oats.json": { capability: "aweb.core", ...core.manifest }, ...Object.fromEntries(Object.entries(core.files).map(([rel, text]) => [`capabilities/aweb-core/${rel}`, text])) },
  });
  t.after(pkg.cleanup);
  const fx = v2Deployment({ t, souls: { dev: {} }, workspace: { packages: { "acme.pkg": `${pkg.ref}@v1.0.0` } } });
  assert.equal(fx.cli(["sync", "--json"]).json().ok, true);
  const spawned = fx.cli(["spawn", "acme.pkg/keeper", "--name", "k", "--no-launch", "--json"]).json();
  assert.equal(spawned.ok, true, JSON.stringify(spawned));
  const meta = json(join(spawned.result.home, "instance.json"));
  assert.deepEqual(Object.entries(meta.modules).map(([name, m]) => [name, m.from.kind, m.from.package]).sort(), [["acme-tool", "package", "acme.pkg"], ["aweb.core", "package", "acme.pkg"]]);
  assert.ok(spawned.result.warnings.some((w) => /^capability-renamed: \S*souls\/keeper\/soul\.yaml names oats\.core, which is now aweb\.core; rename it there$/.test(w)), JSON.stringify(spawned.result.warnings));
  assert.deepEqual(coreReceipts(spawned.result.home), ["aweb.core spawn"]);
  // The source reader resolves the same choice to the same package.
  const { startup, reader } = await startupAndReader(fx, "keeper", "oats.core");
  const resolved = startup.modules.find((m) => m.name === "aweb.core");
  assert.deepEqual([reader.kind, reader.package, reader.version, reader.commit], ["package", "acme.pkg", resolved.from.version, resolved.from.commit]);
});

test("a core setting written under oats.core, in oats-local.yaml or --provider, reaches aweb.core, its provenance naming the key as written", async (t) => {
  const fx = deployment(t, { dev: {} }, { local: { settings: { "oats.core": { mode: "host" } } } }).use({ "aweb.core": PKG() });
  let r = await resolutionOf(fx, "dev");
  assert.deepEqual([r.payloads["aweb.core"].mode, r.payloadOrigins["aweb.core"]["/mode"].at], ["host", "oats-local.yaml#/settings/oats.core"]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("oats-local.yaml")]);
  r = (await fx.prepare("dev", { providers: { "oats.core": { mode: "spawn" } } })).prepared.resolution;
  assert.deepEqual([r.payloads["aweb.core"].mode, r.payloadOrigins["aweb.core"]["/mode"].at], ["spawn", "--provider oats.core"]);
  assert.deepEqual(warningsOf(r, "capability-renamed"), [renamed("oats-local.yaml"), renamed("--provider oats.core")]);
});

test("the source reader reads a soul's oats.core as startup does: from a member that provides aweb.core alone, both answer that member's aweb.core", async (t) => {
  const fx = deployment(t, { mine: { soul: { capabilities: { "oats.core": { from: "here" } } } } }, { member: "aweb.core" }).use({});
  const { startup, reader } = await startupAndReader(fx, "mine", "oats.core");
  assert.deepEqual(coresOf(startup), [["aweb.core", "member"]]);
  const core = startup.modules.find((m) => m.name === "aweb.core");
  assert.deepEqual(reader, { kind: "member", repoKey: core.from.repoKey, commit: core.from.commit });
});

test("a same-level conflict survives a copy and a JSON round trip of the resolution, which still refuses it; its fingerprints are unchanged", async (t) => {
  const fx = deployment(t, { both: { soul: { capabilities: { "oats.core": PKG(), "aweb.core": PKG() } } } }).use({ "aweb.core": PKG() });
  const r = await fx.inEnv(async () => {
    const { loadLocal } = await import("../lib/workspace.mjs");
    const { discoverOrStandalone, soulCandidates } = await import("../lib/instance-resolution.mjs");
    const local = loadLocal(fx.dep).local, lock = readLock(fx.dep);
    const discovery = await discoverOrStandalone(local, { deployment: fx.dep, lock, remoteOptions: fx.remoteOptions });
    const { entry } = soulCandidates(discovery).find((c) => c.entry.name === "both");
    return resolveSoul(discovery, entry, { local, lock, remoteOptions: fx.remoteOptions });
  });
  // Resolving refuses nothing (a home's start resolves its soul too): one core, the conflict recorded.
  assert.deepEqual(coresOf(r), [["aweb.core", "package"]]);
  assert.deepEqual(r.coreAliasConflict, { file: "souls/both/soul.yaml" });
  const fingerprints = ({ declRevision, payloadRevision, revision }) => ({ declRevision, payloadRevision, revision });
  for (const [how, copy] of [["the resolution", r], ["a copy", structuredClone(r)], ["a spread", { ...r }], ["a JSON round trip", JSON.parse(JSON.stringify(r))]]) {
    assert.throws(() => assertComposable({ resolution: copy }, { soul: "both" }), (e) => e.code === "E_CAPABILITY_ALIAS_CONFLICT" && e.message === conflictMessage("souls/both/soul.yaml"), how);
    assert.deepEqual(fingerprints(copy), fingerprints(r), how);
    const { resolutionApi, soul, modules, slots, skills, injects } = copy;
    assert.equal(revisionOf({ resolutionApi, soul, modules, slots, skills, injects }), r.declRevision, `${how}: the conflict is outside the declarations' fingerprint`);
  }
  // Composition from declarations takes the resolution itself, never modules taken out of it.
  assert.throws(() => assertComposable({ resolution: { modules: r.modules } }, { soul: "both" }), TypeError);
  assert.throws(() => assertComposable(r.modules, { soul: "both" }), TypeError);
  assert.equal(assertComposable({ recorded: r.modules }, { soul: "both" })?.capability, "aweb.core", "a home's recorded modules carry no declarations to conflict");
});

// An upgrade's package for another module: acme.one, which adopts any move.
const acme = (version) => ({
  "acme/oats-package.json": { json: { package: "acme.pkg", version, capabilities: ["capabilities/acme.one"] } },
  "acme/capabilities/acme.one/oats.json": { json: { capability: "acme.one", version, description: "Fixture capability", inject: "inject.md", hooks: { upgrade: "upgrade.mjs" } } },
  "acme/capabilities/acme.one/inject.md": `Instructions acme.one ${version}`,
  "acme/capabilities/acme.one/upgrade.mjs": "console.log(JSON.stringify(process.env.OATS_UPGRADE_PHASE === 'plan' ? { adopt: true } : { meta: {} }));\n",
});
const composed = (home) => ({ modules: contentDigest(join(home, ".oats/modules"), { allowSymlinks: () => true }), agents: readFileSync(join(home, "AGENTS.md"), "utf8"), instance: readFileSync(join(home, "instance.json"), "utf8") });

test("case 7: a home whose pre-#414 core stays at oats.framework 1.32.0 while another module moves: the plan is E_CORE_BRIEFING_MISSING naming that package, the home untouched; moved to the oats.core copy, both briefing blocks come from it", async (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": PKG(), "acme.one": PKG() } } } },
    files: { ...frameworkPackage("fw-132", { version: "1.32.0", ids: ["oats.core"], coreVersion: "2.17.0" }), ...acme("1.0.0") } });
  workspaceWith(fx, {}, [FRAMEWORK, "acme.pkg"]);
  const core = packageEntry(fx, "fw-132");
  lockPackages(fx, { [FRAMEWORK]: core, "acme.pkg": packageEntry(fx, "acme") });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  // The home as a kernel before #414 left it (this one refuses to spawn it): its oats.core 2.17.0 carries no
  // briefing, and its briefing blocks name no capability.
  const copy = join(home, ".oats/modules/oats.core");
  const { workBriefing, ...old } = json(join(copy, "oats.json")); void workBriefing;
  writeFileSync(join(copy, "oats.json"), `${JSON.stringify(old, null, 2)}\n`);
  rmSync(join(copy, "injects"), { recursive: true, force: true });
  const metaFile = join(home, "instance.json"), meta = json(metaFile);
  meta.modules["oats.core"].digest = contentDigest(copy);
  meta.instructions = meta.instructions.map(({ capability, ...b }) => (void capability, b));
  writeFileSync(metaFile, `${JSON.stringify(meta, null, 2)}\n`);
  const before = composed(home);
  // acme.pkg moves; oats.framework stays locked at 1.32.0, the home's commit.
  fx.commit(acme("2.0.0"));
  lockPackages(fx, { [FRAMEWORK]: core, "acme.pkg": packageEntry(fx, "acme") });
  const message = new RegExp(`^oats\\.core 2\\.17\\.0 \\(oats\\.framework 1\\.32\\.0\\) carries no work briefing, and OATS ${KERNEL_VERSION.replaceAll(".", "\\.")} no longer composes one itself\\. Pin oats\\.framework ${WORK_BRIEFING_FRAMEWORK_SINCE.replaceAll(".", "\\.")} or later`);
  await assert.rejects(fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions })), (e) => e.code === "E_CORE_BRIEFING_MISSING" && message.test(e.message));
  const cli = fx.cli(["instance", "upgrade", "seat", "--plan", "--json"]).json();
  assert.equal(cli.error?.code, "E_CORE_BRIEFING_MISSING", JSON.stringify(cli));
  assert.match(cli.error.message, message);
  assert.deepEqual(composed(home), before, "the plan refused: the home's bytes and record are as they were");
  // Inspecting the home keeps #414's behaviour: it reads as it was recorded.
  const inspected = fx.cli(["inspect", "--home", home, "--json"]).json();
  assert.equal(inspected.ok, true, JSON.stringify(inspected));
  // The framework with both ids: the plan moves the core within oats.core, to the copy, which carries the briefing.
  fx.commit(frameworkPackage("fw"));
  lockPackages(fx, { [FRAMEWORK]: packageEntry(fx, "fw"), "acme.pkg": packageEntry(fx, "acme") });
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions }));
  assert.deepEqual(plan.modules.map((m) => [m.capability, m.to.version]).sort(), [["acme.one", "2.0.0"], ["oats.core", "1.33.0"]]);
  const applied = await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, planRevision: plan.planRevision, idempotencyKey: "move" }));
  assert.equal(applied.status, "complete");
  assert.deepEqual(coreReceipts(home), ["oats.core spawn", "oats.core upgrade"], "the core's spawn hook, then its upgrade hook at apply, once each");
  const after = json(metaFile);
  assert.deepEqual(Object.keys(after.modules).sort(), ["acme.one", "oats.core"], "the home keeps its module's id");
  assert.equal(after.modules["oats.core"].from.version, "1.33.0");
  assert.deepEqual(after.instructions.filter((b) => !b.source.startsWith("capability:")).map((b) => [b.source, b.capability]), [["kernel:instance-boundary", "oats.core"], ["work-mode:directory", "oats.core"]]);
  assert.deepEqual(briefingMarkers(home).map(([source, file]) => [source, file.slice(home.length + 1)]), [
    ["kernel:instance-boundary", `.oats/modules/oats.core/${WORK_BRIEFING.boundary}`],
    ["work-mode:directory", `.oats/modules/oats.core/${WORK_BRIEFING.modes.directory}`],
  ]);
});

test("case 9: a home that keeps oats.core reads current in status while its module matches the lock: no missing capability, no drift from the rename", async (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": PKG() } } } },
    files: { ...frameworkPackage("fw-132", { version: "1.32.0", ids: ["oats.core"] }), ...frameworkPackage("fw") } });
  workspaceWith(fx, {});
  // Spawned as a kernel before the alias did (its lock's package provided oats.core alone), at the commit
  // that also holds the framework with both ids; then the lock moves to that framework at the same commit.
  lockPackages(fx, { [FRAMEWORK]: packageEntry(fx, "fw-132") });
  const { home } = await fx.spawn("dev", { name: "kept", noLaunch: true });
  assert.deepEqual(Object.keys(json(join(home, "instance.json")).modules), ["oats.core"]);
  const both = packageEntry(fx, "fw");
  lockPackages(fx, { [FRAMEWORK]: both });
  assert.deepEqual(both.capabilities, ["aweb.core", "oats.core"]);
  const rows = await fx.inEnv(async () => {
    const { driftOf } = await import("../lib/drift.mjs");
    return driftOf(json(join(home, "instance.json")), null, { lock: readLock(fx.dep) });
  });
  assert.deepEqual(rows.map((r) => [r.module, r.status]), [["oats.core", "current"]]);
  const status = fx.cli(["status"]);
  assert.equal(status.status, 0, status.stderr);
  assert.match(status.stdout, /kept/);
  assert.doesNotMatch(status.stdout, /capability no longer present|package moved since|package no longer locked/);
});

test("case 8: a new aweb.core home (the real core's files): one core; its Claude hooks write one set of entries under .oats/modules/aweb.core/; the recorded Notification and Stop commands set and clear a claim under the producer oats.core", async (t) => {
  // The real aweb.core and its window copy; their floors relaxed for this source kernel (it reports
  // KERNEL_VERSION, below aweb.core's real floor, which the release sets).
  const real = (dir) => json(join(ROOT, "oats-package/capabilities", dir, "oats.json"));
  const fx = v2Deployment({ t,
    souls: { named: { soul: { capabilities: { "aweb.core": { from: "here" } } } }, former: { soul: { capabilities: { "oats.core": { from: "here" } } } } },
    capabilityDirs: { "aweb-core": join(ROOT, "oats-package/capabilities/aweb-core"), "oats-core": join(ROOT, "oats-package/capabilities/oats-core") },
    local: { "launch-configs": { claude: { harness: "claude" } } } });
  fx.commit({ "capabilities/aweb-core/oats.json": { json: { ...real("aweb-core"), compatibility: { oats: ">=0.49.0" } } } }, "the floor this source kernel can spawn");
  const a = await fx.spawn("named", { name: "a", noLaunch: true, launchConfig: "claude" });
  const o = await fx.spawn("former", { name: "o", noLaunch: true, launchConfig: "claude" });
  const ia = fx.cli(["inspect", "--home", a.home, "--json"]).json();
  assert.equal(ia.ok, true, JSON.stringify(ia));
  assert.deepEqual(Object.keys(json(join(a.home, "instance.json")).modules), ["aweb.core"], "one core");
  const entries = (home) => Object.entries(json(join(home, ".claude/settings.json")).hooks).flatMap(([event, groups]) => groups.flatMap((g) => g.hooks.map((h) => [event, g.matcher ?? null, h.command])));
  const ea = entries(a.home), eo = entries(o.home);
  assert.ok(ea.length > 0);
  assert.deepEqual(ea.map(([e, m]) => [e, m]), eo.map(([e, m]) => [e, m]), "the same set of entries as an oats.core home");
  for (const [, , command] of ea) assert.ok(command.includes(`${a.home}/.oats/modules/aweb.core/`) && !command.includes("/.oats/modules/oats.core/"), command);
  // The recorded commands, run as Claude Code runs them: /bin/sh -c, the event on stdin, from the home, in
  // the environment its pane gives (OATS_INSTANCE_HOME names the home).
  const env = { ...fx.env, OATS_INSTANCE: "a", OATS_INSTANCE_HOME: a.home };
  const run = (event, input) => { for (const [, , command] of ea.filter(([e, m]) => e === event && (event !== "Notification" || m === "permission_prompt"))) { const r = spawnSync("/bin/sh", ["-c", command], { cwd: a.home, env, input: JSON.stringify(input), timeout: 15000 }); assert.equal(r.status, 0); } };
  const waiting = () => readEvents(a.home).events.filter((e) => e.kind === "waiting");
  const until = async (cond) => { const end = Date.now() + 15000; while (!cond()) { if (Date.now() > end) return false; await new Promise((r) => setTimeout(r, 50)); } return true; };
  const base = { session_id: "s-1", transcript_path: join(a.home, ".claude/t.jsonl"), cwd: a.home };
  run("Notification", { ...base, hook_event_name: "Notification", message: "Claude needs your permission to use Bash", notification_type: "permission_prompt" });
  assert.ok(await until(() => waiting().length >= 1), "the claim is set");
  assert.deepEqual([waiting()[0].producer, waiting()[0].data], ["oats.core", { waitingOnYou: true, reason: "permission", message: "Claude needs your permission to use Bash" }]);
  run("Stop", { ...base, hook_event_name: "Stop", stop_hook_active: false });
  assert.ok(await until(() => waiting().length >= 2), "the claim is cleared");
  assert.deepEqual([waiting()[1].producer, waiting()[1].data], ["oats.core", { waitingOnYou: false }]);
});
