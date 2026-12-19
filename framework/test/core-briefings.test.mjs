import "../scripts/test-file-tmpdir.mjs";
// The core carries the work briefings; `requiresLayers` (docs/design/2026-12-07-core-briefings-and-threads.md,
// sections 1 and 2). Over real workspace-model deployments (test/helpers/v2-deployment.mjs) and real
// spawns, previews, `inspect` and `doctor --soul`:
// - a soul with oats.core composes the instance-boundary block, then its work mode's block, after every
//   capability's inject, from the core's own copy, with the sources kernel:instance-boundary and
//   work-mode:<mode> and the core named as provenance (acceptance A, E);
// - a soul with the core off composes none and is warned (B); two carriers refuse it (C); a core that
//   carries none refuses it (D, at preview: the upgrade plan is test/instance-upgrade.test.mjs);
// - a recorded home without provenance reads as it was recorded (E);
// - a capability that needs a layer: refused when the soul names it with the slot empty, left out with a
//   warning when it is a workspace default (F); a manifest whose range admits an older kernel is a
//   manifest error (G). The fixture capabilities stand in for aweb.threads (#413); no capability of this
//   repository declares requiresLayers.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { briefingCore, briefingText, withBriefingCore, WORK_BRIEFING } from "./helpers/briefing-core.mjs";
import { manifestContract, REQUIRES_LAYERS_SINCE } from "../lib/capability-contract.mjs";
import { KERNEL_VERSION } from "../lib/resolve.mjs";
import { WORK_BRIEFING_FRAMEWORK_SINCE } from "../lib/work-briefing.mjs";
import { resolutionWarningMessages } from "../lib/instance-resolution.mjs";
import { previewData } from "../packages/client/spawn-preview-contract.mjs";
import { spawnCreationReceipt } from "../packages/client/spawn-apply-contract.mjs";

const ops = { "acme.ops": { manifest: { inject: "inject.md" }, files: { "inject.md": "## Ops instructions\n\nRun the ops.\n" } } };
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const markers = (text) => [...text.matchAll(/^<!-- oats:(\S+) src=(\S+) -->$/gm)].map((m) => [m[1], m[2]]);

function ok(r, what) {
  assert.equal(r.status, 0, `${what}: ${r.stdout}${r.stderr}`);
  const j = JSON.parse(r.stdout.trim().split("\n").at(-1));
  assert.equal(j.ok, true, `${what}: ${r.stdout}`);
  return j.result;
}
function refused(r, what) {
  assert.notEqual(r.status, 0, `${what} must be refused: ${r.stdout}`);
  const j = JSON.parse(r.stdout.trim().split("\n").at(-1));
  assert.equal(j.ok, false, `${what}: ${r.stdout}`);
  return j.error;
}
/** Make `names` (member capabilities of the fixture's one repo) workspace defaults: committed after the
 *  fixture exists, since the workspace names its own repo by key. */
function withDefaults(fx, names) {
  fx.commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], teams: { global: { description: "Fixture team" } },
    defaults: { knowledge: "none", messaging: "none", tasks: "none", capabilities: Object.fromEntries(names.map((n) => [n, { from: fx.key }])) } } } });
  return fx;
}
const preview = (fx, soul) => fx.cli(["spawn", soul, "--preview", "--no-launch", "--json"]);
const spawn = (fx, soul, purpose) => ok(fx.cli(["spawn", soul, "--purpose", purpose, "--no-launch", "--json"]), `spawn ${soul}`);

// `attached` is a spawn's choice (--work-dir), never a soul's: test/golden/*-attached-* compose it.
test("a soul with oats.core composes the core's boundary block, then its work mode's, after every inject, from the core's copy, with the old sources and the core as provenance (every soul work mode)", (t) => {
  const modes = ["worktree", "checkout", "directory", "workspace"];
  const fx = v2Deployment({ t,
    souls: Object.fromEntries(modes.map((work) => [`dev-${work}`, { soul: withBriefingCore({ work, capabilities: { "acme.ops": { from: "here" } } }) }])),
    capabilities: { ...ops, ...briefingCore() } });
  for (const work of modes) {
    // What a spawn of the soul would write (inspect --soul --instructions composes it in a scratch home).
    const ci = ok(fx.cli(["inspect", "--soul", `dev-${work}`, "--instructions", "--json"]), `inspect ${work}`).souls[0].composedInstructions;
    assert.deepEqual(ci.sources.map(({ source, file, capability }) => [source, file, capability]), [
      ["capability:acme.ops", ".oats/modules/acme.ops/inject.md", undefined],
      ["kernel:instance-boundary", `.oats/modules/oats.core/${WORK_BRIEFING.boundary}`, "oats.core"],
      [`work-mode:${work}`, `.oats/modules/oats.core/${WORK_BRIEFING.modes[work]}`, "oats.core"],
    ], `${work}: the inject, then the boundary, then the mode; each briefing block names the core`);
    const [boundary, mode] = ci.sources.slice(1).map((s) => ci.text.slice(s.start, s.end));
    assert.equal(boundary, `<!-- oats:kernel:instance-boundary src=.oats/modules/oats.core/${WORK_BRIEFING.boundary} -->\n${briefingText(WORK_BRIEFING.boundary).trim()}\n<!-- /oats:kernel:instance-boundary -->\n\n`, `${work}: the boundary text is the core's file`);
    assert.equal(mode, `<!-- oats:work-mode:${work} src=.oats/modules/oats.core/${WORK_BRIEFING.modes[work]} -->\n${briefingText(WORK_BRIEFING.modes[work]).trim()}\n<!-- /oats:work-mode:${work} -->\n`, `${work}: the mode text is the core's file`);
  }
  // A spawned home: the markers name the core's copy in the home, and the record names the core.
  const r = spawn(fx, "dev-directory", "parity");
  const text = readFileSync(join(r.home, "AGENTS.md"), "utf8");
  assert.deepEqual(markers(text), [
    ["capability:acme.ops", join(r.home, ".oats/modules/acme.ops/inject.md")],
    ["kernel:instance-boundary", join(r.home, ".oats/modules/oats.core", WORK_BRIEFING.boundary)],
    ["work-mode:directory", join(r.home, ".oats/modules/oats.core", WORK_BRIEFING.modes.directory)],
  ]);
  assert.deepEqual((r.warnings ?? []).filter((w) => w.startsWith("no-work-briefing")), [], "a soul with the core is not warned");
  const meta = json(join(r.home, "instance.json"));
  const expected = [
    { source: "capability:acme.ops", file: join(r.home, ".oats/modules/acme.ops/inject.md") },
    { source: "kernel:instance-boundary", file: join(r.home, ".oats/modules/oats.core", WORK_BRIEFING.boundary), capability: "oats.core" },
    { source: "work-mode:directory", file: join(r.home, ".oats/modules/oats.core", WORK_BRIEFING.modes.directory), capability: "oats.core" },
  ];
  assert.deepEqual(meta.instructions, expected, "instance.json instructions: the two blocks carry the core as provenance");
  assert.deepEqual(meta.composition.materialized.instructions, expected);
  assert.deepEqual(meta.composition.expected.filter((x) => x.type === "instruction-block").map((x) => [x.source, x.resolved]), expected.map((b) => [b.source, b.file]));
});

test("acceptance E: inspect --home's blocks carry the provenance of a new home; a home recorded without it reads as recorded", (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: withBriefingCore() } }, capabilities: briefingCore() });
  const r = spawn(fx, "dev", "provenance");
  const sources = ok(fx.cli(["inspect", "--home", r.home, "--json"]), "inspect --home").instance.instructions.sources;
  assert.deepEqual(sources.map(({ source, capability }) => [source, capability]), [["kernel:instance-boundary", "oats.core"], ["work-mode:directory", "oats.core"]]);
  // A home composed before: the kernel's own file, no provenance. Nothing rewrites it, and it reads as recorded.
  const file = join(r.home, "instance.json");
  const meta = json(file);
  const old = [{ source: "kernel:instance-boundary", file: "/old/oats/injects/instance-boundary.md" }, { source: "work-mode:directory", file: "/old/oats/injects/work-directory.md" }];
  meta.instructions = old;
  writeFileSync(file, JSON.stringify(meta, null, 2) + "\n");
  assert.deepEqual(ok(fx.cli(["inspect", "--home", r.home, "--json"]), "inspect --home (old record)").instance.instructions.sources, old);
  assert.deepEqual(json(file).instructions, old, "reading it rewrote nothing");
});

test("acceptance B: a soul with oats.core off composes no boundary or mode block, and preview, spawn and doctor --soul warn no-work-briefing", (t) => {
  const fx = withDefaults(v2Deployment({ t, souls: { dev: { soul: { capabilities: { "oats.core": "off", "acme.ops": { from: "here" } } } } }, capabilities: { ...ops, ...briefingCore() } }), ["oats.core"]);
  const warning = "no-work-briefing: dev composes no instance-boundary or work-mode briefing";
  assert.ok(ok(preview(fx, "dev"), "preview").warnings.includes(warning), "preview warns");
  const r = spawn(fx, "dev", "off");
  assert.ok(r.warnings.includes(warning), `spawn warns: ${JSON.stringify(r.warnings)}`);
  assert.deepEqual(markers(readFileSync(join(r.home, "AGENTS.md"), "utf8")).map(([s]) => s), ["capability:acme.ops"], "no boundary, no mode block");
  assert.deepEqual(json(join(r.home, "instance.json")).instructions.map((b) => b.source), ["capability:acme.ops"]);
  const doctor = JSON.parse(fx.cli(["doctor", "--soul", "dev", "--json"]).stdout);
  assert.deepEqual(doctor.warnings.filter((w) => w.code === "no-work-briefing"), [{ code: "no-work-briefing", message: "dev composes no instance-boundary or work-mode briefing" }]);
  assert.deepEqual(doctor.instructionBlocks.map((b) => b.source), ["capability:acme.ops"]);
  assert.match(fx.cli(["doctor", "--soul", "dev"]).stdout, /warning {2}no-work-briefing {2}dev composes no instance-boundary or work-mode briefing/);
  // A keyed spawn's replay (a retry that lost the first answer) still says it, from the home's record.
  const keyed = ["spawn", "dev", "--purpose", "keyed", "--no-launch", "--json"];
  const decision = ok(fx.cli([...keyed, "--preview"]), "keyed preview").decision.revision;
  const apply = [...keyed, "--expect-decision", decision, "--idempotency-key", "k-briefing"];
  assert.ok(ok(fx.cli(apply), "keyed spawn").warnings.includes(warning));
  const replayed = ok(fx.cli(apply), "replay");
  assert.equal(replayed.replayed, true);
  assert.deepEqual(replayed.warnings.filter((w) => w.startsWith("no-work-briefing")), [warning]);
});

test("a soul with oats.core off and its own capability declaring workBriefing composes its own, with no warning", (t) => {
  const own = briefingCore({ id: "acme.briefing", files: { [WORK_BRIEFING.boundary]: "## Our boundary\n", [WORK_BRIEFING.modes.directory]: "## Our directory rules\n" } });
  const fx = v2Deployment({ t, souls: { dev: { soul: { capabilities: { "oats.core": "off", "acme.briefing": { from: "here" } } } } }, capabilities: { ...own, ...briefingCore() } });
  const p = ok(preview(fx, "dev"), "preview");
  assert.deepEqual((p.warnings ?? []).filter((w) => w.startsWith("no-work-briefing")), []);
  const r = spawn(fx, "dev", "own");
  const text = readFileSync(join(r.home, "AGENTS.md"), "utf8");
  assert.deepEqual(markers(text).map(([s, f]) => [s, f.slice(r.home.length + 1)]), [["kernel:instance-boundary", `.oats/modules/acme.briefing/${WORK_BRIEFING.boundary}`], ["work-mode:directory", `.oats/modules/acme.briefing/${WORK_BRIEFING.modes.directory}`]]);
  assert.match(text, /## Our boundary[\s\S]*## Our directory rules/);
  assert.deepEqual(json(join(r.home, "instance.json")).instructions.map((b) => b.capability), ["acme.briefing", "acme.briefing"]);
});

test("acceptance C: two capabilities that carry the work briefing refuse the soul, naming both and the soul", (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: withBriefingCore({ capabilities: { "acme.briefing": { from: "here" } } }) } }, capabilities: { ...briefingCore({ id: "acme.briefing" }), ...briefingCore() } });
  const message = "acme.briefing and oats.core both carry the work briefing; a soul composes one. Turn one off in dev's soul.yaml.";
  for (const [what, r] of [["preview", preview(fx, "dev")], ["inspect --soul", fx.cli(["inspect", "--soul", "dev", "--json"])], ["doctor --soul", fx.cli(["doctor", "--soul", "dev", "--json"])]]) {
    const e = refused(r, what);
    assert.equal(e.code, "E_WORK_BRIEFING_CONFLICT", what);
    assert.equal(e.message, message, what);
  }
  assert.equal(fx.cli(["spawn", "dev", "--purpose", "x", "--no-launch"]).stderr, `oats: ${message}\n`, "text: the same words");
});

test("acceptance D: oats.core without workBriefing refuses the soul at preview (and spawn, inspect --soul, doctor --soul), naming the pin to set", (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: withBriefingCore() } }, capabilities: { "oats.core": { manifest: { version: "2.17.0" } } } });
  for (const [what, r] of [["preview", preview(fx, "dev")], ["spawn", fx.cli(["spawn", "dev", "--purpose", "x", "--no-launch", "--json"])], ["inspect --soul", fx.cli(["inspect", "--soul", "dev", "--json"])], ["doctor --soul", fx.cli(["doctor", "--soul", "dev", "--json"])]]) {
    const e = refused(r, what);
    assert.equal(e.code, "E_CORE_BRIEFING_MISSING", what);
    assert.equal(e.message, `oats.core 2.17.0 (${fx.key}@${e.message.match(/@([0-9a-f]{12})\)/)?.[1]}) carries no work briefing, and OATS ${KERNEL_VERSION} no longer composes one itself. Pin oats.framework ${WORK_BRIEFING_FRAMEWORK_SINCE} or later in oats-workspace.yaml and run oats sync; or turn oats.core off for the souls that should run without one.`, what);
  }
  assert.equal(existsSync(join(fx.root, "dev", "instances")) ? readdirSync(join(fx.root, "dev", "instances")).filter((n) => !n.startsWith(".")).length : 0, 0, "nothing was spawned");
});

// ── requiresLayers ──
const THREADS = { "aweb.threads": { manifest: { compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` }, requiresLayers: ["messaging"], inject: "inject.md" }, files: { "inject.md": "## Threads\n\nWork with your person in mail threads.\n" } } };

test("acceptance F: a soul that names a capability needing an empty slot is refused with E_CAPABILITY_LAYER_MISSING, naming the slot; the soul's messaging: none counts as empty", (t) => {
  const fx = v2Deployment({ t, souls: {
    dev: { soul: withBriefingCore({ capabilities: { "aweb.threads": { from: "here" } } }) },
    quiet: { soul: withBriefingCore({ messaging: "none", capabilities: { "aweb.threads": { from: "here" } } }) },
    off: { soul: withBriefingCore({ capabilities: { "aweb.threads": "off" } }) },
  }, capabilities: { ...THREADS, ...briefingCore() } });
  for (const soul of ["dev", "quiet"]) {
    for (const [what, r] of [["preview", preview(fx, soul)], ["spawn", fx.cli(["spawn", soul, "--purpose", "x", "--no-launch", "--json"])], ["doctor --soul", fx.cli(["doctor", "--soul", soul, "--json"])]]) {
      const e = refused(r, `${soul} ${what}`);
      assert.equal(e.code, "E_CAPABILITY_LAYER_MISSING", `${soul} ${what}`);
      assert.equal(e.message, `aweb.threads needs a messaging capability, and ${soul} has messaging: none. Fill the messaging slot, or turn aweb.threads off for ${soul}.`);
    }
  }
  // A soul that turns it off has nothing to check.
  assert.deepEqual((ok(preview(fx, "off"), "preview off").warnings ?? []).filter((w) => /layer|threads/.test(w)), []);
});

test("acceptance F: a workspace default that needs an empty slot is left out, and preview, spawn and doctor --soul say threads-default-omitted", (t) => {
  const fx = withDefaults(v2Deployment({ t, souls: { dev: { soul: withBriefingCore() } }, capabilities: { ...THREADS, ...briefingCore() } }), ["aweb.threads"]);
  const warning = "threads-default-omitted: dev has no messaging capability, so the workspace default aweb.threads is left out";
  const p = ok(preview(fx, "dev"), "preview");
  assert.ok(p.warnings.includes(warning), `preview: ${JSON.stringify(p.warnings)}`);
  const r = spawn(fx, "dev", "omitted");
  assert.ok(r.warnings.includes(warning), `spawn: ${JSON.stringify(r.warnings)}`);
  const meta = json(join(r.home, "instance.json"));
  assert.deepEqual(Object.keys(meta.modules), ["oats.core"], "the default is not composed");
  assert.doesNotMatch(readFileSync(join(r.home, "AGENTS.md"), "utf8"), /## Threads/);
  const doctor = JSON.parse(fx.cli(["doctor", "--soul", "dev", "--json"]).stdout);
  assert.deepEqual(doctor.warnings.filter((w) => w.code === "threads-default-omitted"), [{ code: "threads-default-omitted", capability: "aweb.threads", layer: "messaging", message: "dev has no messaging capability, so the workspace default aweb.threads is left out" }]);
  assert.match(fx.cli(["doctor", "--soul", "dev"]).stdout, /warning {2}threads-default-omitted {2}dev has no messaging capability, so the workspace default aweb\.threads is left out/);
});

test("a spawn's composition warnings stay inside the bounds the clients read: at most 32 lines of at most 1000 characters, the last naming the rest; doctor --soul lists every one", (t) => {
  // The projection alone: one line past the cap, and one message past the length.
  const many = { warnings: Array.from({ length: 40 }, (_, i) => ({ code: "threads-default-omitted", message: `m${i}` })) };
  const lines = resolutionWarningMessages(many);
  assert.equal(lines.length, 32);
  assert.deepEqual(lines.slice(0, 2), ["threads-default-omitted: m0", "threads-default-omitted: m1"]);
  assert.equal(lines[31], "9 more composition warnings are not shown (oats doctor --soul lists every one)");
  const [long] = resolutionWarningMessages({ warnings: [{ code: "no-work-briefing", message: "x".repeat(5000) }] });
  assert.equal(long.length, 1000); assert.ok(long.endsWith("…"));
  // In a deployment: 40 workspace defaults that need messaging, all left out of a soul that has none. The
  // spawn's answer is one the Desktop's reader of a creation receipt takes.
  const ids = Array.from({ length: 40 }, (_, i) => `needs-${String(i).padStart(2, "0")}`);
  const caps = Object.fromEntries(ids.map((id) => [id, { manifest: { compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` }, requiresLayers: ["messaging"] } }]));
  const fx = withDefaults(v2Deployment({ t, souls: { dev: { soul: withBriefingCore() } }, capabilities: { ...briefingCore(), ...caps } }), ids);
  const target = { workspace: fx.key, context: fx.dep, selector: { soul: "dev", agentsRoot: fx.root } };
  const args = ["spawn", "dev", "--dir", fx.dep, "--agents-root", fx.root, "--purpose", "bounds", "--json"];
  const previewed = ok(fx.cli([...args, "--preview"]), "preview");
  assert.ok(previewData(previewed, target), "the Desktop reads the preview");
  const omitted = (warnings) => warnings.filter((w) => w.startsWith("threads-default-omitted: ") || / more composition warnings /.test(w));
  assert.equal(omitted(previewed.warnings).length, 32);
  const created = ok(fx.cli([...args, "--no-launch", "--expect-decision", previewed.decision.revision, "--idempotency-key", "k-bounds"]), "spawn");
  assert.equal(omitted(created.warnings).length, 32);
  assert.ok(spawnCreationReceipt(created, { target, preview: previewed }), "the Desktop reads the creation receipt");
  const doctor = JSON.parse(fx.cli(["doctor", "--soul", "dev", "--json"]).stdout);
  assert.equal(doctor.warnings.filter((w) => w.code === "threads-default-omitted").length, 40, "doctor --soul lists every one");
});

test("acceptance G: a manifest that declares requiresLayers and whose compatibility.oats admits an older kernel is a manifest error, with its pointer", () => {
  const base = { capability: "aweb.threads", version: "1.0.0", requiresLayers: ["messaging"] };
  const problem = (m) => manifestContract({ ...base, ...m }).problems;
  for (const range of [">=0.49.0", "*", `>=${REQUIRES_LAYERS_SINCE} || 0.70.8`, `>0.70.0`, `<1.0.0`]) {
    assert.deepEqual(problem({ compatibility: { oats: range } }).map((p) => p.pointer), ["/compatibility/oats"], range);
  }
  assert.deepEqual(problem({}).map((p) => p.pointer), ["/compatibility"], "no range admits every kernel");
  for (const range of [`>=${REQUIRES_LAYERS_SINCE}`, `^${REQUIRES_LAYERS_SINCE}`, `>=${REQUIRES_LAYERS_SINCE} <2.0.0`]) {
    assert.deepEqual(problem({ compatibility: { oats: range } }), [], range);
  }
  assert.deepEqual(problem({ compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` }, requiresLayers: ["messaging", "chat", "messaging"] }).map((p) => p.pointer), ["/requiresLayers/1", "/requiresLayers/2"]);
  assert.deepEqual(problem({ compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` }, requiresLayers: "messaging" }).map((p) => p.pointer), ["/requiresLayers"]);
});

test("acceptance G, in a deployment: a member capability whose range admits an older kernel is not listed, and the workspace names its pointer", (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: withBriefingCore({ capabilities: { "aweb.threads": { from: "here" } } }) } },
    capabilities: { "aweb.threads": { manifest: { ...THREADS["aweb.threads"].manifest, compatibility: { oats: ">=0.49.0" } }, files: THREADS["aweb.threads"].files }, ...briefingCore() } });
  const r = preview(fx, "dev");
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(r.stdout + r.stderr, /capabilities\/aweb\.threads\/oats\.json#\/compatibility\/oats/);
});

test("what composing refuses, soul facts and operator coverage ask explicitly: oats souls says not spawnable with the spawn's code, and such a soul covers nothing", (t) => {
  const fx = v2Deployment({ t, souls: {
    dev: { soul: withBriefingCore() },
    ops: { soul: withBriefingCore({ capabilities: { "oats.setup": { from: "here" }, "aweb.threads": { from: "here" } } }) },
    twice: { soul: withBriefingCore({ capabilities: { "acme.briefing": { from: "here" } } }) },
  }, capabilities: { ...THREADS, ...briefingCore(), ...briefingCore({ id: "acme.briefing" }), "oats.setup": { manifest: {} } } });
  const rows = Object.fromEntries(ok(fx.cli(["souls", "--json"]), "souls").souls.map((s) => [s.name, s]));
  assert.deepEqual([rows.dev.spawnable, rows.dev.problem], [true, null]);
  assert.deepEqual([rows.ops.spawnable, rows.ops.problem?.code, rows.ops.capabilities], [false, "E_CAPABILITY_LAYER_MISSING", null]);
  assert.equal(rows.ops.problem.message, "aweb.threads needs a messaging capability, and ops has messaging: none. Fill the messaging slot, or turn aweb.threads off for ops.");
  assert.deepEqual([rows.twice.spawnable, rows.twice.problem?.code], [false, "E_WORK_BRIEFING_CONFLICT"]);
  // ops composes oats.setup, and a spawn of it is refused: it covers nothing, and readiness names why.
  ok(fx.cli(["sync", "--json"]), "sync");
  const items = ok(fx.cli(["readiness", "--soul", "dev", "--json"]), "readiness").checks.configured.items.filter((i) => i.producer === "operator coverage");
  assert.deepEqual(items.map((i) => i.code), ["operator-soul-missing"]);
  assert.deepEqual(items[0].evidence.excluded.map((x) => x.code), ["E_CAPABILITY_LAYER_MISSING"]);
  assert.match(items[0].evidence.excluded[0].soul, /\/ops$/);
});

test("requiresLayers' floor admits a prerelease of the enforcing kernel, which enforces it, and nothing older", () => {
  const problem = (range) => manifestContract({ capability: "aweb.threads", version: "1.0.0", requiresLayers: ["messaging"], compatibility: { oats: range } }).problems.map((p) => p.pointer);
  for (const range of [`>=${REQUIRES_LAYERS_SINCE}-rc.1`, `>=${REQUIRES_LAYERS_SINCE}-0`]) assert.deepEqual(problem(range), [], range);
  for (const range of [">=0.70.9-rc.1", `>=0.70.99 <${REQUIRES_LAYERS_SINCE}-rc.2 || >=${REQUIRES_LAYERS_SINCE}`]) assert.deepEqual(problem(range), ["/compatibility/oats"], range);
});

test("the manifest schema holds workBriefing's paths and requiresLayers' range as the kernel does", async () => {
  const { default: Ajv2020 } = await import("ajv/dist/2020.js");
  const schema = JSON.parse(readFileSync(new URL("../docs/capability-manifest.schema.json", import.meta.url), "utf8"));
  const validate = new Ajv2020({ strict: false, allowUnionTypes: true }).compile(schema);
  const base = { capability: "acme.briefing", version: "1.0.0", description: "A briefing." };
  const briefing = (boundary) => ({ ...base, workBriefing: { boundary, modes: WORK_BRIEFING.modes } });
  for (const path of [WORK_BRIEFING.boundary, `./${WORK_BRIEFING.boundary}`]) assert.equal(validate(briefing(path)), true, `${path}: ${JSON.stringify(validate.errors)}`);
  for (const path of [".", "./", "./.", "injects/a\u0000.md", "../x.md", "/x.md"]) assert.equal(validate(briefing(path)), false, JSON.stringify(path));
  const layers = { ...base, requiresLayers: ["messaging"] };
  assert.equal(validate(layers), false, "requiresLayers with no compatibility");
  assert.equal(validate({ ...layers, compatibility: {} }), false, "requiresLayers with no compatibility.oats");
  assert.equal(validate({ ...layers, compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` } }), true, JSON.stringify(validate.errors));
});

test("the workBriefing manifest field: every work mode required, unknown keys and modes refused, each path inside the capability", () => {
  const modes = { ...WORK_BRIEFING.modes };
  const problems = (workBriefing) => manifestContract({ capability: "acme.b", workBriefing }).problems.map((p) => p.pointer);
  assert.deepEqual(problems(WORK_BRIEFING), []);
  assert.deepEqual(problems({ ...WORK_BRIEFING, extra: 1 }), ["/workBriefing"]);
  assert.deepEqual(problems("injects/b.md"), ["/workBriefing"]);
  const { attached, ...missing } = modes; void attached;
  assert.deepEqual(problems({ boundary: WORK_BRIEFING.boundary, modes: missing }), ["/workBriefing/modes"]);
  assert.deepEqual(problems({ boundary: WORK_BRIEFING.boundary, modes: { ...modes, remote: "r.md" } }), ["/workBriefing/modes"]);
  assert.deepEqual(problems({ boundary: "../outside.md", modes: { ...modes, worktree: "/abs.md" } }), ["/workBriefing/boundary", "/workBriefing/modes/worktree"]);
});

// The copy must hold every file the briefing declares: the one this directory-mode spawn composes, and
// one it does not (worktree's), which a spawn in that mode, or a home's later upgrade, would need.
for (const [what, rel] of [["the file this spawn composes", WORK_BRIEFING.modes.directory], ["a mode's file this spawn does not compose", WORK_BRIEFING.modes.worktree]]) {
  test(`a workBriefing file absent from the capability's copy (${what}) refuses the spawn, as a missing inject does, and leaves no home`, (t) => {
    const broken = briefingCore();
    delete broken["oats.core"].files[rel];
    const fx = v2Deployment({ t, souls: { dev: { soul: withBriefingCore() } }, capabilities: broken });
    const e = refused(fx.cli(["spawn", "dev", "--purpose", "x", "--no-launch", "--json"]), "spawn");
    assert.equal(e.code, "E_MATERIALIZE_RESOLUTION");
    assert.match(e.message, new RegExp(`module oats\\.core: workBriefing file ${rel.replace(".", "\\.")} is missing from the fetched capability`));
    assert.deepEqual(readdirSync(join(fx.root, "dev", "instances")).filter((n) => !n.startsWith(".")), [], "no home is left");
  });
}
