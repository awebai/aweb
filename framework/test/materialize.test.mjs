import "../scripts/test-file-tmpdir.mjs";
/** lib/materialize.mjs — copy whole, compose, record (contract §5).
 *
 * The fetch is IN-MEMORY: a fixture map of (repoKey@commit:dir) → files, written to the
 * destination the way fetchRemoteTree would (staging dir + rename, exec bits from the
 * fixture). The digest it reports is the REAL lib/remote.mjs#contentDigest over what it
 * wrote, so the module under test verifies against the real framing. `remote` stays the
 * real lib/remote.mjs (parseRepoRef + contentDigest). No git, no network, no `oats setup`. */
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { contentDigest } from "../lib/remote.mjs";
import { driftOf, materialize as materializeHome, refForKey, stageMaterialize } from "../lib/materialize.mjs";
import { toCapabilityRows } from "../lib/instance-resolution.mjs";
import { git, v2Deployment } from "./helpers/v2-deployment.mjs";
import { startGated } from "./helpers/fs-gate-preload.mjs";
import { leaveEnclosingInstance } from "./helpers/host-fixture.mjs";

const roots = [];
function scratch() { const d = mkdtempSync(join(tmpdir(), "oats-materialize-")); roots.push(d); return d; }
test.after(() => { for (const d of roots) rmSync(d, { recursive: true, force: true }); });
async function caughtAsync(promise) { try { await promise; } catch (e) { return e; } assert.fail("expected a rejection"); }

const COMMIT_A = "a".repeat(40), COMMIT_B = "b".repeat(40), COMMIT_P = "c".repeat(40);
const AGENTS_KEY = "github.com/northwind/agents";
const PLATFORM_KEY = "github.com/northwind/platform";
const PKG_KEY = "github.com/northwind/pkg-okf";

/** file spec: string → 0644 text; { text, exec: true } → 0755. */
const fixtures = {
  [`${AGENTS_KEY}@${COMMIT_A}:capabilities/nw-release-tooling`]: {
    "oats.json": JSON.stringify({ capability: "nw-release-tooling", version: "1.0.0", skills: ["skills/cut-release"], inject: "injects/release-policy.md" }),
    "skills/cut-release/SKILL.md": "---\nname: cut-release\ndescription: Cut a release.\n---\n\nRun `nw-release cut`.\n",
    "skills/cut-release/scripts/cut.sh": { text: "#!/bin/sh\necho cut\n", exec: true },
    "skills/cut-release/reference/notes/steps.md": "1. tag\n2. push\n",
    "injects/release-policy.md": "## Release policy\n\nEvery release is cut from main.\n",
    "bin/nw-release": { text: "#!/bin/sh\nexit 0\n", exec: true },
  },
  [`${PLATFORM_KEY}@${COMMIT_B}:capabilities/nw-house-style`]: {
    "oats.json": JSON.stringify({ capability: "nw-house-style", version: "0.2.0", inject: "injects/house-style.md" }),
    "injects/house-style.md": "## House style\n\nShort sentences.\n",
  },
  // Two skill directories whose SKILL.md live at different paths: a flat home cannot hold both under one name.
  [`${PLATFORM_KEY}@${COMMIT_B}:capabilities/nw-twins`]: {
    "oats.json": JSON.stringify({ capability: "nw-twins", version: "0.1.0", skills: ["skills/twin", "extra/twin"] }),
    "skills/twin/SKILL.md": "---\nname: twin\ndescription: One.\n---\n",
    "extra/twin/SKILL.md": "---\nname: twin\ndescription: Two.\n---\n",
  },
  [`${PKG_KEY}@${COMMIT_P}:oats-package/capabilities/oats.okf`]: {
    "oats.json": JSON.stringify({ capability: "oats.okf", version: "2.1.3", layer: "knowledge", skills: ["skills"], inject: "injects/okf.md" }),
    "skills/okf/SKILL.md": "---\nname: okf\ndescription: Knowledge bundles.\n---\n\nValidate with okf-validate.\n",
    "skills/okf/scripts/okf-validate.mjs": { text: "#!/usr/bin/env node\nconsole.log('ok')\n", exec: true },
    "injects/okf.md": "## Knowledge (OKF)\n\nYour soul is a bundle.\n",
  },
};

/** An in-memory fetch with fetchRemoteTree's shape: (ref, commit, dir, destDir) → { files, bytes, digest }. */
function memoryFetch({ failOn, digestOf = contentDigest, calls = [] } = {}) {
  return async (ref, commit, dir, destDir) => {
    calls.push({ ref, commit, dir, destDir });
    const key = ref.startsWith("git:") ? ref.slice(4) : `local/${ref}`;
    const spec = fixtures[`${key}@${commit}:${dir}`];
    if (!spec) { const e = new Error(`${dir} missing in ${key}@${commit}`); e.code = "E_REMOTE_PATH_MISSING"; e.details = { path: dir, key, commit }; throw e; }
    if (failOn && key.endsWith(failOn)) throw Object.assign(new Error(`network down for ${key}`), { code: "E_REMOTE_UNREADABLE", details: { url: key, reason: "network" } });
    const staging = `${destDir}.tmp-${process.pid}`;
    mkdirSync(staging, { recursive: true, mode: 0o755 });
    let files = 0, bytes = 0;
    for (const [rel, value] of Object.entries(spec)) {
      const text = typeof value === "string" ? value : value.text;
      const target = join(staging, ...rel.split("/"));
      mkdirSync(dirname(target), { recursive: true, mode: 0o755 });
      writeFileSync(target, text, { mode: typeof value === "object" && value.exec ? 0o755 : 0o644 });
      files += 1; bytes += Buffer.byteLength(text);
    }
    renameSync(staging, destDir);
    return { files, bytes, digest: digestOf(destDir) };
  };
}

// The soul's canonical AGENTS.md lives OUTSIDE the home (a home carries no soul
// link); spawn hands it to materialize, as `soulAgentsMd` or `soulDir`.
const SOUL_OF_HOME = new Map();
function makeHome(base, { soulAgents = "# Soul\n\nYou are the release expert.\n", instance } = {}) {
  const home = join(base, "instances", "release-expert-1");
  const soulDir = join(base, "souls", "release-expert");
  mkdirSync(home, { recursive: true }); mkdirSync(soulDir, { recursive: true });
  writeFileSync(join(soulDir, "AGENTS.md"), soulAgents);
  SOUL_OF_HOME.set(home, soulDir);
  if (instance) writeFileSync(join(home, "instance.json"), JSON.stringify(instance, null, 2) + "\n");
  return home;
}
const materialize = (resolution, home, options = {}) => materializeHome(resolution, home, { ...(SOUL_OF_HOME.has(home) ? { soulDir: SOUL_OF_HOME.get(home) } : {}), ...options });

const LOCK = {
  lockfileVersion: 3,
  packages: {
    "oats.okf": { source: `git:${PKG_KEY}@v2.1.3`, path: "oats-package", version: "2.1.3", commit: COMMIT_P, integrity: `sha256-${"0".repeat(64)}`, capabilities: ["oats.okf"], approved: { executables: `sha256-${"1".repeat(64)}`, at: "2026-09-23T00:00:00.000Z" } },
  },
};

function resolution({ modules, skills, injects, payloads } = {}) {
  return {
    resolutionApi: 1,
    soul: { name: "release-expert", repoKey: AGENTS_KEY, commit: COMMIT_A, team: "engineering", path: "souls/release-expert" },
    modules: modules ?? [
      { name: "nw-release-tooling", from: { kind: "member", repoKey: AGENTS_KEY, commit: COMMIT_A }, manifest: { capability: "nw-release-tooling", version: "1.0.0", skills: ["skills/cut-release"], inject: "injects/release-policy.md" }, layer: null, private: false },
      { name: "nw-house-style", from: { kind: "member", repoKey: PLATFORM_KEY, commit: COMMIT_B }, manifest: { capability: "nw-house-style", version: "0.2.0", inject: "injects/house-style.md" }, layer: null, private: false },
      { name: "oats.okf", from: { kind: "package", package: "oats.okf", version: "2.1.3", commit: COMMIT_P, integrity: LOCK.packages["oats.okf"].integrity }, manifest: { capability: "oats.okf", version: "2.1.3", layer: "knowledge", skills: ["skills"], inject: "injects/okf.md" }, layer: "knowledge", private: false },
    ],
    slots: { knowledge: "oats.okf", messaging: null, tasks: null },
    payloads: payloads ?? { "oats.okf": { bundle: "soul/knowledge" } },
    skills: skills ?? [
      { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
      { module: "oats.okf", name: "okf", path: "skills/okf" },
    ],
    injects: injects ?? [
      { module: "nw-release-tooling", path: "injects/release-policy.md" },
      { module: "nw-house-style", path: "injects/house-style.md" },
      { module: "oats.okf", path: "injects/okf.md" },
    ],
    revision: "0123456789abcdef01234567",
  };
}

function listAll(dir, prefix = "") {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name), rel = prefix ? `${prefix}/${name}` : name, st = lstatSync(p);
    out.push(rel + (st.isDirectory() ? "/" : st.isSymbolicLink() ? "@" : ""));
    if (st.isDirectory()) out.push(...listAll(p, rel));
  }
  return out;
}

/* ───────────────────────────── happy path ─────────────────────────────── */

test("materialize: whole-copy layout — modules, skills copied (not linked), exec bit, AGENTS.md markers, aliases, instance.json", async () => {
  const base = scratch();
  const home = makeHome(base, { instance: { instance: "release-expert-1", agent: "release-expert", createdAt: "2026-09-23T10:00:00.000Z", backend: "tmux" } });
  const calls = [];
  const kernelBlock = { source: "kernel:instance-boundary", file: "/framework/injects/instance-boundary.md", content: "## Your two directories\n\nHome and work." };
  const out = await materialize(resolution(), home, {
    fetch: memoryFetch({ calls }), lock: LOCK, blocks: [kernelBlock], now: () => "2026-09-23T12:00:00.000Z",
  });

  // Sources fetched exactly per contract: member → capabilities/<name>; package → <lock.path>/capabilities/<name>.
  assert.deepEqual(calls.map((c) => [c.ref, c.commit, c.dir]), [
    [`git:${AGENTS_KEY}`, COMMIT_A, "capabilities/nw-release-tooling"],
    [`git:${PLATFORM_KEY}`, COMMIT_B, "capabilities/nw-house-style"],
    [`git:${PKG_KEY}`, COMMIT_P, "oats-package/capabilities/oats.okf"],
  ]);
  for (const c of calls) assert.ok(c.destDir.includes(`${join(".oats", ".staging-")}`), "fetch writes into the staging dir, never the final path");

  // Modules: whole capability dirs, including bin/ and oats.json.
  const modulesRoot = join(home, ".oats", "modules");
  assert.deepEqual(readdirSync(modulesRoot).sort(), ["nw-house-style", "nw-release-tooling", "oats.okf"]);
  assert.ok(statSync(join(modulesRoot, "nw-release-tooling", "bin", "nw-release")).isFile());
  assert.ok(statSync(join(modulesRoot, "nw-release-tooling", "oats.json")).isFile());
  assert.equal(statSync(join(modulesRoot, "nw-release-tooling", "bin", "nw-release")).mode & 0o111, 0o111);
  for (const m of out.modules) {
    assert.equal(m.digest, contentDigest(join(modulesRoot, m.name)), `${m.name} recorded digest is the on-disk digest`);
    assert.match(m.digest, /^sha256-[0-9a-f]{64}$/);
  }
  assert.deepEqual(out.modules.map((m) => m.name), ["nw-release-tooling", "nw-house-style", "oats.okf"]);
  assert.equal(out.modules[2].from.kind, "package");

  // Skills: FULL copies FLAT under .agents/skills/<skill>/ (one level deep, where harnesses
  // discover them), nested dirs and exec bits preserved.
  const skillsRoot = join(home, ".agents", "skills");
  assert.deepEqual(readdirSync(skillsRoot).sort(), ["cut-release", "okf"], "every module's skills flat; a module without skills adds none");
  const cut = join(skillsRoot, "cut-release");
  assert.ok(lstatSync(cut).isDirectory() && !lstatSync(cut).isSymbolicLink(), "skill dir is a real directory");
  assert.ok(lstatSync(join(cut, "SKILL.md")).isFile() && !lstatSync(join(cut, "SKILL.md")).isSymbolicLink(), "skill files are copies");
  assert.equal(readFileSync(join(cut, "SKILL.md"), "utf8"), fixtures[`${AGENTS_KEY}@${COMMIT_A}:capabilities/nw-release-tooling`]["skills/cut-release/SKILL.md"]);
  assert.equal(readFileSync(join(cut, "reference", "notes", "steps.md"), "utf8"), "1. tag\n2. push\n", "nested dirs copied");
  assert.equal(statSync(join(cut, "scripts", "cut.sh")).mode & 0o111, 0o111, "executable bit kept on the copied script");
  assert.equal(statSync(join(cut, "SKILL.md")).mode & 0o111, 0, "non-executables stay non-executable");
  assert.equal(statSync(join(skillsRoot, "okf", "scripts", "okf-validate.mjs")).mode & 0o111, 0o111);
  assert.deepEqual(out.skills.map((s) => [s.module, s.name]), [["nw-release-tooling", "cut-release"], ["oats.okf", "okf"]]);
  assert.equal(out.skills[0].path, cut);
  assert.ok(!listAll(home).some((p) => p.endsWith("@") && !/^(CLAUDE\.md|\.claude\/skills)@$/.test(p)), `no symlinks besides the two aliases: ${listAll(home).filter((p) => p.endsWith("@"))}`);

  // AGENTS.md: soul body first, then each module's inject (no instructionOrder: module order), then the caller's kernel block, same markers as the kernel.
  const agents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.equal(out.agentsMd, join(home, "AGENTS.md"));
  assert.ok(agents.startsWith("# Soul\n\nYou are the release expert.\n"));
  const markers = [...agents.matchAll(/<!-- (\/?)oats:([^ >]+)(?: src=([^ >]+))? -->/g)].map((m) => [m[1] ? "close" : "open", m[2], m[3]]);
  assert.deepEqual(markers, [
    ["open", "capability:nw-release-tooling", join(modulesRoot, "nw-release-tooling", "injects", "release-policy.md")], ["close", "capability:nw-release-tooling", undefined],
    ["open", "capability:nw-house-style", join(modulesRoot, "nw-house-style", "injects", "house-style.md")], ["close", "capability:nw-house-style", undefined],
    ["open", "capability:oats.okf", join(modulesRoot, "oats.okf", "injects", "okf.md")], ["close", "capability:oats.okf", undefined],
    ["open", "kernel:instance-boundary", "/framework/injects/instance-boundary.md"], ["close", "kernel:instance-boundary", undefined],
  ]);
  assert.deepEqual(out.blocks.map((b) => b.source), ["capability:nw-release-tooling", "capability:nw-house-style", "capability:oats.okf", "kernel:instance-boundary"], "outcome.blocks in the written order");
  assert.ok(agents.includes("\n<!-- oats:capability:nw-release-tooling src="), "marker format matches lib/instruction-composition.mjs");
  assert.ok(agents.includes("## Release policy\n\nEvery release is cut from main.\n<!-- /oats:capability:nw-release-tooling -->"));
  for (const m of markers) if (m[2]) assert.ok(existsSync(m[2]) || m[1].startsWith("kernel"), `src ${m[2]} points at the materialized module file`);

  // Aliases: relative symlinks.
  assert.ok(lstatSync(join(home, "CLAUDE.md")).isSymbolicLink());
  assert.equal(readlinkSync(join(home, "CLAUDE.md")), "AGENTS.md");
  assert.ok(lstatSync(join(home, ".claude", "skills")).isSymbolicLink());
  assert.equal(readlinkSync(join(home, ".claude", "skills")), join("..", ".agents", "skills"));
  assert.equal(readFileSync(join(home, ".claude", "skills", "cut-release", "SKILL.md"), "utf8"), readFileSync(join(cut, "SKILL.md"), "utf8"));

  // instance.json: modules + providers recorded, existing keys preserved.
  const ij = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(ij.instance, "release-expert-1");
  assert.equal(ij.agent, "release-expert");
  assert.equal(ij.createdAt, "2026-09-23T10:00:00.000Z");
  assert.equal(ij.backend, "tmux");
  assert.deepEqual(Object.keys(ij.modules).sort(), ["nw-house-style", "nw-release-tooling", "oats.okf"]);
  assert.deepEqual(ij.modules["nw-release-tooling"], {
    from: { kind: "member", repoKey: AGENTS_KEY, commit: COMMIT_A }, commit: COMMIT_A,
    digest: contentDigest(join(modulesRoot, "nw-release-tooling")), materializedAt: "2026-09-23T12:00:00.000Z",
  });
  assert.equal(ij.modules["oats.okf"].from.kind, "package");
  assert.equal(ij.modules["oats.okf"].commit, COMMIT_P);
  assert.deepEqual(ij.providers, { "oats.okf": { bundle: "soul/knowledge" } });
  assert.equal(ij.resolutionRevision, "0123456789abcdef01234567");
  assert.deepEqual(out.instanceJson, ij);

  // Nothing staged is left behind.
  assert.deepEqual(readdirSync(join(home, ".oats")), ["modules"]);
});

test("materialize: manifest fallback enumerates skills when the resolution carries no skill rows", async () => {
  const base = scratch();
  const home = makeHome(base);
  const res = resolution({ skills: [], injects: [] }); // fall back to manifests
  const out = await materialize(res, home, { fetch: memoryFetch(), lock: LOCK });
  assert.deepEqual(out.skills.map((s) => [s.module, s.name]), [["nw-release-tooling", "cut-release"], ["oats.okf", "okf"]]);
  const agents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.ok(agents.includes("<!-- oats:capability:nw-house-style src=") && agents.includes("## House style"));
});

test("materialize: package repo derived from the lock's git: source and from a catalog source; from.repoKey wins", async () => {
  const base = scratch();
  const only = (extra) => resolution({ modules: [{ name: "oats.okf", from: { kind: "package", package: "oats.okf", version: "2.1.3", commit: COMMIT_P, ...extra }, manifest: { capability: "oats.okf", version: "2.1.3" } }], skills: [], injects: [], payloads: {} });
  // git: source in the lock
  const h1 = makeHome(join(base, "one")); const c1 = [];
  await materialize(only(), h1, { fetch: memoryFetch({ calls: c1 }), lock: LOCK });
  assert.deepEqual(c1.map((c) => [c.ref, c.dir]), [[`git:${PKG_KEY}`, "oats-package/capabilities/oats.okf"]]);
  // catalog source → options.catalog[id].url
  const catalogLock = { lockfileVersion: 3, packages: { "oats.okf": { ...LOCK.packages["oats.okf"], source: "catalog:oats.okf" } } };
  const h2 = makeHome(join(base, "two")); const c2 = [];
  await materialize(only(), h2, { fetch: memoryFetch({ calls: c2 }), lock: catalogLock, catalog: { "oats.okf": { url: `https://${PKG_KEY}.git`, ref: "v2.1.3", path: "oats-package" } } });
  assert.deepEqual(c2.map((c) => [c.ref, c.dir]), [[`git:${PKG_KEY}`, "oats-package/capabilities/oats.okf"]]);
  // no way to know the repo → E_MATERIALIZE_SOURCE, home untouched
  const h3 = makeHome(join(base, "three"));
  const e = await caughtAsync(materialize(only(), h3, { fetch: memoryFetch(), lock: catalogLock }));
  assert.equal(e.code, "E_MATERIALIZE_SOURCE");
  assert.equal(e.details.package, "oats.okf");
  assert.deepEqual(listAll(h3), []);
  // from.repoKey recorded by the resolver wins over the lock
  const h4 = makeHome(join(base, "four")); const c4 = [];
  await materialize(only({ repoKey: PKG_KEY }), h4, { fetch: memoryFetch({ calls: c4 }), lock: catalogLock });
  assert.deepEqual(c4.map((c) => c.ref), [`git:${PKG_KEY}`]);
  // lock commit disagreeing with the resolution's pin → integrity
  const moved = { lockfileVersion: 3, packages: { "oats.okf": { ...LOCK.packages["oats.okf"], commit: COMMIT_B } } };
  const h5 = makeHome(join(base, "five"));
  const e5 = await caughtAsync(materialize(only(), h5, { fetch: memoryFetch(), lock: moved }));
  assert.equal(e5.code, "E_MATERIALIZE_INTEGRITY");
  assert.equal(e5.details.why, "lock");
  assert.equal(e5.provenance.why, "lock", "details reachable as provenance too");
});

/* ───────────────────────────── failure atomicity ─────────────────────────────── */

test("materialize: a fetch that throws midway leaves the home untouched and no staging dir", async () => {
  const base = scratch();
  const instance = { instance: "release-expert-1", createdAt: "2026-09-23T10:00:00.000Z" };
  const home = makeHome(base, { instance });
  const before = listAll(home);
  const calls = [];
  const e = await caughtAsync(materialize(resolution(), home, { fetch: memoryFetch({ failOn: "platform", calls }), lock: LOCK }));
  assert.equal(e.code, "E_REMOTE_UNREADABLE");
  assert.equal(calls.length, 2, "the first module was fetched, the second failed, the third was never attempted");
  assert.deepEqual(listAll(home), before, "home is exactly as it was");
  assert.ok(!existsSync(join(home, ".oats")), ".oats created only for staging is removed again");
  assert.ok(!existsSync(join(home, ".agents")));
  assert.ok(!existsSync(join(home, "AGENTS.md")));
  assert.ok(!existsSync(join(home, "CLAUDE.md")));
  assert.deepEqual(JSON.parse(readFileSync(join(home, "instance.json"), "utf8")), instance);
});

test("materialize: a pre-existing .oats/ survives a failure; only our staging dir is removed", async () => {
  const base = scratch();
  const home = makeHome(base);
  mkdirSync(join(home, ".oats"));
  writeFileSync(join(home, ".oats", "history.jsonl"), "");
  const e = await caughtAsync(materialize(resolution(), home, { fetch: memoryFetch({ failOn: "platform" }), lock: LOCK }));
  assert.equal(e.code, "E_REMOTE_UNREADABLE");
  assert.deepEqual(readdirSync(join(home, ".oats")), ["history.jsonl"]);
});

test("materialize: a capability absent at the source is E_CAPABILITY_MISSING and leaves nothing", async () => {
  const base = scratch();
  const home = makeHome(base);
  const res = resolution({ modules: [{ name: "nw-nope", from: { kind: "member", repoKey: AGENTS_KEY, commit: COMMIT_A }, manifest: {} }], skills: [], injects: [] });
  const e = await caughtAsync(materialize(res, home, { fetch: memoryFetch() }));
  assert.equal(e.code, "E_CAPABILITY_MISSING");
  assert.equal(e.details.path, "capabilities/nw-nope");
  assert.deepEqual(listAll(home), []);
});

test("materialize: digest mismatch between fetch report and the copy → E_MATERIALIZE_INTEGRITY, nothing left", async () => {
  const base = scratch();
  const home = makeHome(base);
  const lying = memoryFetch({ digestOf: () => `sha256-${"f".repeat(64)}` });
  const e = await caughtAsync(materialize(resolution(), home, { fetch: lying, lock: LOCK }));
  assert.equal(e.code, "E_MATERIALIZE_INTEGRITY");
  assert.equal(e.details.module, "nw-release-tooling");
  assert.equal(e.details.why, "copy");
  assert.equal(e.details.expected, `sha256-${"f".repeat(64)}`);
  assert.equal(e.details.actual, contentDigestOfFixture(`${AGENTS_KEY}@${COMMIT_A}:capabilities/nw-release-tooling`));
  assert.deepEqual(listAll(home), []);
});

test("materialize: a resolution-pinned module.digest that disagrees with the copy → E_MATERIALIZE_INTEGRITY (why: resolution)", async () => {
  const base = scratch();
  const home = makeHome(base);
  const res = resolution();
  res.modules[1].digest = `sha256-${"e".repeat(64)}`;
  const e = await caughtAsync(materialize(res, home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e.code, "E_MATERIALIZE_INTEGRITY");
  assert.equal(e.details.module, "nw-house-style");
  assert.equal(e.details.why, "resolution");
  assert.deepEqual(listAll(home), []);
  // and a matching pin passes, recording it
  const home2 = makeHome(join(base, "two"));
  const res2 = resolution();
  res2.modules[1].digest = contentDigestOfFixture(`${PLATFORM_KEY}@${COMMIT_B}:capabilities/nw-house-style`);
  const out = await materialize(res2, home2, { fetch: memoryFetch(), lock: LOCK });
  assert.equal(out.modules[1].digest, res2.modules[1].digest);
});

/** Digest of a fixture spec as fetchRemoteTree would report it (computed by writing it once). */
function contentDigestOfFixture(id) {
  const d = mkdtempSync(join(tmpdir(), "oats-materialize-fx-")); roots.push(d);
  const dest = join(d, "tree");
  mkdirSync(dest);
  for (const [rel, value] of Object.entries(fixtures[id])) {
    const text = typeof value === "string" ? value : value.text;
    const target = join(dest, ...rel.split("/"));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, text, { mode: typeof value === "object" && value.exec ? 0o755 : 0o644 });
  }
  return contentDigest(dest);
}

test("materialize: duplicate skill names across modules → E_SKILL_DUPLICATE naming both; declared-but-missing skill/inject → E_MATERIALIZE_RESOLUTION", async () => {
  const base = scratch();
  const home = makeHome(base);
  const dup = resolution({ skills: [
    { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
    { module: "oats.okf", name: "cut-release", path: "skills/okf" },
  ] });
  const e = await caughtAsync(materialize(dup, home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e.code, "E_SKILL_DUPLICATE");
  assert.deepEqual(e.details, { name: "cut-release", modules: ["nw-release-tooling", "oats.okf"] });
  assert.deepEqual(listAll(home), []);

  const missingSkill = resolution({ skills: [{ module: "nw-house-style", name: "ghost", path: "skills/ghost" }] });
  const e2 = await caughtAsync(materialize(missingSkill, home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e2.code, "E_MATERIALIZE_RESOLUTION");
  assert.equal(e2.details.skill, "ghost");

  const escaping = resolution({ skills: [{ module: "nw-house-style", name: "x", path: "../../etc" }] });
  const e3 = await caughtAsync(materialize(escaping, home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e3.code, "E_MATERIALIZE_RESOLUTION");
  assert.match(e3.message, /does not stay inside the module/);

  const missingInject = resolution({ injects: [{ module: "nw-house-style", path: "injects/nope.md" }] });
  const e4 = await caughtAsync(materialize(missingInject, home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e4.code, "E_MATERIALIZE_RESOLUTION");
  assert.equal(e4.details.path, "injects/nope.md");
  assert.deepEqual(listAll(home), []);
});

test("materialize: skills are flat, so one name from two paths of ONE module is E_SKILL_DUPLICATE; a repeated row is one skill; an existing skill dir is never overwritten", async () => {
  const twins = { name: "nw-twins", from: { kind: "member", repoKey: PLATFORM_KEY, commit: COMMIT_B }, manifest: { capability: "nw-twins", version: "0.1.0", skills: ["skills/twin", "extra/twin"] }, layer: null, private: false };
  const base = scratch();
  const home = makeHome(base);
  const viaManifest = await caughtAsync(materialize(resolution({ modules: [twins], skills: [], injects: [], payloads: {} }), home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(viaManifest.code, "E_SKILL_DUPLICATE");
  assert.deepEqual(viaManifest.details, { name: "twin", modules: ["nw-twins", "nw-twins"] });
  assert.match(viaManifest.message, /nw-twins \(skills\/twin and extra\/twin\)/);
  assert.deepEqual(listAll(home), []);

  const repeated = resolution({ skills: [
    { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
    { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
  ] });
  const out = await materialize(repeated, home, { fetch: memoryFetch(), lock: LOCK });
  assert.deepEqual(out.skills.map((s) => s.name), ["cut-release", "okf"], "the repeated row lands once (okf comes from its manifest)");

  // Case-only differences are one directory on APFS/NTFS: refused, never merged.
  const cased = resolution({ skills: [
    { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
    { module: "oats.okf", name: "Cut-Release", path: "skills/okf" },
  ] });
  const home3 = makeHome(scratch());
  const caseDup = await caughtAsync(materialize(cased, home3, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(caseDup.code, "E_SKILL_DUPLICATE");
  assert.deepEqual(caseDup.details, { name: "Cut-Release", modules: ["nw-release-tooling", "oats.okf"] });
  assert.deepEqual(listAll(home3), []);

  const home2 = makeHome(scratch());
  mkdirSync(join(home2, ".agents", "skills", "okf"), { recursive: true });
  writeFileSync(join(home2, ".agents", "skills", "okf", "SKILL.md"), "mine");
  const taken = await caughtAsync(materialize(resolution(), home2, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(taken.code, "E_MATERIALIZE_HOME");
  assert.equal(taken.details.skill, "okf");
  assert.equal(readFileSync(join(home2, ".agents", "skills", "okf", "SKILL.md"), "utf8"), "mine", "the existing skill is untouched");
  assert.deepEqual(readdirSync(join(home2, ".agents", "skills")), ["okf"], "nothing else placed");
  assert.ok(!existsSync(join(home2, "AGENTS.md")) && !existsSync(join(home2, ".oats", "modules", "oats.okf")), "no partial commit");
});

test("materialize: capability injects follow resolution.instructionOrder (an omitted module after, by module order), the caller's blocks last; a bad order is E_MATERIALIZE_RESOLUTION", async () => {
  const base = scratch();
  const kernel = [
    { source: "kernel:instance-boundary", file: "/framework/injects/instance-boundary.md", content: "Boundary." },
    { source: "work-mode:worktree", file: "/framework/injects/work-worktree.md", content: "Worktree." },
  ];
  const sources = (agents) => [...agents.matchAll(/^<!-- oats:(\S+) src=/gm)].map((m) => m[1]);
  const home = makeHome(base);
  const out = await materialize({ ...resolution(), instructionOrder: ["oats.okf", "nw-house-style", "nw-release-tooling"] }, home, { fetch: memoryFetch(), lock: LOCK, blocks: kernel });
  const order = ["capability:oats.okf", "capability:nw-house-style", "capability:nw-release-tooling", "kernel:instance-boundary", "work-mode:worktree"];
  assert.deepEqual(sources(readFileSync(join(home, "AGENTS.md"), "utf8")), order, "the order, not module (name) order; kernel blocks close the file in their own order");
  assert.deepEqual(out.blocks.map((b) => b.source), order);
  assert.deepEqual(out.modules.map((m) => m.name), ["nw-release-tooling", "nw-house-style", "oats.okf"], "modules keep their order");

  const partial = makeHome(join(base, "partial"));
  await materialize({ ...resolution(), instructionOrder: ["oats.okf"] }, partial, { fetch: memoryFetch(), lock: LOCK, blocks: kernel });
  assert.deepEqual(sources(readFileSync(join(partial, "AGENTS.md"), "utf8")),
    ["capability:oats.okf", "capability:nw-release-tooling", "capability:nw-house-style", "kernel:instance-boundary", "work-mode:worktree"]);

  for (const [instructionOrder, path] of [["oats.okf", "/instructionOrder"], [["nw-house-style", "ghost"], "/instructionOrder/1"], [["oats.okf", "oats.okf"], "/instructionOrder/1"]]) {
    const refused = makeHome(join(base, `bad-${path.replace(/\W/g, "")}-${String(instructionOrder).length}`));
    const e = await caughtAsync(materialize({ ...resolution(), instructionOrder }, refused, { fetch: memoryFetch(), lock: LOCK }));
    assert.equal(e.code, "E_MATERIALIZE_RESOLUTION", JSON.stringify(instructionOrder));
    assert.equal(e.details.path, path);
    assert.ok(!existsSync(join(refused, "AGENTS.md")), "refused before anything is written");
  }
});

test("materialize: refuses to overwrite a module already in the home; invalid resolution / missing home are named errors", async () => {
  const base = scratch();
  const home = makeHome(base);
  mkdirSync(join(home, ".oats", "modules", "nw-house-style"), { recursive: true });
  const e = await caughtAsync(materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e.code, "E_MATERIALIZE_HOME");
  assert.equal(e.details.module, "nw-house-style");
  assert.deepEqual(readdirSync(join(home, ".oats")), ["modules"], "nothing staged when preflight refuses");

  const e2 = await caughtAsync(materialize({ resolutionApi: 2, modules: [] }, home, { fetch: memoryFetch() }));
  assert.equal(e2.code, "E_MATERIALIZE_RESOLUTION");
  const e3 = await caughtAsync(materialize(resolution({ modules: [{ name: "../evil", from: { kind: "member", repoKey: AGENTS_KEY, commit: COMMIT_A } }] }), home, { fetch: memoryFetch() }));
  assert.equal(e3.code, "E_MATERIALIZE_RESOLUTION");
  assert.equal(e3.details.path, "/modules/0/name");
  const e4 = await caughtAsync(materialize(resolution(), join(base, "nowhere"), { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e4.code, "E_MATERIALIZE_HOME");
});

/* ───────────────────────────── instance.json merge & aliases ─────────────────────────────── */

test("materialize: instance.json merge preserves other keys and replaces modules/providers; soul body from options; aliases kept when present", async () => {
  const base = scratch();
  const home = join(base, "home");
  mkdirSync(join(home, ".claude"), { recursive: true });
  // No soul/ link in this home: body comes from options.soulAgentsMd. Pre-existing aliases point elsewhere and must be left alone.
  writeFileSync(join(home, "instance.json"), JSON.stringify({
    instance: "x-1", parent: "coordinator-3", work: { mode: "worktree", path: "/tmp/wt" },
    modules: { stale: { from: { kind: "member", repoKey: "old", commit: COMMIT_B }, commit: COMMIT_B, digest: "sha256-00", materializedAt: "2020-01-01T00:00:00.000Z" } },
    providers: { "oats.aweb": { seat: "retained" } },
  }));
  writeFileSync(join(home, "CLAUDE.md"), "custom alias content\n");
  const { symlinkSync } = await import("node:fs");
  symlinkSync(join("..", "elsewhere"), join(home, ".claude", "skills"));
  const res = resolution({ modules: [{ name: "nw-house-style", from: { kind: "member", repoKey: PLATFORM_KEY, commit: COMMIT_B }, manifest: { inject: "injects/house-style.md" } }], skills: [], injects: [], payloads: { "nw-house-style": { tone: "dry" } } });
  const out = await materialize(res, home, { fetch: memoryFetch(), soulAgentsMd: "# From options\n" });
  const ij = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(ij.instance, "x-1");
  assert.equal(ij.parent, "coordinator-3");
  assert.deepEqual(ij.work, { mode: "worktree", path: "/tmp/wt" });
  assert.deepEqual(Object.keys(ij.modules), ["nw-house-style"], "modules is REPLACED by this materialization (no stale rows)");
  assert.deepEqual(ij.providers, { "nw-house-style": { tone: "dry" } }, "providers = resolution.payloads");
  assert.ok(readFileSync(join(home, "AGENTS.md"), "utf8").startsWith("# From options\n"));
  assert.equal(readFileSync(join(home, "CLAUDE.md"), "utf8"), "custom alias content\n", "an existing CLAUDE.md is not replaced");
  assert.equal(readlinkSync(join(home, ".claude", "skills")), join("..", "elsewhere"), "an existing .claude/skills is not replaced");
  assert.equal(out.skills.length, 0);
  assert.ok(!existsSync(join(home, ".agents", "skills", "nw-house-style")), "no skills dir for a module without skills");
  assert.ok(lstatSync(join(home, ".agents", "skills")).isDirectory(), "the canonical skills root exists regardless");
});

test("materialize: AGENTS.md body may come from options.soulDir; a missing body is E_MATERIALIZE_RESOLUTION before anything is fetched", async () => {
  const base = scratch();
  const home = join(base, "home"); mkdirSync(home);
  const soulDir = join(base, "souls", "x"); mkdirSync(soulDir, { recursive: true });
  writeFileSync(join(soulDir, "AGENTS.md"), "# Soul from dir\n");
  const calls = [];
  const e = await caughtAsync(materialize(resolution(), home, { fetch: memoryFetch({ calls }), lock: LOCK }));
  assert.equal(e.code, "E_MATERIALIZE_RESOLUTION");
  assert.equal(calls.length, 0);
  assert.deepEqual(listAll(home), []);
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK, soulDir });
  assert.ok(readFileSync(join(home, "AGENTS.md"), "utf8").startsWith("# Soul from dir\n"));
});

/* ───────────────────────────── driftOf ─────────────────────────────── */

test("driftOf: current / moved / missing (unconfirmed member, capability absent); packages against the lock", () => {
  const instanceJson = {
    modules: {
      "nw-release-tooling": { from: { kind: "member", repoKey: AGENTS_KEY, commit: COMMIT_A }, commit: COMMIT_A, digest: "sha256-x", materializedAt: "t" },
      "nw-house-style": { from: { kind: "member", repoKey: PLATFORM_KEY, commit: COMMIT_B }, commit: COMMIT_B, digest: "sha256-y", materializedAt: "t" },
      "nw-brand-voice": { from: { kind: "member", repoKey: "github.com/northwind/marketing", commit: COMMIT_B }, commit: COMMIT_B, digest: "sha256-z", materializedAt: "t" },
      "nw-warehouse-access": { from: { kind: "member", repoKey: "github.com/northwind/data", commit: COMMIT_B }, commit: COMMIT_B, digest: "sha256-w", materializedAt: "t" },
      "oats.okf": { from: { kind: "package", package: "oats.okf", version: "2.1.3", commit: COMMIT_P }, commit: COMMIT_P, digest: "sha256-p", materializedAt: "t" },
    },
  };
  const NEW = "d".repeat(40);
  const discovery = {
    members: [
      { key: AGENTS_KEY, commit: COMMIT_A, confirmed: true, capabilities: [{ name: "nw-release-tooling" }] },
      { key: PLATFORM_KEY, commit: NEW, confirmed: true, capabilities: [{ name: "nw-house-style" }] },
      { key: "github.com/northwind/marketing", commit: NEW, confirmed: true, capabilities: [{ name: "nw-campaign-metrics" }] }, // capability removed
      { key: "github.com/northwind/data", commit: null, confirmed: false, reason: "cannot-read" },
    ],
  };
  const rows = driftOf(instanceJson, discovery);
  const byName = Object.fromEntries(rows.map((r) => [r.module, r]));
  assert.deepEqual(rows.map((r) => r.module), ["nw-brand-voice", "nw-house-style", "nw-release-tooling", "nw-warehouse-access", "oats.okf"], "sorted by module");
  assert.equal(byName["nw-release-tooling"].status, "current");
  assert.deepEqual(byName["nw-release-tooling"].recorded, { repoKey: AGENTS_KEY, commit: COMMIT_A });
  assert.deepEqual(byName["nw-release-tooling"].current, { commit: COMMIT_A, version: null }, "a member capability without a manifest version");
  assert.equal(byName["nw-house-style"].status, "moved");
  assert.deepEqual(byName["nw-house-style"].current, { commit: NEW, version: null });
  assert.equal(byName["nw-brand-voice"].status, "missing");
  assert.equal(byName["nw-brand-voice"].reason, "capability-absent");
  assert.deepEqual(byName["nw-brand-voice"].current, { commit: NEW }, "the member's current commit is still reported");
  assert.equal(byName["nw-warehouse-access"].status, "missing");
  assert.equal(byName["nw-warehouse-access"].reason, "cannot-read");
  assert.equal(byName["nw-warehouse-access"].current, null);
  // a member no longer listed at all
  const gone = driftOf(instanceJson, { members: [] });
  assert.ok(gone.every((r) => r.from.kind === "package" || (r.status === "missing" && r.reason === "unconfirmed")));
  // packages: no lock → current; lock decides otherwise
  assert.equal(byName["oats.okf"].status, "current");
  const withLock = Object.fromEntries(driftOf(instanceJson, discovery, { lock: LOCK }).map((r) => [r.module, r]));
  assert.equal(withLock["oats.okf"].status, "current");
  assert.deepEqual(withLock["oats.okf"].current, { commit: COMMIT_P, version: "2.1.3" });
  const bumped = { lockfileVersion: 3, packages: { "oats.okf": { ...LOCK.packages["oats.okf"], version: "2.2.0", commit: NEW } } };
  assert.equal(Object.fromEntries(driftOf(instanceJson, discovery, { lock: bumped }).map((r) => [r.module, r]))["oats.okf"].status, "moved");
  const dropped = { lockfileVersion: 3, packages: {} };
  const d = Object.fromEntries(driftOf(instanceJson, discovery, { lock: dropped }).map((r) => [r.module, r]))["oats.okf"];
  assert.equal(d.status, "missing"); assert.equal(d.reason, "package-absent");
  // empty / malformed input → no rows, no throw
  assert.deepEqual(driftOf({}, discovery), []);
  assert.deepEqual(driftOf(null, null), []);
});

test("refForKey: hosted keys → git:<key>; local keys → the absolute path", () => {
  assert.equal(refForKey("github.com/org/repo"), "git:github.com/org/repo");
  assert.equal(refForKey("local//tmp/remotes/agents.git"), "/tmp/remotes/agents.git");
});

/* ───────────────────────────── default fetch: real lib/remote.mjs over a local bare repo ─────────────────────────────── */

test("materialize: default fetch (remote.fetchRemoteTree) copies a member capability from a real bare repo; remoteOptions.cacheDir threaded", async () => {
  const { execFileSync } = await import("node:child_process");
  const base = scratch();
  const env = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
    GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z", GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z" };
  const git = (cwd, ...args) => execFileSync("git", args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] }).toString("utf8").trim();
  const bare = join(base, "agents.git"), work = join(base, "work");
  git(base, "init", "-q", "--bare", "-b", "main", bare);
  git(base, "init", "-q", "-b", "main", work);
  mkdirSync(join(work, "capabilities", "nw-x", "skills", "do-x", "scripts"), { recursive: true });
  mkdirSync(join(work, "capabilities", "nw-x", "injects"), { recursive: true });
  writeFileSync(join(work, "capabilities", "nw-x", "oats.json"), JSON.stringify({ capability: "nw-x", version: "1.0.0", skills: ["skills/do-x"], inject: "injects/x.md" }));
  writeFileSync(join(work, "capabilities", "nw-x", "skills", "do-x", "SKILL.md"), "---\nname: do-x\ndescription: X.\n---\n\nDo x.\n");
  writeFileSync(join(work, "capabilities", "nw-x", "skills", "do-x", "scripts", "x.sh"), "#!/bin/sh\necho x\n", { mode: 0o755 });
  writeFileSync(join(work, "capabilities", "nw-x", "injects", "x.md"), "## X\n\nInject x.\n");
  git(work, "add", "-A"); git(work, "commit", "-q", "-m", "cap"); git(work, "remote", "add", "origin", bare); git(work, "push", "-q", "origin", "HEAD:main");
  const commit = git(work, "rev-parse", "HEAD");
  const key = `local/${bare}`;

  const home = makeHome(base);
  const cacheDir = join(base, "cache");
  const res = resolution({ modules: [{ name: "nw-x", from: { kind: "member", repoKey: key, commit }, manifest: { capability: "nw-x", version: "1.0.0", skills: ["skills/do-x"], inject: "injects/x.md" } }], skills: [], injects: [], payloads: {} });
  const out = await materialize(res, home, { remoteOptions: { cacheDir } });
  assert.ok(existsSync(cacheDir), "the remote cache lives where remoteOptions said, not under ~/.cache");
  assert.equal(out.modules[0].digest, contentDigest(join(home, ".oats", "modules", "nw-x")));
  assert.equal(statSync(join(home, ".agents", "skills", "do-x", "scripts", "x.sh")).mode & 0o111, 0o111);
  assert.ok(readFileSync(join(home, "AGENTS.md"), "utf8").includes("<!-- oats:capability:nw-x src="));
  assert.equal(JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).modules["nw-x"].from.repoKey, key);
});

/* ───────────────────────────── Phase B regressions (adversarial + e2e review) ── */

// A fixture whose capability directory ≠ capability name (every real package: oats-okf → oats.okf).
fixtures[`${PKG_KEY}@${COMMIT_P}:oats-package/capabilities/oats-okf-dir`] = fixtures[`${PKG_KEY}@${COMMIT_P}:oats-package/capabilities/oats.okf`];
fixtures[`${AGENTS_KEY}@${COMMIT_A}:capabilities/release-tooling-dir`] = fixtures[`${AGENTS_KEY}@${COMMIT_A}:capabilities/nw-release-tooling`];

test("e2e HIGH: a module is fetched from the resolver-recorded `dir` (manifest-listed), not from capabilities/<name>", async () => {
  const base = scratch();
  const home = makeHome(base);
  const res = resolution();
  res.modules = res.modules.map((m) => m.name === "oats.okf" ? { ...m, dir: "oats-package/capabilities/oats-okf-dir" } : m.name === "nw-release-tooling" ? { ...m, dir: "capabilities/release-tooling-dir" } : m);
  const calls = [];
  const out = await materialize(res, home, { fetch: memoryFetch({ calls }), lock: LOCK });
  assert.deepEqual(calls.map((c) => c.dir).sort(), ["capabilities/nw-house-style", "capabilities/release-tooling-dir", "oats-package/capabilities/oats-okf-dir"]);
  assert.ok(existsSync(join(home, ".oats", "modules", "oats.okf", "oats.json")), "placed under the capability NAME");
  assert.equal(out.modules.length, 3);
  // an escaping / absolute recorded dir is refused before any fetch
  for (const dir of ["../x", "/abs/capabilities/x", "oats-package/capabilities/.git", "elsewhere/capabilities/oats.okf"]) {
    const bad = resolution(); bad.modules = bad.modules.map((m) => m.name === "oats.okf" ? { ...m, dir } : m);
    const e = await caughtAsync(materialize(bad, makeHome(scratch()), { fetch: memoryFetch(), lock: LOCK }));
    assert.ok(["E_MATERIALIZE_RESOLUTION", "E_MATERIALIZE_SOURCE"].includes(e.code), `${dir} → ${e.code}`);
  }
});

test("MED: two materializations of one home in one process — one wins, the other is E_MATERIALIZE_HOME; no raw ENOTEMPTY, home consistent", async () => {
  const base = scratch();
  const home = makeHome(base);
  const results = await Promise.allSettled([
    materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK }),
    materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK }),
  ]);
  const codes = results.map((r) => r.status === "fulfilled" ? "ok" : r.reason.code);
  assert.deepEqual(codes.filter((c) => c === "ok").length, 1, `exactly one wins: ${codes}`);
  assert.equal(codes.find((c) => c !== "ok"), "E_MATERIALIZE_HOME");
  assert.ok(!readdirSync(join(home, ".oats")).some((n) => n.startsWith(".staging-")), "no staging left behind");
  assert.deepEqual(readdirSync(join(home, ".oats", "modules")).sort(), ["nw-house-style", "nw-release-tooling", "oats.okf"]);
  assert.equal(contentDigest(join(home, ".oats", "modules", "oats.okf")), contentDigestOfFixture(`${PKG_KEY}@${COMMIT_P}:oats-package/capabilities/oats.okf`));
});

test("MED: a symlink planted at .agents/skills or .claude DURING the fetch is caught at commit — nothing written through, home rolled back", async () => {
  for (const rel of [join(".agents", "skills"), ".claude", join(".oats", "modules")]) {
    const base = scratch();
    const home = makeHome(base);
    const elsewhere = join(base, "elsewhere"); mkdirSync(elsewhere);
    const inner = memoryFetch();
    let planted = false;
    const fetch = async (...a) => { const r = await inner(...a); if (!planted) { planted = true; mkdirSync(dirname(join(home, rel)), { recursive: true }); symlinkSync(elsewhere, join(home, rel)); } return r; };
    const e = await caughtAsync(materialize(resolution(), home, { fetch, lock: LOCK }));
    assert.equal(e.code, "E_MATERIALIZE_HOME", rel);
    assert.deepEqual(readdirSync(elsewhere), [], `${rel}: nothing written through the symlink`);
    assert.ok(!existsSync(join(home, "AGENTS.md")) && !existsSync(join(home, "CLAUDE.md")), `${rel}: no partial commit`);
    assert.ok(!existsSync(join(home, ".oats", "modules")) || readdirSync(join(home, ".oats", "modules")).length === 0 || lstatSync(join(home, ".oats", "modules")).isSymbolicLink(), `${rel}: no modules placed`);
  }
});

test("MED: an unwritable .claude (alias step) fails INSIDE the transaction — E_MATERIALIZE_HOME, modules/skills/AGENTS.md/instance.json all rolled back, previous instance.json restored", { skip: process.getuid?.() === 0 }, async () => {
  const base = scratch();
  const instance = { instance: "release-expert-1", createdAt: "2026-09-23T10:00:00.000Z" };
  const home = makeHome(base, { instance });
  mkdirSync(join(home, ".claude"), { mode: 0o555 });
  const before = listAll(home);
  try {
    const e = await caughtAsync(materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK }));
    assert.equal(e.code, "E_MATERIALIZE_HOME");
    assert.equal(e.details.why, "unwritable");
    assert.deepEqual(listAll(home), before, "home is exactly as it was");
    assert.deepEqual(JSON.parse(readFileSync(join(home, "instance.json"), "utf8")), instance, "previous instance.json restored");
  } finally { chmodSync(join(home, ".claude"), 0o755); }
});

test("LOW: discard() never masks the original error when staging cannot be removed", { skip: process.getuid?.() === 0 }, async () => {
  const base = scratch();
  const home = makeHome(base);
  const inner = memoryFetch();
  let locked = null;
  const fetch = async (ref, commit, dir, dest) => { const r = await inner(ref, commit, dir, dest); locked = join(dest, "skills", "cut-release"); if (existsSync(locked)) chmodSync(locked, 0o555); return r; };
  const res = resolution({ injects: [{ module: "nw-release-tooling", path: "injects/nope.md" }] });
  try {
    const e = await caughtAsync(materialize(res, home, { fetch, lock: LOCK }));
    assert.equal(e.code, "E_MATERIALIZE_RESOLUTION", "the ORIGINAL error, not EACCES from rmSync");
  } finally { if (locked && existsSync(locked)) chmodSync(locked, 0o755); }
});

test("LOW: a symlink inside a fetched module is refused even when a caller-injected `remote.contentDigest` would accept it", async () => {
  const base = scratch();
  const home = makeHome(base);
  const inner = memoryFetch();
  const fetch = async (ref, commit, dir, dest) => { const r = await inner(ref, commit, dir, dest); symlinkSync("/etc/passwd", join(dest, "bin-evil")); return r; };
  const lenient = { parseRepoRef: (await import("../lib/remote.mjs")).parseRepoRef, contentDigest: () => `sha256-${"0".repeat(64)}` };
  const res = resolution({ modules: [{ name: "nw-house-style", from: { kind: "member", repoKey: PLATFORM_KEY, commit: COMMIT_B }, manifest: { capability: "nw-house-style", version: "0.2.0", inject: "injects/house-style.md" } }], skills: [], injects: [{ module: "nw-house-style", path: "injects/house-style.md" }] });
  const lying = async (...a) => { const r = await fetch(...a); return { ...r, digest: `sha256-${"0".repeat(64)}` }; };
  const e = await caughtAsync(materialize(res, home, { fetch: lying, remote: lenient }));
  assert.equal(e.code, "E_REMOTE_TREE_UNSAFE");
  assert.equal(e.details.why, "symlink");
  assert.ok(!existsSync(join(home, ".oats", "modules")));
});

test("LOW: lock must be v3 when given (E_LOCK_SCHEMA); `...` is not a skill name; lock url is a package repo source", async () => {
  const e = await caughtAsync(materialize(resolution(), makeHome(scratch()), { fetch: memoryFetch(), lock: { lockfileVersion: 2, packages: {} } }));
  assert.equal(e.code, "E_LOCK_SCHEMA");
  const res = resolution({ skills: [{ module: "nw-release-tooling", name: "...", path: "skills/cut-release" }, { module: "oats.okf", name: "okf", path: "skills/okf" }] });
  const e2 = await caughtAsync(materialize(res, makeHome(scratch()), { fetch: memoryFetch(), lock: LOCK }));
  assert.equal(e2.code, "E_MATERIALIZE_RESOLUTION");
  assert.equal(e2.details.skill, "...");
  // lock entry `url` (Phase B: recorded by resolvePackages) identifies the package repo without a catalog
  const lock = { lockfileVersion: 3, packages: { "oats.okf": { ...LOCK.packages["oats.okf"], source: "catalog:oats.okf", url: `https://${PKG_KEY}.git` } } };
  const r = resolution(); r.modules = r.modules.map((m) => m.name === "oats.okf" ? { ...m, from: { ...m.from } } : m);
  const calls = [];
  await materialize(r, makeHome(scratch()), { fetch: memoryFetch({ calls }), lock });
  assert.ok(calls.some((c) => c.ref === `git:${PKG_KEY}` && c.dir === "oats-package/capabilities/oats.okf"));
});


test("constructor capability uses only own module override entries", async (t) => {
  const manifest = { capability: "constructor", version: "1.0.0", compatibility: { oats: ">=0.24.0" }, skills: ["skills"], inject: "injects/constructor.md", hooks: { launch: "bin/launch.mjs" } };
  const fx = v2Deployment({ capabilities: { constructor: { manifest, files: {
    "skills/constructor-skill/SKILL.md": "---\nname: constructor-skill\ndescription: Constructor fixture.\n---\n",
    "injects/constructor.md": "## Constructor module\n",
    "bin/launch.mjs": "process.stdout.write('{}\\n');\n",
  } } } });
  const restoreCwd = leaveEnclosingInstance(fx.dep);
  t.after(() => { restoreCwd(); fx.cleanup(); });
  const module = { name: "constructor", from: { kind: "member", repoKey: fx.key, commit: git(fx.repo, "rev-parse", "HEAD") }, manifest };
  const resolved = resolution({ modules: [module], skills: [{ module: "constructor", name: "constructor-skill", path: "skills/constructor-skill" }], injects: [{ module: "constructor", path: "injects/constructor.md" }], payloads: {} });

  await t.test("constructor fetches with an empty existingModules map", async () => {
    const home = makeHome(scratch());
    const tx = await fx.inEnv(() => stageMaterialize(resolved, home, { existingModules: {}, remoteOptions: fx.remoteOptions, soulAgentsMd: "# Soul\n" }));
    try {
      tx.commit();
      assert.equal(readFileSync(join(home, ".oats", "modules", "constructor", "injects", "constructor.md"), "utf8"), "## Constructor module\n");
      assert.equal(readFileSync(join(home, ".agents", "skills", "constructor-skill", "SKILL.md"), "utf8"), "---\nname: constructor-skill\ndescription: Constructor fixture.\n---\n");
      assert.ok(Object.hasOwn(tx.outcome.instanceJson.modules, "constructor"));
    } finally { tx.discard(); }
  });

  await t.test("constructor rows use the published copy with a default moduleDirs map", async () => {
    const home = makeHome(scratch());
    await fx.inEnv(() => materialize(resolved, home, { remoteOptions: fx.remoteOptions }));
    const [row] = toCapabilityRows(resolved, home);
    const published = join(home, ".oats", "modules", "constructor");
    assert.equal(row.dir, published);
    assert.equal(row.inject, join(published, "injects", "constructor.md"));
    assert.deepEqual(row.skills, [join(home, ".agents", "skills", "constructor-skill")]);
    assert.deepEqual(row.hooks.launch, { command: "bin/launch.mjs", cwd: published, required: false });
  });
});

test("staged materialize: replacement composes without touching the home and commits whole roots", async () => {
  const home = makeHome(scratch(), { instance: { instance: "release-expert-1", capabilityMeta: { retained: true } } });
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const oldJson = readFileSync(join(home, "instance.json"), "utf8");
  const oldAgents = readFileSync(join(home, "AGENTS.md"), "utf8");
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const staging = join(home, ".oats", ".staging-upgrade-test");
  const tx = await stageMaterialize(next, home, {
    staging, replace: true, soulAgentsMd: "# Recorded soul\n", fetch: memoryFetch(),
    instanceJson: (merged, outcome) => ({ ...merged, instructions: outcome.blocks.map(b => b.source) }),
  });
  assert.equal(readFileSync(join(home, "instance.json"), "utf8"), oldJson);
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), oldAgents);
  assert.equal(tx.staging, staging);
  assert.deepEqual(tx.outcome.instanceJson.instructions, ["capability:nw-house-style"]);
  tx.updateInstance({ ...tx.outcome.instanceJson, adopted: true });
  tx.commit();
  assert.deepEqual(readdirSync(join(home, ".oats", "modules")), ["nw-house-style"]);
  assert.deepEqual(readdirSync(join(home, ".agents", "skills")), []);
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /^# Recorded soul/);
  assert.equal(JSON.parse(readFileSync(join(home, "instance.json"))).adopted, true);
  assert.equal(existsSync(staging), false);
});

test("staged materialize: unchanged recorded modules are verified copies without resolving the current lock", async () => {
  const home = makeHome(scratch());
  const before = await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const modules = resolution().modules.map(m => ({ ...m, digest: before.instanceJson.modules[m.name].digest }));
  const existingModules = Object.fromEntries(modules.map(m => [m.name, join(home, ".oats", "modules", m.name)]));
  const tx = await stageMaterialize(resolution({ modules }), home, {
    replace: true, existingModules, lock: { lockfileVersion: 3, packages: {} }, soulAgentsMd: "# Soul\n",
    fetch: () => assert.fail("unchanged copies must not fetch"),
  });
  assert.deepEqual(tx.outcome.instanceJson.modules, before.instanceJson.modules);
  tx.discard();
  assert.equal(existsSync(tx.staging), false);
});

test("staged materialize: a preserved failed swap resumes from its durable rename journal", async () => {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  // Lose a staged file after the module/skill swaps, then restore it as a transient failure recovery.
  const agents = readFileSync(join(tx.staging, "AGENTS.md"));
  rmSync(join(tx.staging, "AGENTS.md"));
  assert.throws(() => tx.commit({ preserveOnFailure: true }));
  assert.deepEqual(readdirSync(join(home, ".oats", "modules")), ["nw-house-style"], "never restores old modules after adoption");
  writeFileSync(join(tx.staging, "AGENTS.md"), agents);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  resumed.commit({ preserveOnFailure: true, retainStaging: true });
  assert.equal(existsSync(tx.staging), true);
  const completed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  completed.commit({ preserveOnFailure: true });
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /^# Upgraded/);
  assert.deepEqual(readdirSync(join(home, ".agents", "skills")), []);
  assert.equal(existsSync(tx.staging), false);
});


test("staged materialize: ordinary replacement failure rolls back modules, skills and metadata", async () => {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const before = { modules: contentDigest(join(home, ".oats", "modules")), skills: contentDigest(join(home, ".agents", "skills")), agents: readFileSync(join(home, "AGENTS.md"), "utf8"), instance: readFileSync(join(home, "instance.json"), "utf8") };
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  rmSync(join(tx.staging, "AGENTS.md"));
  assert.throws(() => tx.commit());
  assert.equal(contentDigest(join(home, ".oats", "modules")), before.modules);
  assert.equal(contentDigest(join(home, ".agents", "skills")), before.skills);
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), before.agents);
  assert.equal(readFileSync(join(home, "instance.json"), "utf8"), before.instance);
  assert.equal(existsSync(tx.staging), false);
});


test("staged materialize: a spawn whose staged module is missing rolls back every row it placed", async () => {
  const home = makeHome(scratch());
  const tx = await stageMaterialize(resolution(), home, { soulAgentsMd: "# Soul\n", fetch: memoryFetch(), lock: LOCK });
  rmSync(join(tx.staging, "modules", "oats.okf"), { recursive: true });
  assert.throws(() => tx.commit(), /staged materialization is missing/);
  for (const name of ["nw-release-tooling", "nw-house-style", "oats.okf"]) assert.equal(existsSync(join(home, ".oats", "modules", name)), false, name);
  assert.equal(existsSync(join(home, "AGENTS.md")), false);
  assert.equal(existsSync(tx.staging), false);
});

/** A replacement whose staged AGENTS.md is missing: the commit fails with the original in the backup and
 *  nothing in its place (had, no S, no D, B), the staging preserved for the rollback. */
async function missingStagedAgents() {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const original = readFileSync(join(home, "AGENTS.md"), "utf8");
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  const src = join(tx.staging, "AGENTS.md"), dest = join(home, "AGENTS.md"), backup = join(tx.staging, "previous", "AGENTS.md");
  rmSync(src);
  assert.throws(() => tx.commit({ preserveOnFailure: true }), /staged materialization is missing/);
  assert.deepEqual([existsSync(src), existsSync(dest), readFileSync(backup, "utf8")], [false, false, original]);
  return { home, tx, src, dest, backup, original };
}
const agentsRow = (staging) => JSON.parse(readFileSync(join(staging, ".materialize-transaction.json"), "utf8")).operations.find(o => o.label === "AGENTS.md");
/** The rollback of `staging`, resumed in a child that is killed at `point`. */
function rollbackKilledAt(home, staging, point) {
  const script = `import { stageMaterialize } from ${JSON.stringify(new URL("../lib/materialize.mjs", import.meta.url).href)};
const tx = await stageMaterialize(null, ${JSON.stringify(home)}, { staging: ${JSON.stringify(staging)}, resume: true });
tx.rollback({ keepStaging: true });`;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, OATS_TEST_PROVIDER_DIE_AT: point }, encoding: "utf8" });
  assert.equal(run.signal, "SIGKILL", `killed at ${point}: ${run.stderr}`);
}

test("staged materialize: a rollback keeps a row whose staged source, home and backup are all there", async () => {
  const { tx, src, dest, backup, original } = await missingStagedAgents();
  writeFileSync(src, "# staged\n");
  writeFileSync(dest, "# intervening\n");
  assert.throws(() => tx.rollback({ keepStaging: true }), (e) => e.code === "E_MATERIALIZE_HOME" && /AGENTS\.md cannot be rolled back from what is there/.test(e.message));
  assert.equal(readFileSync(dest, "utf8"), "# intervening\n");
  assert.equal(readFileSync(backup, "utf8"), original);
});

for (const point of ["upgrade-rollback:unplaced-recorded", "upgrade-rollback:restored-renamed"]) {
  test(`staged materialize: a rollback killed at ${point} with its staged source gone is finished by a resumed one`, async () => {
    const { home, tx, dest, backup, original } = await missingStagedAgents();
    rollbackKilledAt(home, tx.staging, point);
    // The journal says the replacement is not in the home before the backup moves back.
    assert.equal(agentsRow(tx.staging).phase, "unplaced");
    assert.equal(existsSync(backup), point === "upgrade-rollback:unplaced-recorded");
    const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
    resumed.rollback({ keepStaging: true });
    assert.equal(readFileSync(dest, "utf8"), original);
    assert.equal(agentsRow(tx.staging).phase, "restored");
  });
}

test("staged materialize: with its staged source gone, a home copy the journal does not vouch for is kept", async () => {
  const { home, tx, dest, backup } = await missingStagedAgents();
  tx.beginRollback();
  renameSync(backup, dest);
  writeFileSync(dest, "# intervening\n");
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => resumed.rollback({ keepStaging: true }), (e) => e.code === "E_MATERIALIZE_HOME" && /AGENTS\.md cannot be rolled back from what is there/.test(e.message));
  assert.equal(readFileSync(dest, "utf8"), "# intervening\n");
  assert.equal(agentsRow(tx.staging).phase, "backed");
});

const journalRow = (staging, label) => JSON.parse(readFileSync(join(staging, ".materialize-transaction.json"), "utf8")).operations.find(o => o.label === label);
/** The staged replacement of `home`, committed in a child that is killed at `point`. */
function commitKilledAt(home, staging, point) {
  const script = `import { stageMaterialize } from ${JSON.stringify(new URL("../lib/materialize.mjs", import.meta.url).href)};
const tx = await stageMaterialize(null, ${JSON.stringify(home)}, { staging: ${JSON.stringify(staging)}, resume: true });
tx.commit({ preserveOnFailure: true, retainStaging: true });`;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, OATS_TEST_PROVIDER_DIE_AT: point }, encoding: "utf8" });
  assert.equal(run.signal, "SIGKILL", `killed at ${point}: ${run.stderr}`);
}
async function stagedReplacement() {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const before = { modules: contentDigest(join(home, ".oats", "modules")), agents: readFileSync(join(home, "AGENTS.md"), "utf8") };
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  return { home, tx, before };
}

test("staged materialize: a commit killed between placing a row and recording it is rolled back by its recorded digest", async () => {
  const { home, tx, before } = await stagedReplacement();
  commitKilledAt(home, tx.staging, "materialize:placed-renamed:modules");
  const row = journalRow(tx.staging, "modules");
  assert.equal(row.phase, "backed");
  assert.match(row.digest, /^sha256:[0-9a-f]{64}$/, "the replacement's digest is recorded before the rename");
  assert.equal(existsSync(join(tx.staging, "modules")), false);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  resumed.rollback({ keepStaging: true });
  assert.equal(contentDigest(join(home, ".oats", "modules")), before.modules);
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), before.agents);
});

test("staged materialize: a commit killed between placing a row and recording it is finished forward by a resumed commit", async () => {
  const { home, tx } = await stagedReplacement();
  commitKilledAt(home, tx.staging, "materialize:placed-renamed:modules");
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  resumed.commit();
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8").includes("# Upgraded"), true);
  assert.deepEqual(readdirSync(join(home, ".oats", "modules")), ["nw-house-style"]);
});

// release-maintainer c8e80114 finding 2: the receipt-bearing record (instance.json of a home whose
// record bears a spawn receipt) with its home copy there and neither staged record nor backup is the
// original only while the journal says it was never replaced (`pending`); otherwise it is kept.
async function receiptBearingReplacement() {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const record = join(home, "instance.json");
  writeFileSync(record, JSON.stringify({ ...JSON.parse(readFileSync(record, "utf8")), capabilityRuntime: [{ id: "acme.receipt", spawnReceipt: true }] }, null, 2) + "\n");
  const original = readFileSync(record, "utf8");
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  return { home, tx, record, original, backup: join(tx.staging, "previous", "instance.json"), src: join(tx.staging, "instance.json") };
}
for (const phase of ["backed", "placed"]) test(`staged materialize: a receipt-bearing record ${phase}, its backup lost, is kept, never counted restored`, async () => {
  const { home, tx, record, backup, src } = await receiptBearingReplacement();
  if (phase === "backed") commitKilledAt(home, tx.staging, "materialize:placed-renamed:instance.json");
  else tx.commit({ preserveOnFailure: true, retainStaging: true });
  assert.equal(journalRow(tx.staging, "instance.json").phase, phase);
  const replacement = readFileSync(record, "utf8");
  rmSync(backup);
  assert.deepEqual([existsSync(src), existsSync(record), existsSync(backup)], [false, true, false]);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => resumed.rollback(), (e) => e.code === "E_MATERIALIZE_HOME" && e.details.rolledBack === false && /instance\.json cannot be rolled back from what is there/.test(e.message));
  assert.notEqual(journalRow(tx.staging, "instance.json").phase, "restored");
  assert.equal(readFileSync(record, "utf8"), replacement, "the home's record is kept as it is");
});
test("staged materialize: a receipt-bearing record still pending, its staged record gone and never backed, is the original and is counted restored", async () => {
  const { home, tx, record, original, backup, src } = await receiptBearingReplacement();
  // The journal as a commit leaves it between recording the row `pending` and making its backup.
  const journal = join(tx.staging, ".materialize-transaction.json"), state = JSON.parse(readFileSync(journal, "utf8"));
  state.operations = [{ label: "instance.json", had: true, phase: "pending" }];
  writeFileSync(journal, JSON.stringify(state));
  rmSync(src);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  resumed.rollback({ keepStaging: true });
  assert.equal(journalRow(tx.staging, "instance.json").phase, "restored");
  assert.equal(readFileSync(record, "utf8"), original);
  assert.equal(existsSync(backup), false);
});

// Install's forward-checkpoint witness on 5dabd19b, carried as the distinguishing positive: the real
// rename, paused after it by an fs gate (no seam of the kernel's), killed before `placed` is saved.
test("staged materialize: a real forward rename killed before its checkpoint is rolled back by its recorded digest", async () => {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const dest = join(home, "AGENTS.md"), original = readFileSync(dest, "utf8");
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  const src = join(tx.staging, "AGENTS.md"), backup = join(tx.staging, "previous", "AGENTS.md"), replacement = readFileSync(src, "utf8");
  const script = `import { stageMaterialize } from ${JSON.stringify(new URL("../lib/materialize.mjs", import.meta.url).href)};
const tx = await stageMaterialize(null, ${JSON.stringify(home)}, { staging: ${JSON.stringify(tx.staging)}, resume: true });
tx.commit({ preserveOnFailure: true, retainStaging: true });`;
  const run = startGated(["--input-type=module", "-e", script], { gateDir: join(scratch(), "rename-gate"), gates: [{ name: "placed", fn: "renameSync", arg: 1, path: dest, when: "after" }] });
  try {
    await run.waitGate("placed");
    assert.equal(agentsRow(tx.staging).phase, "backed");
    assert.equal(existsSync(src), false); assert.equal(readFileSync(dest, "utf8"), replacement); assert.equal(readFileSync(backup, "utf8"), original);
    run.child.kill("SIGKILL"); assert.equal((await run.done).signal, "SIGKILL");
    const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
    resumed.rollback({ keepStaging: true });
    assert.equal(readFileSync(dest, "utf8"), original); assert.equal(readFileSync(src, "utf8"), replacement); assert.equal(agentsRow(tx.staging).phase, "restored");
  } finally { await run.finish(); }
});

test("staged materialize: a rollback keeps a home copy of the same size whose digest is not the recorded replacement's", async () => {
  const { home, tx, before } = await stagedReplacement();
  const dest = join(home, "AGENTS.md");
  const replacement = readFileSync(join(tx.staging, "AGENTS.md"), "utf8");
  commitKilledAt(home, tx.staging, "materialize:placed-renamed:AGENTS.md");
  const row = agentsRow(tx.staging);
  assert.deepEqual([row.phase, existsSync(join(tx.staging, "AGENTS.md")), readFileSync(dest, "utf8")], ["backed", false, replacement]);
  assert.match(row.digest, /^sha256:[0-9a-f]{64}$/);
  const intruded = replacement.replace(/[a-z]/, (c) => (c === "z" ? "y" : "z"));
  assert.equal(Buffer.byteLength(intruded), Buffer.byteLength(replacement));
  writeFileSync(dest, intruded);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => resumed.commit({ preserveOnFailure: true }), /staged materialization is missing/, "never counted placed");
  assert.throws(() => resumed.rollback(), (e) => e.code === "E_MATERIALIZE_HOME" && e.details.rolledBack === false && /AGENTS\.md cannot be rolled back from what is there/.test(e.message));
  assert.equal(readFileSync(dest, "utf8"), intruded);
  assert.equal(readFileSync(join(tx.staging, "previous", "AGENTS.md"), "utf8"), before.agents);
  assert.equal(agentsRow(tx.staging).phase, "backed", "the journal is kept with the files");
});

// The coordinator's directory-digest witness on 587cdd6f: entries contentDigest leaves out by design
// (a row-root .git, an empty directory) are still moved and discarded by a rollback, so the rollback's
// digest covers them.
for (const [what, intrude] of [
  ["a row-root .git file", (root) => writeFileSync(join(root, ".git"), "intervening bytes outside the canonical digest\n")],
  ["an empty directory", (root) => mkdirSync(join(root, "intervening-empty"))],
  ["a symbolic link", (root) => symlinkSync("nowhere", join(root, "intervening-link"))],
]) test(`staged materialize: a rollback keeps a home directory with ${what} the recorded digest did not see`, async () => {
  const { home, tx } = await stagedReplacement();
  const root = join(home, ".oats", "modules");
  commitKilledAt(home, tx.staging, "materialize:placed-renamed:modules");
  assert.equal(journalRow(tx.staging, "modules").phase, "backed");
  intrude(root);
  const after = readdirSync(root).sort();
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => resumed.rollback(), (e) => e.code === "E_MATERIALIZE_HOME" && e.details.rolledBack === false && /modules cannot be rolled back from what is there/.test(e.message));
  assert.deepEqual(readdirSync(root).sort(), after, "the home's copy is kept whole");
  assert.equal(existsSync(join(tx.staging, "previous", "modules")), true);
});

test("staged materialize: a row of an older journal with no recorded digest is kept, never unplaced or counted placed", async () => {
  const { home, tx, before } = await stagedReplacement();
  commitKilledAt(home, tx.staging, "materialize:placed-renamed:modules");
  const journal = join(tx.staging, ".materialize-transaction.json"), state = JSON.parse(readFileSync(journal, "utf8"));
  for (const row of state.operations) delete row.digest;
  writeFileSync(journal, JSON.stringify(state));
  const placedModules = contentDigest(join(home, ".oats", "modules"));
  const forward = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => forward.commit({ preserveOnFailure: true }), /staged materialization is missing/);
  const resumed = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  assert.throws(() => resumed.rollback(), (e) => e.code === "E_MATERIALIZE_HOME" && /modules cannot be rolled back from what is there/.test(e.message));
  assert.equal(contentDigest(join(home, ".oats", "modules")), placedModules);
  assert.equal(existsSync(join(tx.staging, "previous", "modules")), true);
  assert.notEqual(placedModules, before.modules);
});

test("staged materialize: a spawn never moves out a home copy of a new row the journal does not record as placed", async () => {
  const home = makeHome(scratch());
  const tx = await stageMaterialize(resolution(), home, { soulAgentsMd: "# Soul\n", fetch: memoryFetch(), lock: LOCK });
  rmSync(join(tx.staging, "modules", "oats.okf"), { recursive: true });
  assert.throws(() => tx.commit({ preserveOnFailure: true }), /staged materialization is missing/);
  const dest = join(home, ".oats", "modules", "oats.okf");
  assert.equal(journalRow(tx.staging, "modules/oats.okf").phase, "backed");
  assert.equal(typeof journalRow(tx.staging, "modules/oats.okf").digest, "object", "a row backed with its staged source gone records no digest");
  mkdirSync(dest, { recursive: true }); writeFileSync(join(dest, "mine"), "intervening\n");
  assert.throws(() => tx.rollback({ keepStaging: true }), (e) => e.code === "E_MATERIALIZE_HOME" && /oats\.okf cannot be rolled back from what is there/.test(e.message));
  assert.equal(readFileSync(join(dest, "mine"), "utf8"), "intervening\n");
});

test("staged materialize: a retained completed swap can roll back if no provider adopted", async () => {
  const home = makeHome(scratch());
  await materialize(resolution(), home, { fetch: memoryFetch(), lock: LOCK });
  const before = readFileSync(join(home, "instance.json"), "utf8");
  const next = resolution({ modules: [resolution().modules[1]], skills: [], injects: [resolution().injects[1]] });
  const tx = await stageMaterialize(next, home, { replace: true, soulAgentsMd: "# Upgraded\n", fetch: memoryFetch() });
  tx.commit({ retainStaging: true });
  const reopened = await stageMaterialize(null, home, { staging: tx.staging, resume: true });
  reopened.rollback();
  assert.equal(readFileSync(join(home, "instance.json"), "utf8"), before);
  assert.deepEqual(readdirSync(join(home, ".oats", "modules")).sort(), ["nw-house-style", "nw-release-tooling", "oats.okf"]);
  assert.deepEqual(readdirSync(join(home, ".agents", "skills")).sort(), ["cut-release", "okf"]);
});
