import "../scripts/test-file-tmpdir.mjs";
// lib/resolve.mjs — from a soul to an immutable resolution (module contract §3).
// Runs against an in-memory discovery shaped like lib/workspace.mjs#discoverWorkspace output,
// an in-memory lock v3, and a fake contract-§1 remote (real parseRepoRef) — no git, no network.
import test from "node:test";
import assert from "node:assert/strict";
import { oatsError } from "../lib/errors.mjs";
import { parseRepoRef } from "../lib/remote.mjs";
import { standaloneRepo } from "../lib/workspace.mjs";
import {
  canonicalJson, composeCapabilities, instructionOrder, manifestDefaultsPayload, mergePayload, parseVersion, payloadOrigins, refForKey, resolveSoul, revisionOf,
  satisfiesRange, skillsInListing,
} from "../lib/resolve.mjs";
// Secondary exports (fromOfVia, KERNEL_VERSION, kernelCompatibility) are reached through the namespace.
import * as resolveLib from "../lib/resolve.mjs";
import { REQUIRES_LAYERS_SINCE } from "../lib/capability-contract.mjs";

/* ───────────────────────────── identities ─────────────────────────────── */

const OID = (seed) => seed.repeat(40).slice(0, 40);
const DIGEST = (seed) => `sha256-${seed.repeat(64).slice(0, 64)}`;
const R = {
  agents: "git:github.com/northwind/agents",
  platform: "git:github.com/northwind/platform",
  data: "git:github.com/northwind/data",
  marketing: "git:github.com/northwind/marketing",
  billing: "git:github.com/northwind/billing",   // listed, no backlink
  tools: "git:github.com/northwind/nw-tools",    // member AND package publisher (nw.tools)
  okf: "git:github.com/awebai/oats-okf",         // catalog package repo
  framework: "git:github.com/awebai/oats",       // catalog package repo
  experts: "git:github.com/oss-collective/experts",
  stranger: "git:github.com/acme/stranger",
};
const K = Object.fromEntries(Object.entries(R).map(([n, ref]) => [n, parseRepoRef(ref).key]));
const C = { agents: OID("a"), platform: OID("b"), data: OID("c"), marketing: OID("d"), billing: OID("e"), tools: OID("f"), okf: OID("1"), framework: OID("2"), toolsPkg: OID("3"), experts: OID("9") };

const detailed = (code, message, details) => { const e = oatsError(code, message, details); e.details = details; return e; };

/* ───────────────────────────── fake remote (contract §1) ──────────────── */

/** repos: { <key>: { <commit>: { <path>: string|object } } } — object values are JSON-encoded. */
function fakeRemote(repos) {
  const calls = [];
  const treeOf = (ref, commit) => {
    const { key, url } = parseRepoRef(ref);
    const repo = repos[key];
    if (!repo) throw detailed("E_REMOTE_UNREADABLE", `cannot read ${url}`, { url, reason: "not-found" });
    const tree = repo[commit];
    if (!tree) throw detailed("E_REMOTE_UNREADABLE", `unknown commit ${commit} in ${url}`, { url, reason: "not-found" });
    return tree;
  };
  const encode = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n");
  return {
    calls,
    parseRepoRef,
    async observeRemote(ref, { at } = {}) {
      calls.push(["observeRemote", ref, at]);
      const { key, url } = parseRepoRef(ref);
      const commit = Object.keys(repos[key] || {})[0];
      if (!commit) throw detailed("E_REMOTE_UNREADABLE", `cannot read ${url}`, { url, reason: "not-found" });
      return { key, url, commit, ref: null, observedAt: "2026-09-23T10:00:00.000Z" };
    },
    async readRemoteFile(ref, commit, path) {
      calls.push(["readRemoteFile", ref, commit, path]);
      const tree = treeOf(ref, commit);
      if (!Object.hasOwn(tree, path)) throw detailed("E_REMOTE_PATH_MISSING", `${path} is not in ${ref}@${commit}`, { path });
      const bytes = encode(tree[path]);
      return { bytes, size: bytes.length };
    },
    async listRemoteTree(ref, commit, dir, { depth = 2 } = {}) {
      calls.push(["listRemoteTree", ref, commit, dir]);
      const tree = treeOf(ref, commit);
      const out = [];
      const seenDirs = new Set();
      for (const path of Object.keys(tree)) {
        if (!path.startsWith(`${dir}/`)) continue;
        const rel = path.slice(dir.length + 1);
        const parts = rel.split("/");
        if (parts.length <= depth) out.push({ path: rel, type: "blob", size: encode(tree[path]).length });
        for (let i = 1; i < Math.min(parts.length, depth + 1); i++) {
          const d = parts.slice(0, i).join("/");
          if (!seenDirs.has(d)) { seenDirs.add(d); out.push({ path: d, type: "tree" }); }
        }
      }
      return out;
    },
  };
}

/* ───────────────────────────── mini Northwind ─────────────────────────── */

const skillDoc = (name) => `---\nname: ${name}\ndescription: ${name} skill\n---\n\n${name}\n`;
const soulDef = (name, extra = {}) => ({ schemaVersion: 2, name, description: `${name} soul`, work: "directory", capabilities: {}, ...extra });
const manifest = (capability, extra = {}) => ({ capability, version: "0.0.0-workspace", description: `${capability} capability`, ...extra });

const M = {
  releaseTooling: manifest("nw-release-tooling", { skills: ["skills/cut-release"], inject: "injects/release-policy.md", commands: { cut: "bin/nw-release.mjs cut" } }),
  houseStyle: manifest("nw-house-style", { inject: "injects/house-style.md" }),
  secrets: manifest("nw-secrets", { private: true, skills: ["skills/rotate-secrets"] }),
  warehouse: manifest("nw-warehouse-access", { skills: ["skills/query-warehouse"], commands: { query: "bin/nw-wh.mjs query" } }),
  brandVoice: manifest("nw-brand-voice", { inject: "injects/brand-voice.md", skills: ["skills/tone-check"] }),
  toolsDev: manifest("nw-tools-dev", { skills: ["skills/package-conventions"], inject: "injects/nw-tools-dev.md" }),
  altOkf: manifest("nw-notes", { layer: "knowledge", skills: ["skills/notes"] }),
  chat: manifest("nw-chat", { layer: "messaging", skills: ["skills/chat"] }),
  // Package-tier manifests (read over the remote from oats-package/)
  core: manifest("oats.core", { version: "1.1.3", skills: ["skills/oats-operate"], inject: "injects/oats.md", workBriefing: { boundary: "injects/instance-boundary.md", modes: { attached: "injects/work-attached.md", checkout: "injects/work-checkout.md", directory: "injects/work-directory.md", workspace: "injects/work-workspace.md", worktree: "injects/work-worktree.md" } } }),
  okf: manifest("oats.okf", { version: "2.1.3", layer: "knowledge", skills: ["skills/okf"], inject: "injects/okf.md", commands: { validate: "bin/okf.mjs validate" } }),
  lint: manifest("nw-lint", { version: "0.4.0", skills: ["skills/lint"], commands: { lint: "bin/nw-lint.mjs" } }),
  deploy: manifest("nw-deploy", { version: "0.4.0", skills: ["skills/deploy"], commands: { deploy: "bin/nw-deploy.mjs" } }),
};

/** Remote trees: member capability dirs (skills only need to exist) + package repos. */
function remoteRepos() {
  return {
    [K.agents]: { [C.agents]: {
      "capabilities/nw-chat/oats.json": M.chat,
      "capabilities/nw-chat/skills/chat/SKILL.md": skillDoc("chat"),
      "capabilities/nw-release-tooling/oats.json": M.releaseTooling,
      "capabilities/nw-release-tooling/skills/cut-release/SKILL.md": skillDoc("cut-release"),
      "capabilities/nw-release-tooling/injects/release-policy.md": "## Release policy\n",
      "capabilities/nw-house-style/oats.json": M.houseStyle,
      "capabilities/nw-house-style/injects/house-style.md": "## House style\n",
      "capabilities/nw-secrets/oats.json": M.secrets,
      "capabilities/nw-secrets/skills/rotate-secrets/SKILL.md": skillDoc("rotate-secrets"),
      "capabilities/nw-notes/oats.json": M.altOkf,
      "capabilities/nw-notes/skills/notes/SKILL.md": skillDoc("notes"),
    } },
    [K.data]: { [C.data]: {
      "capabilities/nw-warehouse-access/oats.json": M.warehouse,
      "capabilities/nw-warehouse-access/skills/query-warehouse/SKILL.md": skillDoc("query-warehouse"),
    } },
    [K.marketing]: { [C.marketing]: {
      "capabilities/nw-brand-voice/oats.json": M.brandVoice,
      "capabilities/nw-brand-voice/skills/tone-check/SKILL.md": skillDoc("tone-check"),
      "capabilities/nw-brand-voice/injects/brand-voice.md": "## Brand voice\n",
    } },
    [K.tools]: {
      [C.tools]: {
        "capabilities/nw-tools-dev/oats.json": M.toolsDev,
        "capabilities/nw-tools-dev/skills/package-conventions/SKILL.md": skillDoc("package-conventions"),
        "capabilities/nw-tools-dev/injects/nw-tools-dev.md": "## nw-tools dev\n",
      },
      [C.toolsPkg]: {
        "oats-package/oats-package.json": { package: "nw.tools", version: "0.4.0", capabilities: ["capabilities/nw-lint", "capabilities/nw-deploy"] },
        "oats-package/capabilities/nw-lint/oats.json": M.lint,
        "oats-package/capabilities/nw-lint/skills/lint/SKILL.md": skillDoc("lint"),
        "oats-package/capabilities/nw-lint/bin/nw-lint.mjs": "#!/usr/bin/env node\n",
        "oats-package/capabilities/nw-deploy/oats.json": M.deploy,
        "oats-package/capabilities/nw-deploy/skills/deploy/SKILL.md": skillDoc("deploy"),
        "oats-package/capabilities/nw-deploy/bin/nw-deploy.mjs": "#!/usr/bin/env node\n",
      },
    },
    [K.okf]: { [C.okf]: {
      "oats-package/oats-package.json": { package: "oats.okf", version: "2.1.3", capabilities: ["capabilities/oats-okf"] },
      "oats-package/capabilities/oats-okf/oats.json": M.okf,
      "oats-package/capabilities/oats-okf/skills/okf/SKILL.md": skillDoc("okf"),
      "oats-package/capabilities/oats-okf/injects/okf.md": "## OKF\n",
      "oats-package/capabilities/oats-okf/bin/okf.mjs": "#!/usr/bin/env node\n",
    } },
    [K.framework]: { [C.framework]: {
      "oats-package/oats-package.json": { package: "oats.framework", version: "1.1.3", capabilities: ["capabilities/oats-core"] },
      "oats-package/capabilities/oats-core/oats.json": M.core,
      "oats-package/capabilities/oats-core/skills/oats-operate/SKILL.md": skillDoc("oats-operate"),
      "oats-package/capabilities/oats-core/injects/oats.md": "## You run on OATS\n",
    } },
  };
}

const catalog = {
  "oats.okf": { url: R.okf, ref: "v2.1.3", path: "oats-package" },
  "oats.framework": { url: R.framework, ref: "oats-framework/v1.1.3", path: "oats-package" },
};

/** In-memory lock v3 (contract §4 shape; no approval record — declaring a package is the trust decision). */
function lockV3({ packages = {} } = {}) {
  return {
    lockfileVersion: 3,
    packages: {
      "nw.tools": { source: `git:${K.tools}@v0.4.0`, path: "oats-package", version: "0.4.0", commit: C.toolsPkg, integrity: DIGEST("3"), capabilities: ["nw-deploy", "nw-lint"] },
      "oats.framework": { source: "catalog:oats.framework", path: "oats-package", version: "1.1.3", commit: C.framework, integrity: DIGEST("2"), capabilities: ["oats.core"] },
      "oats.okf": { source: "catalog:oats.okf", path: "oats-package", version: "2.1.3", commit: C.okf, integrity: DIGEST("1"), capabilities: ["oats.okf"] },
      ...packages,
    },
  };
}

function workspaceFile(overrides = {}) {
  return {
    schemaVersion: 2,
    name: "northwind",
    members: [R.agents, R.platform, R.data, R.marketing, R.billing, R.tools],
    packages: { "oats.framework": "v1.1.3", "oats.okf": "v2.1.3", "nw.tools": `git:${K.tools}@v0.4.0` },
    teams: { global: { description: "Org-wide" }, engineering: { description: "Platform + data" }, marketing: { description: "Campaigns" } },
    defaults: {
      capabilities: { "oats.core": { from: "package" }, "nw-house-style": { from: K.agents } },
      knowledge: { "oats.okf": { from: "package" } },
      messaging: "none",
      tasks: "none",
    },
    stores: { org: "git:github.com/northwind/knowledge" },
    messaging: { private: "per-human", channels: ["northwind-eng", "northwind-mkt"] },
    external: [{ source: `${R.experts}@${C.experts}`, soul: "souls/security-reviewer" }],
    ...overrides,
  };
}

const soulEntry = (repoKey, commit, definition, path = `souls/${definition.name}`) => ({ name: definition.name, path, repoKey, commit, private: definition.private === true, definition });
const capEntry = (repoKey, commit, m) => ({ name: m.capability, path: `capabilities/${m.capability}`, repoKey, commit, private: m.private === true, manifest: m });

/** discoverWorkspace(...)-shaped picture. `souls` lets a test add/replace soul definitions in agents. */
function discovery({ workspace = workspaceFile(), souls = {}, agentsCaps = null } = {}) {
  const agentsSouls = {
    "release-manager": soulDef("release-manager", { work: "worktree", capabilities: { "nw-release-tooling": { from: "here" }, "nw-deploy": { from: "package" } }, knowledge: { owns: "release-manager", reads: ["platform-engineer"] }, messaging: { channels: ["northwind-eng"] } }),
    "support-triager": soulDef("support-triager", { capabilities: { "nw-house-style": "off" }, knowledge: "none" }),
    ...souls,
  };
  const row = (key, commit, soulsList, caps, publishes = null) => ({ key, commit, confirmed: true, souls: soulsList, capabilities: caps, publishes });
  return {
    workspace, key: K.agents, url: parseRepoRef(R.agents).url, commit: C.agents, observedAt: "2026-09-23T10:00:00.000Z", local: null,
    members: [
      row(K.agents, C.agents,
        Object.values(agentsSouls).map((d) => soulEntry(K.agents, C.agents, d)),
        agentsCaps ?? [capEntry(K.agents, C.agents, M.releaseTooling), capEntry(K.agents, C.agents, M.houseStyle), capEntry(K.agents, C.agents, M.secrets), capEntry(K.agents, C.agents, M.chat), capEntry(K.agents, C.agents, M.altOkf)]),
      row(K.platform, C.platform, [soulEntry(K.platform, C.platform, soulDef("platform-engineer"))], []),
      row(K.data, C.data, [soulEntry(K.data, C.data, soulDef("data-analyst", { capabilities: { "nw-warehouse-access": { from: "here" } } }))], [capEntry(K.data, C.data, M.warehouse)]),
      row(K.marketing, C.marketing, [soulEntry(K.marketing, C.marketing, soulDef("campaign-writer", { capabilities: { "nw-brand-voice": { from: "here" } } }))], [capEntry(K.marketing, C.marketing, M.brandVoice)]),
      { key: K.billing, commit: null, confirmed: false, reason: "no-backlink", detail: `${K.billing} has no oats-membership.yaml`, souls: [], capabilities: [], publishes: null },
      row(K.tools, C.tools, [soulEntry(K.tools, C.tools, soulDef("tools-expert", { capabilities: { "nw-tools-dev": { from: "here" } } }))], [capEntry(K.tools, C.tools, M.toolsDev)], { package: "nw.tools", version: "0.4.0" }),
    ],
    external: [{ source: `${R.experts}@${C.experts}`, key: K.experts, commit: C.experts, soul: soulEntry(K.experts, C.experts, soulDef("security-reviewer", { capabilities: {} })) }],
    problems: [],
  };
}
const findSoul = (d, name) => d.members.flatMap((m) => m.souls).find((s) => s.name === name) || d.external.find((e) => e.soul.name === name)?.soul;

const rejectsCode = async (promise, code, check) => {
  const err = await promise.then(() => null, (e) => e);
  assert.ok(err, `expected ${code}, resolved instead`);
  assert.equal(err.code, code, `expected ${code}, got ${err.code}: ${err.message}`);
  assert.ok(err.details, `${code} carries details`);
  assert.deepEqual(err.provenance, err.details, "details are attached as both e.provenance and e.details");
  if (check) check(err);
  return err;
};

const opts = (extra = {}) => ({ lock: lockV3(), catalog, remote: fakeRemote(remoteRepos()), ...extra });
/** A soul resolved, then held to the composition check (assertComposable) as composing it is: what a spawn meets. */
const composes = async (d, name, o) => { const r = await resolveSoul(d, findSoul(d, name), o); return resolveLib.assertComposable(r.modules, { soul: name, kernel: o.kernel }); };

/* ───────────────────────────── happy path ─────────────────────────────── */

test("happy path: release-manager = workspace defaults ⊕ soul (here + package), slots filled", async () => {
  const d = discovery();
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.equal(r.resolutionApi, 1);
  assert.deepEqual(r.soul, { name: "release-manager", repoKey: K.agents, commit: C.agents, path: "souls/release-manager" });
  // No team is configured here (no workspace defaultTeam or souls:, no oats-local.yaml teams) — none, no default.
  assert.deepEqual([r.teams, r.defaultTeam], [[], null]);
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-deploy", "nw-house-style", "nw-release-tooling", "oats.core", "oats.okf"], "sorted by name");
  const byName = Object.fromEntries(r.modules.map((m) => [m.name, m]));
  // member modules: latest commit of the confirmed member
  assert.deepEqual(byName["nw-release-tooling"].from, { kind: "member", repoKey: K.agents, commit: C.agents });
  assert.deepEqual(byName["nw-house-style"].from, { kind: "member", repoKey: K.agents, commit: C.agents });
  assert.equal(byName["nw-release-tooling"].dir, "capabilities/nw-release-tooling");
  // package modules: locked commit + integrity, version from the lock
  assert.deepEqual(byName["oats.okf"].from, { kind: "package", package: "oats.okf", version: "2.1.3", commit: C.okf, integrity: DIGEST("1"), repoKey: K.okf });
  assert.deepEqual(byName["nw-deploy"].from, { kind: "package", package: "nw.tools", version: "0.4.0", commit: C.toolsPkg, integrity: DIGEST("3"), repoKey: K.tools });
  assert.equal(byName["nw-deploy"].dir, "oats-package/capabilities/nw-deploy");
  assert.equal(byName["oats.core"].from.package, "oats.framework");
  // layers + slots
  assert.equal(byName["oats.okf"].layer, "knowledge");
  assert.equal(byName["nw-release-tooling"].layer, null);
  assert.deepEqual(r.slots, { knowledge: "oats.okf", messaging: null, tasks: null });
  for (const m of r.modules) { assert.equal(typeof m.private, "boolean"); assert.deepEqual(m.manifest.capability, m.name); }
  // skills (module, name, path relative to the capability dir) and injects
  assert.deepEqual(r.skills, [
    { module: "nw-deploy", name: "deploy", path: "skills/deploy" },
    { module: "nw-release-tooling", name: "cut-release", path: "skills/cut-release" },
    { module: "oats.core", name: "oats-operate", path: "skills/oats-operate" },
    { module: "oats.okf", name: "okf", path: "skills/okf" },
  ]);
  assert.deepEqual(r.injects, [
    { module: "nw-house-style", path: "injects/house-style.md" },
    { module: "nw-release-tooling", path: "injects/release-policy.md" },
    { module: "oats.core", path: "injects/oats.md" },
    { module: "oats.okf", path: "injects/okf.md" },
  ]);
  // payloads: the knowledge slot module carries the soul's knowledge payload; others are empty objects
  assert.deepEqual(r.payloads["oats.okf"], { owns: "release-manager", reads: ["platform-engineer"] });
  assert.deepEqual(r.payloads["nw-release-tooling"], {});
  assert.deepEqual(Object.keys(r.payloads).sort(), Object.keys(byName).sort(), "one payload per module");
  // revision = hash(declRevision, payloadRevision) (L6): declarations and payload fingerprinted apart, bound together
  assert.match(r.revision, /^[0-9a-f]{24}$/);
  assert.equal(r.declRevision, revisionOf({ resolutionApi: 1, soul: r.soul, modules: r.modules, slots: r.slots, skills: r.skills, injects: r.injects }));
  assert.equal(r.payloadRevision, revisionOf(r.payloads));
  assert.equal(r.revision, revisionOf({ declRevision: r.declRevision, payloadRevision: r.payloadRevision }));
  // immutable + JSON-serializable
  assert.ok(Object.isFrozen(r) && Object.isFrozen(r.modules) && Object.isFrozen(r.modules[0].manifest));
  assert.throws(() => { r.modules.push({}); }, TypeError);
  assert.deepEqual(JSON.parse(JSON.stringify(r)), r);
});

test("`off` removes a workspace default; `none` empties the slot instead of the default filling it", async () => {
  const d = discovery();
  const r = await resolveSoul(d, findSoul(d, "support-triager"), opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["oats.core"], "nw-house-style is off, knowledge none → no oats.okf");
  assert.deepEqual(r.slots, { knowledge: null, messaging: null, tasks: null });
  assert.equal("team" in r.soul, false, "a soul carries no team (a soul's teams are the workspace's souls:)");
});

test("no team composes anything (0.30): campaign-writer gets its own nw-brand-voice; release-manager's tooling does not leak to it", async () => {
  const d = discovery();
  const r = await resolveSoul(d, findSoul(d, "campaign-writer"), opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-brand-voice", "nw-house-style", "oats.core", "oats.okf"]);
  assert.equal(r.modules.find((m) => m.name === "nw-brand-voice").from.repoKey, K.marketing);
  assert.ok(!r.modules.some((m) => m.name === "nw-release-tooling"));
});

test("a soul may add another member's capability explicitly", async () => {
  const d = discovery({ souls: { "release-manager": soulDef("release-manager", { capabilities: { "nw-brand-voice": { from: K.marketing }, "nw-warehouse-access": { from: K.data } } }) } });
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-brand-voice", "nw-house-style", "nw-warehouse-access", "oats.core", "oats.okf"]);
});

test("from:here resolves to the soul's own repo (data-analyst → northwind/data)", async () => {
  const d = discovery();
  const r = await resolveSoul(d, findSoul(d, "data-analyst"), opts());
  const wh = r.modules.find((m) => m.name === "nw-warehouse-access");
  assert.deepEqual(wh.from, { kind: "member", repoKey: K.data, commit: C.data });
  assert.deepEqual(r.skills.filter((s) => s.module === "nw-warehouse-access"), [{ module: "nw-warehouse-access", name: "query-warehouse", path: "skills/query-warehouse" }]);
});

test("composeCapabilities: order and `off` semantics, soul wins", () => {
  const ws = workspaceFile();
  const rows = composeCapabilities(ws, { capabilities: { "nw-release-tooling": { from: "here" }, "oats.core": "off" } });
  assert.deepEqual(rows, [
    { name: "nw-house-style", from: K.agents, via: "defaults.capabilities" },
    { name: "nw-release-tooling", from: "here", via: "soul" },
    { name: "oats.okf", from: "package", via: "defaults.knowledge" },
  ]);
  // 0.30: a team label composes nothing — an in-memory defaults.byTeam (refused by validation) is never read
  const ws2 = workspaceFile({ defaults: { ...ws.defaults, byTeam: { engineering: { capabilities: { "nw-house-style": "off", x: { from: K.agents } } } } } });
  assert.deepEqual(composeCapabilities(ws2, { capabilities: {} }).map((r) => r.name), ["nw-house-style", "oats.core", "oats.okf"]);
  // no workspace (standalone) → only the soul's own
  assert.deepEqual(composeCapabilities(null, { capabilities: { x: { from: "here" } } }).map((r) => r.name), ["x"]);
});

test("instructionOrder: the soul's listing beats name order, then the workspace defaults in file order; provenance outside every revision", async () => {
  // release-manager lists nw-release-tooling, then nw-deploy; the defaults list capabilities (oats.core,
  // nw-house-style), then knowledge (oats.okf). Name order would be nw-deploy, nw-house-style, nw-release-tooling, …
  const d = discovery();
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.deepEqual(r.instructionOrder, ["nw-release-tooling", "nw-deploy", "oats.core", "nw-house-style", "oats.okf"]);
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-deploy", "nw-house-style", "nw-release-tooling", "oats.core", "oats.okf"], "modules keep name order");
  assert.deepEqual(r.injects.map((i) => i.module), ["nw-house-style", "nw-release-tooling", "oats.core", "oats.okf"], "injects keep name order");

  // The same soul listing its capabilities the other way round: a new order, the same composition.
  const swapped = discovery({ souls: { "release-manager": soulDef("release-manager", { work: "worktree", capabilities: { "nw-deploy": { from: "package" }, "nw-release-tooling": { from: "here" } }, knowledge: { owns: "release-manager", reads: ["platform-engineer"] }, messaging: { channels: ["northwind-eng"] } }) } });
  const r2 = await resolveSoul(swapped, findSoul(swapped, "release-manager"), opts());
  assert.deepEqual(r2.instructionOrder, ["nw-deploy", "nw-release-tooling", "oats.core", "nw-house-style", "oats.okf"]);
  for (const key of ["declRevision", "payloadRevision", "revision"]) assert.equal(r2[key], r[key], `${key} does not move with the order`);
  assert.deepEqual(r2.modules, r.modules);

  // Defaults in the file's order: a slot default written before defaults.capabilities comes first.
  const ws = workspaceFile();
  const slotFirst = discovery({ workspace: { ...ws, defaults: { knowledge: ws.defaults.knowledge, capabilities: { "nw-house-style": { from: K.agents }, "oats.core": { from: "package" } }, messaging: "none", tasks: "none" } } });
  const r3 = await resolveSoul(slotFirst, findSoul(slotFirst, "platform-engineer"), opts());
  assert.deepEqual(r3.instructionOrder, ["oats.okf", "nw-house-style", "oats.core"]);

  // A soul entry that re-lists a workspace default sits at the soul's position, once.
  const relists = discovery({ souls: { "release-manager": soulDef("release-manager", { capabilities: { "nw-house-style": { from: K.agents }, "nw-release-tooling": { from: "here" } } }) } });
  const r4 = await resolveSoul(relists, findSoul(relists, "release-manager"), opts());
  assert.deepEqual(r4.instructionOrder, ["nw-house-style", "nw-release-tooling", "oats.core", "oats.okf"]);
  assert.equal(r4.capabilitiesFrom["nw-house-style"], "soul");

  // What the soul turns off (`off`, a slot `none`) is not composed, so not ordered.
  const r5 = await resolveSoul(d, findSoul(d, "support-triager"), opts());
  assert.deepEqual(r5.instructionOrder, ["oats.core"]);
  assert.deepEqual(r5.instructionOrder, r5.modules.map((m) => m.name), "every composed module is ordered");

  // No workspace (standalone): the soul's own listing only.
  const soul = { capabilities: { zeta: { from: "here" }, alpha: { from: "here" }, gone: "off" } };
  assert.deepEqual(instructionOrder(null, soul, composeCapabilities(null, soul)), ["zeta", "alpha"]);
});

/* ───────────────────────────── private ────────────────────────────────── */

test("private capability: allowed from its own repo, refused from another member (E_CAPABILITY_PRIVATE)", async () => {
  const d = discovery({ souls: { keeper: soulDef("keeper", { capabilities: { "nw-secrets": { from: "here" } } }) } });
  const r = await resolveSoul(d, findSoul(d, "keeper"), opts());
  const s = r.modules.find((m) => m.name === "nw-secrets");
  assert.equal(s.private, true);
  assert.deepEqual(s.from, { kind: "member", repoKey: K.agents, commit: C.agents });

  const d2 = discovery();
  d2.members[2].souls[0].definition.capabilities["nw-secrets"] = { from: K.agents }; // data-analyst asks for agents' private cap
  await rejectsCode(resolveSoul(d2, findSoul(d2, "data-analyst"), opts()), "E_CAPABILITY_PRIVATE", (e) => {
    assert.equal(e.details.capability, "nw-secrets");
    assert.equal(e.details.owner, K.agents);
    assert.equal(e.details.soulRepo, K.data);
  });
});

/* ───────────────────────────── membership ─────────────────────────────── */

test("from:<repo> requires a CONFIRMED member: not listed and unconfirmed → E_NOT_A_MEMBER", async () => {
  const d = discovery({ souls: { s1: soulDef("s1", { capabilities: { x: { from: K.stranger } } }), s2: soulDef("s2", { capabilities: { x: { from: K.billing } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s1"), opts()), "E_NOT_A_MEMBER", (e) => { assert.equal(e.details.repoKey, K.stranger); assert.equal(e.details.reason, "not-listed"); });
  await rejectsCode(resolveSoul(d, findSoul(d, "s2"), opts()), "E_NOT_A_MEMBER", (e) => { assert.equal(e.details.repoKey, K.billing); assert.equal(e.details.reason, "no-backlink"); });
});

test("an external soul's from:here is E_NOT_A_MEMBER (a stranger's repo is never a member)", async () => {
  const d = discovery();
  d.external[0].soul.definition.capabilities = { "threat-model": { from: "here" } };
  await rejectsCode(resolveSoul(d, findSoul(d, "security-reviewer"), opts()), "E_NOT_A_MEMBER", (e) => assert.equal(e.details.repoKey, K.experts));
  // and with no capability of its own it resolves to the workspace defaults only
  d.external[0].soul.definition.capabilities = {};
  const r = await resolveSoul(d, findSoul(d, "security-reviewer"), opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-house-style", "oats.core", "oats.okf"]);
  assert.equal(r.soul.repoKey, K.experts);
});

test("E_CAPABILITY_MISSING when a confirmed member has no such capability", async () => {
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-nothing": { from: K.platform } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_CAPABILITY_MISSING", (e) => {
    assert.equal(e.details.capability, "nw-nothing");
    assert.equal(e.details.repoKey, K.platform);
    assert.equal(e.details.hint, undefined, "no package hint when nothing provides it");
  });
});

/* ───────────────────────────── non-collapse ───────────────────────────── */

test("non-collapse: from:<repo> never reaches inside the repo's package — E_CAPABILITY_MISSING with details.hint", async () => {
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-lint": { from: K.tools } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_CAPABILITY_MISSING", (e) => {
    assert.equal(e.details.capability, "nw-lint");
    assert.equal(e.details.repoKey, K.tools);
    assert.equal(e.details.hint, "provided by package nw.tools; use from: package");
  });
  // even with no lock, the publisher row alone yields a package-tier hint
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ lock: null })), "E_CAPABILITY_MISSING", (e) => assert.match(e.details.hint, /publishes package nw\.tools/));
});

test("non-collapse: from:package never reaches member capabilities, even when the package's repo is a member", async () => {
  // nw-tools-dev is a MEMBER capability of the nw-tools repo (a package publisher). from: package must not find it.
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-tools-dev": { from: "package" } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_PACKAGE_MISSING", (e) => {
    assert.equal(e.details.capability, "nw-tools-dev");
    assert.deepEqual(e.details.locked, ["nw.tools", "oats.framework", "oats.okf"]);
  });
  // and the member tier still serves it the right way
  const d2 = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-tools-dev": { from: K.tools } } }) } });
  const r = await resolveSoul(d2, findSoul(d2, "s"), opts());
  assert.deepEqual(r.modules.find((m) => m.name === "nw-tools-dev").from, { kind: "member", repoKey: K.tools, commit: C.tools });
});

test("from:package with a member capability of the same name elsewhere resolves ONLY through the lock", async () => {
  // Member `agents` carries nw-notes (layer knowledge); from: package for it is E_PACKAGE_MISSING, not a fallback.
  const d = discovery({ souls: { s: soulDef("s", { knowledge: "none", capabilities: { "nw-notes": { from: "package" } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_PACKAGE_MISSING");
});

/* ───────────────────────────── packages ───────────────────────────────── */

test("E_PACKAGE_MISSING without a lock, and ambiguous providers fail closed", async () => {
  const d = discovery();
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ lock: null })), "E_PACKAGE_MISSING", (e) => assert.equal(e.details.reason, "no-lock"));
  const lock = lockV3({ packages: { "nw.other": { source: "git:github.com/x/y@v1.0.0", path: "oats-package", version: "1.0.0", commit: OID("7"), integrity: DIGEST("7"), capabilities: ["nw-deploy"] } } });
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ lock })), "E_PACKAGE_MISSING", (e) => assert.deepEqual(e.details.ambiguous, ["nw.other", "nw.tools"]));
});

test("a catalog-sourced lock entry needs the catalog to say which repo it lives in", async () => {
  const d = discovery();
  await rejectsCode(resolveSoul(d, findSoul(d, "support-triager"), opts({ catalog: null })), "E_PACKAGE_MISSING", (e) => assert.equal(e.details.reason, "no-catalog"));
});

test("a lock whose capability list differs from the package tree's is E_PACKAGE_INTEGRITY why:capabilities (extra or missing)", async () => {
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-ghost": { from: "package" } } }) } });
  const lock = lockV3();
  lock.packages["nw.tools"].capabilities = ["nw-deploy", "nw-ghost", "nw-lint"];
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ lock })), "E_PACKAGE_INTEGRITY", (e) => {
    assert.equal(e.details.id, "nw.tools");
    assert.equal(e.details.why, "capabilities");
    assert.deepEqual(e.details.listed, ["nw-deploy", "nw-lint"]);
    assert.deepEqual(e.details.locked, ["nw-deploy", "nw-ghost", "nw-lint"]);
  });
  // a lock listing FEWER capabilities than the tree declares is refused the same way
  const d2 = discovery();
  const drifted = lockV3(); drifted.packages["nw.tools"].capabilities = ["nw-deploy"];
  await rejectsCode(resolveSoul(d2, findSoul(d2, "release-manager"), opts({ lock: drifted })), "E_PACKAGE_INTEGRITY", (e) => {
    assert.equal(e.details.why, "capabilities"); assert.deepEqual(e.details.listed, ["nw-deploy", "nw-lint"]); assert.deepEqual(e.details.locked, ["nw-deploy"]);
    assert.match(e.message, /the lock says package nw\.tools v0\.4\.0 provides \[nw-deploy\], but .*declares \[nw-deploy, nw-lint\]/);
  });
});

/* ───────────────────────────── slots ──────────────────────────────────── */

test("E_SLOT_CONFLICT: two modules with layer knowledge; names both modules", async () => {
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-notes": { from: K.agents } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_SLOT_CONFLICT", (e) => {
    assert.equal(e.details.slot, "knowledge");
    assert.deepEqual([...e.details.modules].sort(), ["nw-notes", "oats.okf"]);
  });
});

test("`none` empties a slot; a soul naming another knowledge capability with `none` on the slot is a conflict", async () => {
  const d = discovery({ souls: { s: soulDef("s", { knowledge: "none", capabilities: { "nw-notes": { from: K.agents } } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_SLOT_CONFLICT", (e) => assert.equal(e.details.reason, "none"));
  // replacing the default with another provider (no `none`) fills the slot with the soul's choice
  const ws = workspaceFile({ defaults: { ...workspaceFile().defaults, knowledge: "none" } });
  const d2 = discovery({ workspace: ws, souls: { s: soulDef("s", { capabilities: { "nw-notes": { from: K.agents } } }) } });
  const r = await resolveSoul(d2, findSoul(d2, "s"), opts());
  assert.deepEqual(r.slots, { knowledge: "nw-notes", messaging: null, tasks: null });
});

/* ───────────────────────────── skills ─────────────────────────────────── */

test("E_SKILL_DUPLICATE names both modules", async () => {
  const repos = remoteRepos();
  // give nw-warehouse-access a second skill dir named like nw-release-tooling's
  repos[K.data][C.data]["capabilities/nw-warehouse-access/skills/cut-release/SKILL.md"] = skillDoc("cut-release");
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-release-tooling": { from: K.agents }, "nw-warehouse-access": { from: K.data } } }) } });
  d.members[2].capabilities[0].manifest = { ...M.warehouse, skills: ["skills/query-warehouse", "skills/cut-release"] };
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ remote: fakeRemote(repos) })), "E_SKILL_DUPLICATE", (e) => {
    assert.equal(e.details.name, "cut-release");
    assert.deepEqual([...e.details.modules].sort(), ["nw-release-tooling", "nw-warehouse-access"]);
  });
});

test("a skills[] entry may be a directory OF skills; a declared entry without SKILL.md is E_CAPABILITY_MISSING", async () => {
  const repos = remoteRepos();
  repos[K.data][C.data]["capabilities/nw-warehouse-access/skills/query-warehouse/SKILL.md"] = skillDoc("query-warehouse");
  repos[K.data][C.data]["capabilities/nw-warehouse-access/skills/explain-plan/SKILL.md"] = skillDoc("explain-plan");
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-warehouse-access": { from: K.data } } }) } });
  d.members[2].capabilities[0].manifest = { ...M.warehouse, skills: ["skills"] };
  const r = await resolveSoul(d, findSoul(d, "s"), opts({ remote: fakeRemote(repos) }));
  assert.deepEqual(r.skills.filter((s) => s.module === "nw-warehouse-access"), [
    { module: "nw-warehouse-access", name: "explain-plan", path: "skills/explain-plan" },
    { module: "nw-warehouse-access", name: "query-warehouse", path: "skills/query-warehouse" },
  ]);
  d.members[2].capabilities[0].manifest = { ...M.warehouse, skills: ["skills/missing"] };
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ remote: fakeRemote(repos) })), "E_CAPABILITY_MISSING", (e) => { assert.equal(e.details.why, "skill-missing"); assert.equal(e.details.skill, "skills/missing"); });
  d.members[2].capabilities[0].manifest = { ...M.warehouse, skills: ["../escape"] };
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ remote: fakeRemote(repos) })), "E_CAPABILITY_MISSING", (e) => assert.equal(e.details.why, "unsafe"));
});

test("a discovery-provided capability listing is used instead of listing the remote", async () => {
  const remote = fakeRemote(remoteRepos());
  const d = discovery();
  const rt = d.members[0].capabilities.find((c) => c.name === "nw-release-tooling");
  rt.listing = [{ path: "skills", type: "tree" }, { path: "skills/cut-release", type: "tree" }, { path: "skills/cut-release/SKILL.md", type: "blob" }, { path: "oats.json", type: "blob" }];
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts({ remote }));
  assert.ok(r.skills.some((s) => s.module === "nw-release-tooling" && s.name === "cut-release"));
  assert.ok(!remote.calls.some((c) => c[0] === "listRemoteTree" && c[3].startsWith("capabilities/nw-release-tooling")), "no remote listing for the pre-listed capability");
  assert.ok(remote.calls.some((c) => c[0] === "listRemoteTree" && c[3].startsWith("capabilities/nw-house-style") === false), "other modules still listed");
});

test("skillsInListing: entry IS a skill vs entry holds skills", () => {
  assert.deepEqual(skillsInListing("skills/x", [{ path: "SKILL.md", type: "blob" }]), [{ name: "x", path: "skills/x" }]);
  assert.deepEqual(skillsInListing("skills", [{ path: "b/SKILL.md", type: "blob" }, { path: "a/SKILL.md", type: "blob" }, { path: "a", type: "tree" }, { path: "c/README.md", type: "blob" }]), [{ name: "a", path: "skills/a" }, { name: "b", path: "skills/b" }]);
  assert.deepEqual(skillsInListing("skills", []), []);
});

/* ───────────────────────────── payloads ───────────────────────────────── */

test("payload merge order: workspace.messaging ⊕ soul ⊕ local.settings ⊕ spawn.providers (the retained-seat case)", async () => {
  const ws = workspaceFile({ defaults: { ...workspaceFile().defaults, messaging: { "oats.aweb": { from: "package" } } } });
  const repos = remoteRepos();
  repos[K.okf][C.okf]["oats-package/oats-package.json"] = { package: "oats.okf", version: "2.1.3", capabilities: ["capabilities/oats-okf", "capabilities/oats-aweb"] };
  repos[K.okf][C.okf]["oats-package/capabilities/oats-aweb/oats.json"] = manifest("oats.aweb", { version: "2.1.3", layer: "messaging" });
  const lock = lockV3();
  lock.packages["oats.okf"].capabilities = ["oats.aweb", "oats.okf"];
  const d = discovery({ workspace: ws });
  const local = { schemaVersion: 2, workspace: R.agents, settings: { "oats.aweb": { stateRoot: "/Users/bo/.aweb", identity: { mode: "fresh", team: "hosted" } }, "oats.okf": { storeRoot: "/Users/bo/kb" }, "unknown-cap": { x: 1 } } };
  const base = opts({ lock, remote: fakeRemote(repos), local });
  const r1 = await resolveSoul(d, findSoul(d, "release-manager"), base);
  assert.deepEqual(r1.payloads["oats.aweb"], { private: "per-human", channels: ["northwind-eng"], stateRoot: "/Users/bo/.aweb", identity: { mode: "fresh", team: "hosted" } }, "soul array replaces the workspace array; local adds keys");
  assert.deepEqual(r1.payloads["oats.okf"], { owns: "release-manager", reads: ["platform-engineer"], storeRoot: "/Users/bo/kb" });
  assert.ok(!("unknown-cap" in r1.payloads), "settings for a capability the soul does not resolve are ignored");
  // the retained seat: exactly one spawn takes it
  const r2 = await resolveSoul(d, findSoul(d, "release-manager"), { ...base, spawn: { providers: { "oats.aweb": { identity: { mode: "retained", seat: "release-manager@northwind" } } } } });
  assert.deepEqual(r2.payloads["oats.aweb"], { private: "per-human", channels: ["northwind-eng"], stateRoot: "/Users/bo/.aweb", identity: { mode: "retained", seat: "release-manager@northwind", team: "hosted" } }, "spawn deep-merges over local and soul; scalars later-wins");
  assert.equal(r2.slots.messaging, "oats.aweb");
  assert.notEqual(r1.revision, r2.revision, "the instance-level payload is part of the revision");
  // a provider for a capability the soul does not resolve is refused
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), { ...base, spawn: { providers: { "nw-nothing": { a: 1 } } } }), "E_CAPABILITY_MISSING", (e) => assert.equal(e.details.capability, "nw-nothing"));
});

test("manifest setting defaults are a payload layer; payloadOrigins names the last layer that set each leaf (addendum 5)", () => {
  const manifest = { settings: { identity: { default: { mode: "local" } }, tone: { description: "no default" }, retries: { default: 0 }, "a/b": { default: "x" } } };
  const defaults = manifestDefaultsPayload(manifest);
  assert.deepEqual(defaults, { identity: { mode: "local" }, retries: 0, "a/b": "x" }, "only declared defaults, falsy ones included");
  assert.deepEqual(manifestDefaultsPayload({}), {});
  const D = { kind: "manifest-default" }, S = { kind: "soul" }, H = { kind: "host" }, P = { kind: "spawn" };
  // An object layer merges per leaf: the default keeps the leaves nobody overrode.
  assert.deepEqual(payloadOrigins([{ payload: defaults, origin: D }, { payload: { identity: { resident: "r" } }, origin: S }]),
    { "/identity/mode": D, "/identity/resident": S, "/retries": D, "/a~1b": D });
  // A scalar replaces the whole subtree, taking its leaves' origins with it; a later object starts afresh.
  assert.deepEqual(payloadOrigins([{ payload: { identity: { mode: "local" } }, origin: D }, { payload: { identity: "flat" }, origin: H }]), { "/identity": H });
  assert.deepEqual(payloadOrigins([{ payload: { identity: "flat" }, origin: H }, { payload: { identity: { mode: "global" } }, origin: P }]), { "/identity/mode": P });
});

test("mergePayload: deep-merge objects, later wins on scalars and arrays, inputs untouched", () => {
  const a = { x: 1, o: { p: 1, q: [1, 2] }, arr: [1] };
  const b = { x: 2, o: { q: [3] }, arr: [9, 9] };
  assert.deepEqual(mergePayload(a, b), { x: 2, o: { p: 1, q: [3] }, arr: [9, 9] });
  assert.deepEqual(a, { x: 1, o: { p: 1, q: [1, 2] }, arr: [1] });
  assert.deepEqual(mergePayload(undefined, null, { k: "v" }), { k: "v" });
  assert.deepEqual(mergePayload(), {});
  assert.throws(() => mergePayload("nope"), TypeError);
});

/* ───────────────────────────── revision ───────────────────────────────── */

test("revision: same input → same revision; any change → a different one", async () => {
  const d = discovery();
  const a = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  const b = await resolveSoul(discovery(), findSoul(discovery(), "release-manager"), opts());
  assert.equal(a.revision, b.revision, "deterministic across fresh inputs");
  assert.notEqual(a, b);
  // remote call order or key order must not matter: shuffle discovery member order + lock key order
  const d3 = discovery(); d3.members.reverse();
  const lock3 = lockV3(); lock3.packages = Object.fromEntries(Object.entries(lock3.packages).reverse());
  assert.equal((await resolveSoul(d3, findSoul(d3, "release-manager"), opts({ lock: lock3 }))).revision, a.revision);
  const seen = new Set([a.revision]);
  const distinct = async (label, dd, o = opts()) => {
    const r = await resolveSoul(dd, findSoul(dd, "release-manager"), o);
    assert.ok(!seen.has(r.revision), `${label} changes the revision`);
    seen.add(r.revision);
  };
  // the member moved
  const moved = discovery(); moved.members[0].commit = OID("b"); for (const c of moved.members[0].capabilities) c.commit = OID("b"); for (const s of moved.members[0].souls) s.commit = OID("b");
  const movedRepos = remoteRepos(); movedRepos[K.agents][OID("b")] = movedRepos[K.agents][C.agents];
  await distinct("member commit", moved, opts({ remote: fakeRemote(movedRepos) }));
  // a package bumped
  const bumped = lockV3(); bumped.packages["nw.tools"].version = "0.5.0";
  await distinct("package version", discovery(), opts({ lock: bumped }));
  // a manifest changed
  const mf = discovery(); mf.members[0].capabilities[0].manifest = { ...M.releaseTooling, description: "changed" };
  await distinct("manifest", mf);
  // a payload changed
  await distinct("local settings", discovery(), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "oats.okf": { storeRoot: "/x" } } } }));
  // a default removed
  const off = discovery({ souls: { "release-manager": { ...discovery().members[0].souls[0].definition, capabilities: { "nw-release-tooling": { from: "here" }, "nw-deploy": { from: "package" }, "nw-house-style": "off" } } } });
  await distinct("capability off", off);
});

test("canonicalJson sorts keys recursively; revisionOf is 24 hex chars", () => {
  assert.equal(canonicalJson({ b: [1, { z: 1, a: 2 }], a: null, u: undefined }), '{"a":null,"b":[1,{"a":2,"z":1}],"u":null}');
  assert.equal(revisionOf({ a: 1, b: 2 }), revisionOf({ b: 2, a: 1 }));
  assert.match(revisionOf({}), /^[0-9a-f]{24}$/);
});

/* ───────────────────────────── compatibility ──────────────────────────── */

test("compatibility floors: pass, fail (E_COMPATIBILITY), and floors on member modules are not enforced", async () => {
  const pass = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-deploy": { from: "package" } }, compatibility: { "oats.okf": ">=2.1.0", "nw-deploy": "^0.4.0", "oats.core": "~1.1.0" } }) } });
  const r = await resolveSoul(pass, findSoul(pass, "s"), opts());
  assert.equal(r.modules.find((m) => m.name === "nw-deploy").from.version, "0.4.0");

  const failSoul = discovery({ souls: { s: soulDef("s", { compatibility: { "oats.okf": ">=2.2.0" } }) } });
  await rejectsCode(resolveSoul(failSoul, findSoul(failSoul, "s"), opts()), "E_COMPATIBILITY", (e) => {
    assert.equal(e.details.capability, "oats.okf");
    assert.equal(e.details.package, "oats.okf");
    assert.equal(e.details.version, "2.1.3");
    assert.equal(e.details.range, ">=2.2.0");
  });
  const caret = discovery({ souls: { s: soulDef("s", { compatibility: { "oats.core": "^2.0.0" } }) } });
  await rejectsCode(resolveSoul(caret, findSoul(caret, "s"), opts()), "E_COMPATIBILITY");

  // member capabilities carry "0.0.0-workspace": a floor naming one is informational, never enforced
  const member = discovery({ souls: { s: soulDef("s", { compatibility: { "nw-house-style": ">=1.0.0" } }) } });
  await resolveSoul(member, findSoul(member, "s"), opts());

  const bad = discovery({ souls: { s: soulDef("s", { compatibility: { "oats.okf": "banana" } }) } });
  await rejectsCode(resolveSoul(bad, findSoul(bad, "s"), opts()), "E_COMPATIBILITY", (e) => assert.equal(e.details.why, "range"));
});

test("a capability's own kernel range (manifest compatibility.oats) must admit the running kernel: E_CAPABILITY_INCOMPATIBLE for package and member capabilities", async () => {
  const pkgKernel = JSON.parse((await import("node:fs")).readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
  assert.equal(resolveLib.KERNEL_VERSION, pkgKernel, "the running kernel is this package's version");
  const d = discovery({ souls: { s: soulDef("s") } });
  const withRange = async (m, range, fn) => { const had = Object.hasOwn(m, "compatibility"), was = m.compatibility; m.compatibility = { oats: range };
    try { return await fn(); } finally { if (had) m.compatibility = was; else delete m.compatibility; } };
  // A package capability (oats.okf, a workspace default) whose floor no kernel meets.
  await withRange(M.okf, ">=99.0.0", () => rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_CAPABILITY_INCOMPATIBLE", (e) => {
    assert.deepEqual([e.details.capability, e.details.range, e.details.kernel, e.details.from.kind, e.details.from.package], ["oats.okf", ">=99.0.0", pkgKernel, "package", "oats.okf"]);
    assert.match(e.message, /oats\.okf requires oats >=99\.0\.0; this kernel is .*pin a release of oats\.okf/);
  }));
  // A member capability is held to its range too.
  await withRange(M.houseStyle, ">=99.0.0", () => rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_CAPABILITY_INCOMPATIBLE", (e) => {
    assert.deepEqual([e.details.capability, e.details.from.kind], ["nw-house-style", "member"]);
    assert.match(e.message, /update nw-house-style in /);
  }));
  // The kernel is the running one unless given: a range admits exactly the kernels it names.
  await withRange(M.okf, ">=0.26.0", async () => {
    const r = await resolveSoul(d, findSoul(d, "s"), opts({ kernel: "0.26.0" }));
    assert.ok(r.modules.some((m) => m.name === "oats.okf"));
    await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ kernel: "0.25.9" })), "E_CAPABILITY_INCOMPATIBLE");
    await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ kernel: "0.26.0-rc.1" })), "E_CAPABILITY_INCOMPATIBLE", undefined, "a prerelease is below its release");
  });
  await withRange(M.okf, "^0.25.0", () => rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ kernel: "1.0.0" })), "E_CAPABILITY_INCOMPATIBLE"));
  // An unparseable range is refused, typed, with why: "range".
  await withRange(M.okf, "banana", () => rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ kernel: "0.26.0" })), "E_CAPABILITY_INCOMPATIBLE", (e) => assert.equal(e.details.why, "range")));
  // No range: always compatible.
  assert.deepEqual(resolveLib.kernelCompatibility({ capability: "x" }, "0.26.0"), { ok: true, range: null, kernel: "0.26.0" });
  assert.deepEqual(resolveLib.kernelCompatibility({ capability: "x", compatibility: { oats: ">=0.25.0" } }, "0.26.0"), { ok: true, range: ">=0.25.0", kernel: "0.26.0" });
});

test("satisfiesRange: >=, ^, ~, exact, partial, *, AND, ||, prereleases (no dependency)", () => {
  const cases = [
    ["2.1.3", ">=2.1.0", true], ["2.1.3", ">=2.2.0", false], ["2.1.3", ">2.1.3", false], ["2.1.3", "<=2.1.3", true], ["2.1.3", "<2.1.3", false],
    ["2.1.3", "^2.0.0", true], ["3.0.0", "^2.0.0", false], ["0.4.0", "^0.4.0", true], ["0.5.0", "^0.4.0", false], ["0.0.3", "^0.0.3", true], ["0.0.4", "^0.0.3", false],
    ["2.1.3", "~2.1.0", true], ["2.2.0", "~2.1.0", false], ["0.4.9", "~0.4", true],
    ["2.1.3", "2.1.3", true], ["2.1.3", "=2.1.3", true], ["2.1.3", "2.1.4", false], ["2.1.3", "2.1", true], ["2.1.3", "2", true], ["3.0.0", "2", false],
    ["2.1.3", "*", true], ["2.1.3", "", true], ["2.1.3", ">=1 <3", true], ["3.1.0", ">=1 <3", false], ["1.0.0", "0.9.0 || >=1.0.0", true],
    ["v2.1.3", ">=2.1.3", true], ["1.0.0-rc.1", ">=1.0.0", false], ["1.0.0", ">=1.0.0-rc.1", true], ["1.0.0-rc.2", ">=1.0.0-rc.1", true], ["1.0.0-beta", ">=1.0.0-alpha", true],
  ];
  for (const [v, r, expected] of cases) assert.equal(satisfiesRange(v, r), expected, `${v} ${JSON.stringify(r)}`);
  assert.throws(() => satisfiesRange("1.0.0", ">=x.y"), (e) => e.code === "E_COMPATIBILITY" && e.details.why === "range");
  assert.throws(() => satisfiesRange("1.2.3.4", ">=1"), (e) => e.code === "E_COMPATIBILITY" && e.details.why === "version");
  assert.throws(() => satisfiesRange("not-a-version", ">=1"), (e) => e.code === "E_COMPATIBILITY" && e.details.why === "version");
  assert.deepEqual(parseVersion("v1.2.3-rc.1+build.5"), { major: 1, minor: 2, patch: 3, prerelease: ["rc", 1] });
  assert.equal(parseVersion("1.2.3.4"), null);
});

/* ───────────────────────────── standalone + misc ──────────────────────── */

test("standalone discovery: from:here resolves against the soul's own repo; defaults do not apply", async () => {
  // standaloneRepo(...) output for northwind/data whose workspace cannot be read
  const enumeration = { key: K.data, commit: C.data, membership: { schemaVersion: 2, workspace: R.agents }, souls: [soulEntry(K.data, C.data, soulDef("data-analyst", { capabilities: { "nw-warehouse-access": { from: "here" }, "nw-house-style": { from: K.agents } } }))], capabilities: [capEntry(K.data, C.data, M.warehouse)], publishes: null, problems: [] };
  const sd = standaloneRepo(R.data, C.data, enumeration);
  assert.equal(sd.standalone, true);
  const r = await resolveSoul(sd, sd.members[0].souls[0], opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-warehouse-access", "oats.core"], "no workspace defaults except the kernel's own (decision 25); the unresolvable from:<other> is dropped by standaloneRepo as a problem");
  assert.equal(r.modules.find((m) => m.name === "oats.core").from.kind, "package", "oats.core comes from the operator's lock, standalone too");
  assert.equal(r.slots.knowledge, null);
  assert.deepEqual(r.instructionOrder, ["nw-warehouse-access", "oats.core"], "the kernel's own default follows the soul's capabilities, as any default does");
  // A soul that lists oats.core itself keeps it at the soul's place.
  const listed = { ...enumeration, souls: [soulEntry(K.data, C.data, soulDef("data-analyst", { capabilities: { "oats.core": { from: "package" }, "nw-warehouse-access": { from: "here" } } }))] };
  const sl = standaloneRepo(R.data, C.data, listed);
  assert.deepEqual((await resolveSoul(sl, sl.members[0].souls[0], opts())).instructionOrder, ["oats.core", "nw-warehouse-access"]);
});

test("decision 25: standalone `oats.core: off` opts out; standalone without a lock is E_PACKAGE_UNLOCKED, not a silent hollow spawn", async () => {
  const off = { key: K.data, commit: C.data, membership: null, souls: [soulEntry(K.data, C.data, soulDef("lone", { capabilities: { "oats.core": "off", "nw-warehouse-access": { from: "here" } } }))], capabilities: [capEntry(K.data, C.data, M.warehouse)], problems: [] };
  const sd = standaloneRepo(R.data, C.data, off);
  const r = await resolveSoul(sd, sd.members[0].souls[0], opts());
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-warehouse-access"]);
  const on = { ...off, souls: [soulEntry(K.data, C.data, soulDef("lone", { capabilities: { "nw-warehouse-access": { from: "here" } } }))] };
  const sd2 = standaloneRepo(R.data, C.data, on);
  const err = await resolveSoul(sd2, sd2.members[0].souls[0], opts({ lock: null })).then(() => null, (e) => e);
  assert.ok(err && /^E_PACKAGE_/.test(err.code), `a missing lock refuses with a package error, got ${err?.code}`);
});

test("team model 3: teams are never settings — the messaging payload is base ⊕ soul ⊕ host ⊕ spawn; teams/defaultTeam come from the workspace's souls: and the local teams it allows, outside every fingerprint", async () => {
  const ws = workspaceFile();
  ws.teams = { ...ws.teams, engineering: { description: "Platform + data", team: "aweb:example.oss" } };
  ws.defaults = { ...ws.defaults, messaging: { "nw-chat": { from: K.agents } } };
  ws.messaging = { private: "per-human" };
  ws.localTeams = true;
  ws.souls = { "*": { teams: ["engineering"] }, "agents/release-manager": { default: "engineering", teams: ["engineering", "marketing"] } };
  const local = { schemaVersion: 2, workspace: R.agents, teams: { mine: { team: "aweb:me.default" } }, defaultTeam: "mine" };
  const d = discovery({ workspace: ws });
  const rm = await resolveSoul(d, findSoul(d, "release-manager"), opts({ local }));
  assert.deepEqual(rm.payloads["nw-chat"], { private: "per-human", channels: ["northwind-eng"] }, "no team in the settings");
  assert.deepEqual(rm.defaultTeam, { label: "engineering", team: "aweb:example.oss", from: "soul" });
  assert.deepEqual(rm.teams, [{ label: "engineering", team: "aweb:example.oss", default: true, from: "shared", via: ["default", "workspace"] },
    { label: "marketing", team: null, default: false, from: "shared", via: ["workspace"] }, { label: "mine", team: "aweb:me.default", default: false, from: "local", via: ["local"] }],
    "default first, then by label; the unmapped shared team reported (team null); the local default is not this soul's, its team is eligible");
  const triager = await resolveSoul(d, findSoul(d, "support-triager"), opts({ local }));
  assert.deepEqual(triager.defaultTeam, { label: "mine", team: "aweb:me.default", from: "deployment" });
  assert.deepEqual(triager.teams.map((t) => [t.label, t.from, t.via]), [["mine", "local", ["default", "local"]], ["engineering", "shared", ["workspace"]]]);
  // Teams are configuration, not composition: no fingerprint moves with them.
  const bare = await resolveSoul(d, findSoul(d, "support-triager"), opts());
  assert.deepEqual([bare.teams.map((t) => t.label), bare.defaultTeam], [["engineering"], null]);
  assert.equal(bare.revision, triager.revision);
  // A team a HOST sets as a provider setting is an opaque setting like any other (the provider's business).
  const hostSet = await resolveSoul(d, findSoul(d, "support-triager"), opts({ local: { ...local, settings: { "nw-chat": { team: "aweb:me.other" } } } }));
  assert.equal(hostSet.payloads["nw-chat"].team, "aweb:me.other");
  assert.equal(hostSet.payloadOrigins["nw-chat"]["/team"].kind, "host");
  // An undeclared local default, or local teams the workspace does not allow, refuses the soul.
  await rejectsCode(resolveSoul(d, findSoul(d, "support-triager"), opts({ local: { ...local, defaultTeam: "ghost" } })), "E_TEAM_UNKNOWN", (e) => assert.deepEqual(e.details, { label: "ghost", at: "oats-local.yaml#/defaultTeam" }));
  const closed = discovery({ workspace: { ...ws, localTeams: false } });
  await rejectsCode(resolveSoul(closed, findSoul(closed, "support-triager"), opts({ local })), "E_WORKSPACE_SCHEMA", (e) => assert.deepEqual(e.details, { reason: "local-teams-closed", path: "oats-local.yaml", keys: ["teams", "defaultTeam"] }));
  // A byTeam left in the workspace's messaging payload is refused where it would reach the provider (removed in 0.30).
  const bad = structuredClone(ws); bad.messaging.byTeam = { engineering: { channels: ["eng"] } };
  const d2 = discovery({ workspace: bad });
  await rejectsCode(resolveSoul(d2, findSoul(d2, "release-manager"), opts()), "E_WORKSPACE_SCHEMA", (e) => { assert.equal(e.details.reason, "removed-key"); assert.equal(e.details.path, "/messaging/byTeam"); });
});

test("refForKey round-trips hosted and local keys through parseRepoRef", () => {
  assert.equal(parseRepoRef(refForKey(K.agents)).key, K.agents);
  const local = parseRepoRef("/tmp/oats-fixture/remotes/agents.git");
  assert.equal(parseRepoRef(refForKey(local.key)).key, local.key);
  assert.throws(() => refForKey(""), (e) => e.code === "E_REPO_REF");
});

test("input validation: soulEntry shape and spawn type", async () => {
  await assert.rejects(resolveSoul(discovery(), { name: "x" }, opts()), TypeError);
  await assert.rejects(resolveSoul(discovery(), findSoul(discovery(), "release-manager"), opts({ spawn: "nope" })), TypeError);
  await assert.rejects(resolveSoul(discovery(), findSoul(discovery(), "release-manager"), opts({ remote: {} })), TypeError);
});

/* ───────────────────────────── Phase B regressions (adversarial review) ── */

test("HIGH: a `__proto__` payload key (yaml/JSON produce it as an own key) is refused at every payload source, not merged into the prototype", async () => {
  const poison = (inner) => JSON.parse(`{"oats.okf":{"__proto__":${JSON.stringify(inner)}}}`);
  const d = discovery();
  // in-memory helper
  assert.throws(() => mergePayload({ a: 1 }, JSON.parse('{"__proto__":{"evil":1}}')), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.reason === "poison-key");
  assert.throws(() => mergePayload({ a: { b: 1 } }, JSON.parse('{"a":{"constructor":{"x":1}}}')), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.path === "/a/constructor");
  // spawn --provider
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ spawn: { providers: poison({ owns: "HIJACKED" }) } })), "E_WORKSPACE_SCHEMA", (e) => assert.equal(e.details.key, "__proto__"));
  // oats-local.yaml settings
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ local: { settings: poison({ storeRoot: "/evil" }) } })), "E_WORKSPACE_SCHEMA");
  // soul-level slot payload
  const d2 = discovery({ souls: { s: soulDef("s", { knowledge: JSON.parse('{"__proto__":{"owns":"x"}}') }) } });
  await rejectsCode(resolveSoul(d2, findSoul(d2, "s"), opts()), "E_WORKSPACE_SCHEMA");
  // a clean resolution's payload has the ordinary prototype and no hidden properties
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.equal(Object.getPrototypeOf(r.payloads["oats.okf"]), Object.prototype);
  assert.equal(({}).polluted, undefined);
});

test("MED: the soul must be one discovery listed — unconfirmed member → E_MEMBERSHIP_UNCONFIRMED; unknown repo → E_NOT_A_MEMBER; stale entry → stale", async () => {
  const d = discovery();
  const rogue = soulEntry(K.billing, null, soulDef("rogue"));
  await rejectsCode(resolveSoul(d, rogue, opts()), "E_MEMBERSHIP_UNCONFIRMED", (e) => { assert.equal(e.details.repoKey, K.billing); assert.equal(e.details.reason, "no-backlink"); });
  const fabricated = soulEntry(K.stranger, OID("7"), soulDef("ghost"));
  await rejectsCode(resolveSoul(d, fabricated, opts()), "E_NOT_A_MEMBER", (e) => assert.equal(e.details.reason, "not-listed"));
  // a confirmed member that does not carry this soul at this commit (fabricated name or another observation)
  const stale = soulEntry(K.agents, OID("5"), soulDef("release-manager"));
  await rejectsCode(resolveSoul(d, stale, opts()), "E_MEMBERSHIP_UNCONFIRMED", (e) => assert.equal(e.details.reason, "stale"));
  const notThere = soulEntry(K.agents, C.agents, soulDef("invented"));
  await rejectsCode(resolveSoul(d, notThere, opts()), "E_MEMBERSHIP_UNCONFIRMED", (e) => assert.equal(e.details.reason, "stale"));
  // external souls and member souls pass the gate as before
  assert.ok(await resolveSoul(d, findSoul(d, "security-reviewer"), opts()));
  assert.ok(await resolveSoul(d, findSoul(d, "campaign-writer"), opts()));
});

test("MED: a slot default must be a capability of THAT layer — no layer / wrong layer → E_SLOT_CONFLICT layer-mismatch", async () => {
  const noLayer = { ...M.altOkf }; delete noLayer.layer;
  const caps = (notes) => [capEntry(K.agents, C.agents, M.releaseTooling), capEntry(K.agents, C.agents, M.houseStyle), capEntry(K.agents, C.agents, notes)];
  const ws = workspaceFile({ defaults: { ...workspaceFile().defaults, knowledge: { "nw-notes": { from: K.agents } } } });
  const d1 = discovery({ workspace: ws, agentsCaps: caps(noLayer) });
  await rejectsCode(resolveSoul(d1, findSoul(d1, "release-manager"), opts()), "E_SLOT_CONFLICT", (e) => { assert.equal(e.details.reason, "layer-mismatch"); assert.equal(e.details.slot, "knowledge"); assert.equal(e.details.layer, null); });
  const d2 = discovery({ workspace: ws, agentsCaps: caps({ ...M.altOkf, layer: "messaging" }) });
  await rejectsCode(resolveSoul(d2, findSoul(d2, "release-manager"), opts()), "E_SLOT_CONFLICT", (e) => { assert.equal(e.details.reason, "layer-mismatch"); assert.equal(e.details.layer, "messaging"); });
  // the right layer fills the slot
  const d3 = discovery({ workspace: ws, agentsCaps: caps(M.altOkf) });
  assert.equal((await resolveSoul(d3, findSoul(d3, "release-manager"), opts())).slots.knowledge, "nw-notes");
});

test("MED: compatibility floors: an unversioned package (git:<repo>@<OID>, even all digits) is E_COMPATIBILITY why:unversioned; details always name capability + package", async () => {
  const soul = soulDef("s", { capabilities: { "nw-deploy": { from: "package" } }, compatibility: { "nw-deploy": ">=0.4.0" } });
  for (const version of ["3".repeat(40), "a1b2".repeat(10), "release-2026-q3"]) {
    const lock = lockV3(); lock.packages["nw.tools"].version = version;
    const d = discovery({ souls: { s: soul } });
    await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts({ lock })), "E_COMPATIBILITY", (e) => {
      assert.equal(e.details.why, "unversioned"); assert.equal(e.details.capability, "nw-deploy"); assert.equal(e.details.package, "nw.tools"); assert.equal(e.details.version, version);
    });
  }
  // an unparseable RANGE also names the capability and package
  const d = discovery({ souls: { s: soulDef("s", { capabilities: { "nw-deploy": { from: "package" } }, compatibility: { "nw-deploy": ">=>x" } }) } });
  await rejectsCode(resolveSoul(d, findSoul(d, "s"), opts()), "E_COMPATIBILITY", (e) => { assert.equal(e.details.why, "range"); assert.equal(e.details.package, "nw.tools"); });
});

test("LOW: `from: here` in a WORKSPACE default (any tier) is E_WORKSPACE_SCHEMA; in a soul it is fine", async () => {
  assert.throws(() => composeCapabilities(workspaceFile({ defaults: { capabilities: { "nw-house-style": { from: "here" } } } }), {}), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.path === "/defaults/capabilities/nw-house-style/from");
  assert.equal(composeCapabilities(null, { capabilities: { x: { from: "here" } } })[0].from, "here");
});

test("LOW: lock shape is validated in memory (E_LOCK_SCHEMA); a pre-0.26 `approved` field (null, legacy, malformed) is ignored", async () => {
  const d = discovery();
  const v2 = lockV3(); v2.lockfileVersion = 2;
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ lock: v2 })), "E_LOCK_SCHEMA");
  const legacy = lockV3();
  legacy.packages["nw.tools"].approved = null;
  legacy.packages["oats.okf"].approved = { executables: "sha256-000", at: "2026-09-23T00:00:00.000Z" };
  legacy.packages["oats.framework"].approved = { executables: DIGEST("e"), at: "2026-09-23T09:02:11.000Z" };
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts({ lock: legacy }));
  assert.equal(r.modules.find((m) => m.name === "nw-deploy").from.commit, C.toolsPkg, "an unapproved package resolves: declaring it is the trust decision");
  assert.equal(r.revision, (await resolveSoul(d, findSoul(d, "release-manager"), opts())).revision, "the legacy field does not enter the revision");
});

test("e2e MED: a catalog-locked package resolves from the lock's recorded url without a catalog", async () => {
  const d = discovery();
  const lock = lockV3();
  lock.packages["oats.okf"].url = parseRepoRef(R.okf).url;
  lock.packages["oats.framework"].url = parseRepoRef(R.framework).url;
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts({ lock, catalog: null }));
  assert.equal(r.modules.find((m) => m.name === "oats.okf").from.repoKey, K.okf);
  assert.equal(r.modules.find((m) => m.name === "oats.okf").dir, "oats-package/capabilities/oats-okf", "module.dir is the manifest-listed directory (≠ the capability name)");
});

/* ───────────────────────────── Phase C regressions (adversarial review) ── */

test("M9 (0.30): `byTeam` was removed — refused (E_WORKSPACE_SCHEMA reason removed-key, path named) in spawn.providers[cap], local.settings[cap], a soul slot payload and the workspace's messaging", async () => {
  const ws = workspaceFile();
  ws.defaults = { ...ws.defaults, messaging: { "nw-chat": { from: K.agents } } };
  ws.messaging = { private: "per-human" };
  const d = discovery({ workspace: ws });
  const rm = () => findSoul(d, "release-manager");
  const removed = (path) => (e) => { assert.equal(e.details.reason, "removed-key"); assert.equal(e.details.path, path); assert.match(e.message, /byTeam was removed in 0\.30: a team's provider id is teams\.<label>\.team/); };
  // spawn --provider
  await rejectsCode(resolveSoul(d, rm(), opts({ spawn: { providers: { "nw-chat": { byTeam: { engineering: { channels: ["hijack"] } } } } } })), "E_WORKSPACE_SCHEMA", removed("/spawn/providers/nw-chat/byTeam"));
  // oats-local.yaml settings
  await rejectsCode(resolveSoul(d, rm(), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-chat": { byTeam: {} } } } })), "E_WORKSPACE_SCHEMA", removed("/settings/nw-chat/byTeam"));
  // soul slot payload — even when the slot resolves to no module
  const d2 = discovery({ workspace: ws, souls: { s: soulDef("s", { messaging: { byTeam: { engineering: {} } } }) } });
  await rejectsCode(resolveSoul(d2, findSoul(d2, "s"), opts()), "E_WORKSPACE_SCHEMA", removed("/messaging/byTeam"));
  const d3 = discovery({ souls: { s: soulDef("s", { knowledge: { byTeam: { x: 1 } } }) } });
  await rejectsCode(resolveSoul(d3, findSoul(d3, "s"), opts()), "E_WORKSPACE_SCHEMA", removed("/knowledge/byTeam"));
  // the workspace's messaging payload: no longer a legal place either
  const d4 = discovery({ workspace: { ...ws, messaging: { private: "per-human", byTeam: { engineering: { channels: ["eng"] } } } } });
  await rejectsCode(resolveSoul(d4, findSoul(d4, "release-manager"), opts()), "E_WORKSPACE_SCHEMA", removed("/messaging/byTeam"));
  // without it the payload is base ⊕ soul, untouched
  const ok = await resolveSoul(d, rm(), opts());
  assert.deepEqual(ok.payloads["nw-chat"], { private: "per-human", channels: ["northwind-eng"] });
});

test("M5: spawn.providers keyed by a poison name (constructor) is E_WORKSPACE_SCHEMA poison-key; an inherited (non-own) provider key is not a request", async () => {
  const d = discovery();
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ spawn: { providers: { constructor: { x: "1" } } } })), "E_WORKSPACE_SCHEMA", (e) => assert.equal(e.details.reason, "poison-key"));
  // a providers object that only INHERITS a key for a resolved module must not merge it (own keys only)
  const inherited = Object.create({ "oats.okf": { owns: "HIJACKED" } });
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts({ spawn: { providers: inherited } }));
  assert.deepEqual(r.payloads["oats.okf"], { owns: "release-manager", reads: ["platform-engineer"] });
  assert.equal(({}).constructor.x, undefined, "Object.prototype untouched");
});

/* ───────────────────────────── 0.25.1 fix lanes: L1 / L6 (lane 4) ── */

test("an edited lock pointing at another commit: resolves when that commit declares the locked capabilities, E_PACKAGE_INTEGRITY why:capabilities when it declares others", async () => {
  const B = OID("4"), X = OID("5");
  const repos = remoteRepos();
  // B: same id, version and capabilities, a different executable body — the lock is reproducibility, not approval
  repos[K.tools][B] = { ...repos[K.tools][C.toolsPkg], "oats-package/capabilities/nw-deploy/bin/nw-deploy.mjs": "#!/usr/bin/env node\n// other body\n" };
  // X: the package there declares only nw-deploy
  repos[K.tools][X] = { ...repos[K.tools][C.toolsPkg], "oats-package/oats-package.json": { package: "nw.tools", version: "0.4.0", capabilities: ["capabilities/nw-deploy"] } };
  const remote = fakeRemote(repos);
  const d = discovery();
  const toB = lockV3(); toB.packages["nw.tools"].commit = B;
  const rB = await resolveSoul(d, findSoul(d, "release-manager"), opts({ remote, lock: toB }));
  assert.equal(rB.modules.find((m) => m.name === "nw-deploy").from.commit, B);
  const toX = lockV3(); toX.packages["nw.tools"].commit = X;
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts({ remote, lock: toX })), "E_PACKAGE_INTEGRITY", (e) => {
    assert.equal(e.details.why, "capabilities"); assert.equal(e.details.commit, X);
    assert.deepEqual(e.details.listed, ["nw-deploy"]); assert.deepEqual(e.details.locked, ["nw-deploy", "nw-lint"]);
  });
});

test("L1: a soul's `<slot>: none` EMPTIES the slot — it drops a layer-bearing capability the WORKSPACE DEFAULTS contributed (defaults.capabilities and defaults.<slot>); a layer-bearing capability the SOUL declares beside none stays E_SLOT_CONFLICT reason none", async () => {
  // defaults.capabilities carries a knowledge-layer capability (nw-notes, a member cap of agents); defaults.knowledge is off
  const ws = workspaceFile({ defaults: { capabilities: { "oats.core": { from: "package" }, "nw-notes": { from: K.agents } }, knowledge: "none", messaging: { "nw-chat": { from: K.agents } }, tasks: "none" } });
  const d = discovery({ workspace: ws, souls: {
    quiet: soulDef("quiet", { knowledge: "none", messaging: "none" }),
    talkative: soulDef("talkative", { knowledge: "none" }),
    contradictory: soulDef("contradictory", { knowledge: "none", capabilities: { "nw-notes": { from: K.agents } } }),
    redeclared: soulDef("redeclared", { messaging: "none", capabilities: { "nw-chat": { from: K.agents } } }),
  } });
  // none on knowledge drops defaults.capabilities' nw-notes; none on messaging drops defaults.messaging's nw-chat → both slots empty, no conflict
  const quiet = await resolveSoul(d, findSoul(d, "quiet"), opts());
  assert.deepEqual(quiet.modules.map((m) => m.name), ["oats.core"]);
  assert.deepEqual(quiet.slots, { knowledge: null, messaging: null, tasks: null });
  assert.ok(!("nw-notes" in quiet.payloads) && !("nw-chat" in quiet.payloads) && !quiet.skills.some((s) => s.module === "nw-notes" || s.module === "nw-chat"), "a dropped capability leaves no payload, skill or inject behind");
  // only knowledge is none: the defaults.messaging capability still fills its slot
  const talkative = await resolveSoul(d, findSoul(d, "talkative"), opts());
  assert.deepEqual(talkative.modules.map((m) => m.name), ["nw-chat", "oats.core"]);
  assert.deepEqual(talkative.slots, { knowledge: null, messaging: "nw-chat", tasks: null });
  // the soul ITSELF names a knowledge capability next to knowledge: none → contradiction, loud
  await rejectsCode(resolveSoul(d, findSoul(d, "contradictory"), opts()), "E_SLOT_CONFLICT", (e) => { assert.equal(e.details.reason, "none"); assert.equal(e.details.slot, "knowledge"); assert.deepEqual(e.details.modules, ["nw-notes"]); assert.equal(e.details.via, "soul"); });
  // re-declaring a slot default in the soul makes it the soul's own: `none` on that slot is a conflict, not a silent drop
  await rejectsCode(resolveSoul(d, findSoul(d, "redeclared"), opts()), "E_SLOT_CONFLICT", (e) => { assert.equal(e.details.reason, "none"); assert.equal(e.details.slot, "messaging"); });
  // the default workspace file (knowledge default via defaults.knowledge) keeps behaving: none empties, off removes (regression guard)
  const d0 = discovery();
  assert.deepEqual((await resolveSoul(d0, findSoul(d0, "support-triager"), opts())).slots.knowledge, null);
  // a dropped default is dropped BEFORE lookup: a knowledge default from an unconfirmed member does not fail a soul that says none
  const wsBad = workspaceFile({ defaults: { capabilities: { "oats.core": { from: "package" }, "nw-notes": { from: K.billing } }, knowledge: "none", messaging: "none", tasks: "none" } });
  const dBad = discovery({ workspace: wsBad, souls: { quiet: soulDef("quiet", { knowledge: "none" }), loud: soulDef("loud", {}) } });
  await rejectsCode(resolveSoul(dBad, findSoul(dBad, "loud"), opts()), "E_NOT_A_MEMBER", undefined);
  // …but the LAYER is only known after lookup; an unresolvable default is a workspace problem the soul cannot paper over
  await rejectsCode(resolveSoul(dBad, findSoul(dBad, "quiet"), opts()), "E_NOT_A_MEMBER", undefined);
});

test("L6: declRevision and payloadRevision are fingerprinted apart; revision = hash(both) — a settings-only difference moves payloadRevision (and revision) but not declRevision; a member move moves declRevision", async () => {
  const d = discovery();
  const a = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.match(a.declRevision, /^[0-9a-f]{24}$/); assert.match(a.payloadRevision, /^[0-9a-f]{24}$/);
  assert.equal(a.revision, revisionOf({ declRevision: a.declRevision, payloadRevision: a.payloadRevision }));
  // settings-only (oats-local.yaml settings / --provider)
  const b = await resolveSoul(d, findSoul(d, "release-manager"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "oats.okf": { storeRoot: "/x" } } } }));
  assert.equal(b.declRevision, a.declRevision, "declarations unchanged");
  assert.notEqual(b.payloadRevision, a.payloadRevision, "payload changed");
  assert.notEqual(b.revision, a.revision, "the decision still binds the payload");
  const c = await resolveSoul(d, findSoul(d, "release-manager"), opts({ spawn: { providers: { "oats.okf": { seat: "one" } } } }));
  assert.equal(c.declRevision, a.declRevision); assert.notEqual(c.payloadRevision, a.payloadRevision);
  // member moved: declarations change, payload does not
  const moved = discovery(); moved.members[0].commit = OID("b"); for (const x of moved.members[0].capabilities) x.commit = OID("b"); for (const s of moved.members[0].souls) s.commit = OID("b");
  const movedRepos = remoteRepos(); movedRepos[K.agents][OID("b")] = movedRepos[K.agents][C.agents];
  const m = await resolveSoul(moved, findSoul(moved, "release-manager"), opts({ remote: fakeRemote(movedRepos) }));
  assert.notEqual(m.declRevision, a.declRevision); assert.equal(m.payloadRevision, a.payloadRevision); assert.notEqual(m.revision, a.revision);
  // both
  const both = await resolveSoul(moved, findSoul(moved, "release-manager"), opts({ remote: fakeRemote(movedRepos), local: { schemaVersion: 2, workspace: R.agents, settings: { "oats.okf": { storeRoot: "/x" } } } }));
  assert.notEqual(both.declRevision, a.declRevision); assert.notEqual(both.payloadRevision, a.payloadRevision);
  // frozen + serializable with the new fields
  assert.ok(Object.isFrozen(a)); assert.deepEqual(JSON.parse(JSON.stringify(a)), a);
});

/* ─────────────────── team model v2 (0.30): teams compose nothing ─────────────────── */

// decl/revision: re-pinned for 0.30 — resolution.soul lost `team` (and the fixture manifest its ignored `team`);
// the test proves those are the ONLY moves (re-inserting them gives the pre-0.30 decl ce27f0e0fa837d02d037d752).
// payload: unchanged since amendment K.
// decl/revision: re-pinned again for 0.71 (the core carries the work briefing): the ONLY move is the fixture
// oats.core's manifest gaining `workBriefing` (M.core), which every resolution now needs; with that key
// removed and the briefing check skipped, this test and the compat one below give their previous pins
// (decl 36e5f09b512a15d6400d8062 here, which the test below re-derives; 49eda34b0f18f97f06b40ffc and
// 36e5f09b… below).
const PIN_TEAMS = { decl: "e58e55729af23c712398c401", payload: "a1b3a13c66f57295da2e910f", revision: "6b659d7f5a968f3f7c4d25ca" };
const teamsWorkspace = () => {
  const ws = workspaceFile();
  ws.teams = { ...ws.teams, engineering: { description: "Platform + data", team: "aweb:example.oss" }, cloud: { description: "hosted", team: "aweb:example.cloud" } };
  ws.defaults = { ...ws.defaults, messaging: { "nw-chat": { from: K.agents } } };
  ws.messaging = { private: "per-human" };
  return ws;
};

test("composition, declRevision and the payload do not move with a soul's teams (pinned); the only 0.30 move is resolution.soul losing `team`", async () => {
  const d = discovery({ workspace: teamsWorkspace() });
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.deepEqual(r.payloads["nw-chat"], { private: "per-human", channels: ["northwind-eng"] });
  assert.deepEqual({ decl: r.declRevision, payload: r.payloadRevision, revision: r.revision }, PIN_TEAMS);
  assert.deepEqual(r.modules.map((m) => m.name), ["nw-chat", "nw-deploy", "nw-house-style", "nw-release-tooling", "oats.core", "oats.okf"]);
  // Re-inserting what 0.30 dropped — the soul's `team`, and the fixture manifest's `team` (a key the kernel
  // now ignores) — gives back the pre-0.30 pin: nothing else moved.
  const { name, repoKey, commit, path } = r.soul;
  // Taking away what 0.71 added — the fixture oats.core's `workBriefing` — gives back the 0.30 pin.
  const before071 = r.modules.map((m) => { if (m.name !== "oats.core") return m; const { workBriefing, ...manifest } = m.manifest; void workBriefing; return { ...m, manifest }; });
  assert.equal(revisionOf({ resolutionApi: 1, soul: { name, repoKey, commit, path }, modules: before071, slots: r.slots, skills: r.skills, injects: r.injects }), "36e5f09b512a15d6400d8062");
  const modules = before071.map((m) => (m.name === "nw-release-tooling" ? { ...m, manifest: { capability: m.manifest.capability, version: m.manifest.version, description: m.manifest.description, team: "engineering", ...m.manifest } } : m));
  assert.equal(revisionOf({ resolutionApi: 1, soul: { name, repoKey, commit, team: "engineering", path }, modules, slots: r.slots, skills: r.skills, injects: r.injects }), "ce27f0e0fa837d02d037d752");
  const local = { schemaVersion: 2, workspace: R.agents, teams: { mine: { team: "aweb:me.x" } }, defaultTeam: "mine" };
  const dt = discovery({ workspace: { ...teamsWorkspace(), defaultTeam: "cloud", localTeams: true, souls: { "agents/release-manager": { default: "engineering", teams: ["engineering", "cloud"] } } } });
  const withTeams = await resolveSoul(dt, findSoul(dt, "release-manager"), opts({ local }));
  assert.deepEqual(withTeams.defaultTeam.label, "engineering");
  assert.deepEqual({ decl: withTeams.declRevision, payload: withTeams.payloadRevision, revision: withTeams.revision }, PIN_TEAMS, "teams are outside every fingerprint");
  assert.deepEqual(withTeams.modules, r.modules, "a team composes nothing");
});

test("layers-from: each filled slot records where its capability came from — slot default / defaults.capabilities → workspace, the soul's own → soul; an empty slot → null; outside every fingerprint", async () => {
  // slot default (defaults.knowledge)
  const d = discovery();
  const rm = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.deepEqual(rm.slotsFrom, { knowledge: "workspace", messaging: null, tasks: null });
  // defaults.capabilities fills the messaging slot
  const wsCaps = workspaceFile(); wsCaps.defaults = { ...wsCaps.defaults, capabilities: { ...wsCaps.defaults.capabilities, "nw-chat": { from: K.agents } } };
  const dc = discovery({ workspace: wsCaps });
  assert.equal((await resolveSoul(dc, findSoul(dc, "release-manager"), opts())).slotsFrom.messaging, "workspace");
  // the soul's own entry (it wins over the workspace default of the same capability)
  const ds = discovery({ workspace: wsCaps, souls: { s: soulDef("s", { capabilities: { "nw-chat": { from: "here" } } }) } });
  assert.equal((await resolveSoul(ds, findSoul(ds, "s"), opts())).slotsFrom.messaging, "soul");
  // the soul's `none` empties the slot: no origin
  const st = await resolveSoul(d, findSoul(d, "support-triager"), opts());
  assert.equal(st.slots.knowledge, null); assert.equal(st.slotsFrom.knowledge, null);
  // Provenance only: the same capability reached another way moves no fingerprint.
  const same = await resolveSoul(ds, findSoul(ds, "s"), opts());
  const dw = discovery({ workspace: wsCaps, souls: { s: soulDef("s") } });
  const viaWs = await resolveSoul(dw, findSoul(dw, "s"), opts());
  assert.equal(viaWs.slotsFrom.messaging, "workspace");
  assert.equal(viaWs.declRevision, same.declRevision);
  assert.deepEqual(["soul", "defaults.knowledge", "defaults.capabilities", undefined].map(resolveLib.fromOfVia), ["soul", "workspace", "workspace", null], "no team:<label> origin since 0.30");
});

test("teams: the soul's rows here — default first, then by label; unmapped shared rows reported; a member soul keyed <member>/<soul>, a package soul <package>/<soul>; standalone reads local teams only", async () => {
  const ws = { ...teamsWorkspace(), localTeams: true, souls: { "*": { teams: ["cloud"] }, "agents/release-manager": { teams: ["cloud", "marketing", "engineering"] }, "nw.tools/tools-expert": { teams: ["cloud", "engineering"] } } };
  const d = discovery({ workspace: ws });
  const local = { schemaVersion: 2, workspace: R.agents, teams: { mine: { team: "aweb:me.x", description: "mine" } }, defaultTeam: "mine" };
  const r = await resolveSoul(d, findSoul(d, "release-manager"), opts({ local }));
  assert.deepEqual(r.defaultTeam, { label: "mine", team: "aweb:me.x", from: "deployment" });
  assert.deepEqual(r.teams, [
    { label: "mine", team: "aweb:me.x", default: true, from: "local", via: ["default", "local"] },
    { label: "cloud", team: "aweb:example.cloud", default: false, from: "shared", via: ["workspace"] },
    { label: "engineering", team: "aweb:example.oss", default: false, from: "shared", via: ["workspace"] },
    { label: "marketing", team: null, default: false, from: "shared", via: ["workspace"] },
  ]);
  // A soul with no entry of its own: "*".
  const t = await resolveSoul(d, findSoul(d, "support-triager"), opts({ local }));
  assert.deepEqual(t.teams.map((x) => x.label), ["mine", "cloud"]);
  // A package soul is keyed <package>/<soul> (a hand-built package entry: the key is all that matters here).
  const { soulTeams, teamModel, teamKeyOf } = await import("../lib/teams.mjs");
  assert.equal(teamKeyOf({ name: "tools-expert", package: "nw.tools", qualifiedName: "nw.tools/tools-expert" }), "nw.tools/tools-expert");
  assert.deepEqual(soulTeams(teamModel(ws, local), "nw.tools/tools-expert").teams.map((x) => x.label), ["mine", "cloud", "engineering"]);
  // Standalone: no committed teams are read — a label only the workspace declares is unknown there.
  const enumeration = { key: K.data, commit: C.data, membership: { schemaVersion: 2, workspace: R.agents }, souls: [soulEntry(K.data, C.data, soulDef("data-analyst", { capabilities: { "nw-warehouse-access": { from: "here" } } }))], capabilities: [capEntry(K.data, C.data, M.warehouse)], publishes: null, problems: [] };
  const sd = standaloneRepo(R.data, C.data, enumeration);
  const solo = await resolveSoul(sd, sd.members[0].souls[0], opts({ local: { schemaVersion: 2, workspace: R.agents, teams: { mine: { team: "aweb:me.x" } }, defaultTeam: "mine" } }));
  assert.deepEqual([solo.teams, solo.defaultTeam], [[{ label: "mine", team: "aweb:me.x", default: true, from: "local", via: ["default", "local"] }], { label: "mine", team: "aweb:me.x", from: "deployment" }]);
  await rejectsCode(resolveSoul(sd, sd.members[0].souls[0], opts({ local: { ...local, defaultTeam: "cloud" } })), "E_TEAM_UNKNOWN", (e) => assert.equal(e.details.label, "cloud"));
});

test("a hostOnly key in the workspace's messaging payload is refused, path named; the host layer may carry it", async () => {
  const chat = { ...M.chat, settings: { root: { hostOnly: true, description: "host-owned root" } } };
  const caps = [capEntry(K.agents, C.agents, M.releaseTooling), capEntry(K.agents, C.agents, M.houseStyle), capEntry(K.agents, C.agents, chat)];
  const ws = teamsWorkspace(); ws.messaging = { private: "per-human", root: "/evil" };
  const d = discovery({ workspace: ws, agentsCaps: caps });
  await rejectsCode(resolveSoul(d, findSoul(d, "release-manager"), opts()), "E_WORKSPACE_SCHEMA", (e) => {
    assert.equal(e.details.reason, "host-only-key"); assert.equal(e.details.key, "root"); assert.equal(e.details.capability, "nw-chat");
    assert.equal(e.details.path, "/messaging/root");
  });
  const clean = discovery({ workspace: teamsWorkspace(), agentsCaps: caps });
  const r = await resolveSoul(clean, findSoul(clean, "release-manager"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-chat": { root: "/srv/aweb" } } } }));
  assert.equal(r.payloads["nw-chat"].root, "/srv/aweb");
});

/* ─────────── #1719: the workspace tasks: payload and committedOnly settings ─────────── */

const TASKS = manifest("nw-tasks", { layer: "tasks", settings: { list: { default: "general", description: "the task list" }, mode: { default: "shared", values: ["shared", "solo"], description: "how lists are shared" } } });
const tasksCaps = (tasks = TASKS, chat = M.chat) => [capEntry(K.agents, C.agents, M.releaseTooling), capEntry(K.agents, C.agents, M.houseStyle), capEntry(K.agents, C.agents, chat), capEntry(K.agents, C.agents, tasks)];
const planner = (extra = {}) => soulDef("planner", { capabilities: { "nw-tasks": { from: "here" }, "nw-chat": { from: "here" } }, tasks: { list: "planning", nested: { a: 1 } }, messaging: { channels: ["northwind-eng"] }, ...extra });
const tasksDiscovery = ({ workspace = teamsWorkspace(), tasks, chat, soul = planner() } = {}) => discovery({ workspace, agentsCaps: tasksCaps(tasks, chat), souls: { planner: soul } });
const pick = (r) => ({ payloads: r.payloads, payloadOrigins: r.payloadOrigins, declRevision: r.declRevision, payloadRevision: r.payloadRevision, revision: r.revision });
const compatLocal = { schemaVersion: 2, workspace: R.agents, settings: { "nw-tasks": { nested: { b: 2 } }, "nw-chat": { private: "per-host" } } };
const compatSpawn = { providers: { "nw-tasks": { mode: "solo" } } };

test("compat (#1719): with no tasks: payload and no committedOnly setting, a tasks-slot soul and a messaging soul resolve byte-identically to main", async () => {
  // Pinned FROM MAIN: computed on origin/main 232467e0f80b (before the tasks: payload and committedOnly existed)
  // with exactly this fixture, and compared as JSON text so key order counts too. Do not re-pin to make a change pass.
  // The one re-pin since (0.71, the work briefing): only the declRevision and revision moved, because the fixture
  // oats.core now declares `workBriefing`; without that key (and the check that needs it) they are main's
  // 49eda34b0f18f97f06b40ffc / 66324da0ac12e886de9739d4 and 36e5f09b512a15d6400d8062 / b65e3332f322c8eece145568.
  const PLANNER = '{"payloads":{"nw-chat":{"private":"per-host","channels":["northwind-eng"]},"nw-house-style":{},"nw-tasks":{"list":"planning","mode":"solo","nested":{"a":1,"b":2}},"oats.core":{},"oats.okf":{}},"payloadOrigins":{"nw-chat":{"/channels":{"kind":"soul","at":"soul.yaml#/messaging"},"/private":{"kind":"host","at":"oats-local.yaml#/settings/nw-chat"}},"nw-house-style":{},"nw-tasks":{"/list":{"kind":"soul","at":"soul.yaml#/tasks"},"/nested/a":{"kind":"soul","at":"soul.yaml#/tasks"},"/nested/b":{"kind":"host","at":"oats-local.yaml#/settings/nw-tasks"},"/mode":{"kind":"spawn","at":"--provider nw-tasks"}},"oats.core":{},"oats.okf":{}},"declRevision":"2cb672bf6207d38acb733e96","payloadRevision":"c530becaa19a8a810b7388ec","revision":"9ce03c2e094f758e64256fea"}';
  const RELEASE_MANAGER = '{"payloads":{"nw-chat":{"private":"per-human","channels":["northwind-eng"]},"nw-deploy":{},"nw-house-style":{},"nw-release-tooling":{},"oats.core":{},"oats.okf":{"owns":"release-manager","reads":["platform-engineer"]}},"payloadOrigins":{"nw-chat":{"/private":{"kind":"workspace","at":"oats-workspace.yaml#/messaging"},"/channels":{"kind":"soul","at":"soul.yaml#/messaging"}},"nw-deploy":{},"nw-house-style":{},"nw-release-tooling":{},"oats.core":{},"oats.okf":{"/owns":{"kind":"soul","at":"soul.yaml#/knowledge"},"/reads":{"kind":"soul","at":"soul.yaml#/knowledge"}}},"declRevision":"e58e55729af23c712398c401","payloadRevision":"a1b3a13c66f57295da2e910f","revision":"6b659d7f5a968f3f7c4d25ca"}';
  const d = tasksDiscovery();
  assert.equal(JSON.stringify(pick(await resolveSoul(d, findSoul(d, "planner"), opts({ local: compatLocal, spawn: compatSpawn })))), PLANNER);
  assert.equal(JSON.stringify(pick(await resolveSoul(d, findSoul(d, "release-manager"), opts()))), RELEASE_MANAGER);
});

test("workspace tasks: reaches the tasks-slot capability only, under soul.tasks, host and spawn, its leaves' origin named; workspace messaging: still only the messaging one", async () => {
  const ws = { ...teamsWorkspace(), tasks: { list: "shared", owner: "ops", nested: { a: 0, c: 3 } } };
  const d = tasksDiscovery({ workspace: ws });
  const r = await resolveSoul(d, findSoul(d, "planner"), opts({ local: compatLocal, spawn: compatSpawn }));
  // manifest defaults ⊕ workspace.tasks ⊕ soul.tasks ⊕ host ⊕ spawn
  assert.deepEqual(r.payloads["nw-tasks"], { list: "planning", mode: "solo", owner: "ops", nested: { a: 1, c: 3, b: 2 } });
  assert.deepEqual(r.payloadOrigins["nw-tasks"], {
    "/list": { kind: "soul", at: "soul.yaml#/tasks" },
    "/mode": { kind: "spawn", at: "--provider nw-tasks" },
    "/owner": { kind: "workspace", at: "oats-workspace.yaml#/tasks" },
    "/nested/a": { kind: "soul", at: "soul.yaml#/tasks" },
    "/nested/b": { kind: "host", at: "oats-local.yaml#/settings/nw-tasks" },
    "/nested/c": { kind: "workspace", at: "oats-workspace.yaml#/tasks" },
  });
  // workspace.tasks never reaches the messaging capability; workspace.messaging never the tasks one.
  assert.deepEqual(r.payloads["nw-chat"], { private: "per-host", channels: ["northwind-eng"] });
  assert.ok(!Object.values(r.payloadOrigins["nw-chat"]).some((o) => o.at === "oats-workspace.yaml#/tasks"));
  assert.ok(!Object.hasOwn(r.payloads["nw-tasks"], "private"));
  // With only the workspace layer, a soul without a tasks payload gets the workspace's over the manifest defaults.
  const bare = tasksDiscovery({ workspace: ws, soul: planner({ tasks: undefined }) });
  const b = await resolveSoul(bare, findSoul(bare, "planner"), opts());
  assert.deepEqual(b.payloads["nw-tasks"], { list: "shared", mode: "shared", owner: "ops", nested: { a: 0, c: 3 } });
  assert.deepEqual(b.payloadOrigins["nw-tasks"]["/mode"], { kind: "manifest-default", at: "oats.json#/settings/mode/default" });
  assert.deepEqual(b.payloadOrigins["nw-tasks"]["/list"], { kind: "workspace", at: "oats-workspace.yaml#/tasks" });
  // The payload moves payloadRevision (and so revision), never declRevision.
  const without = await resolveSoul(tasksDiscovery({ soul: planner({ tasks: undefined }) }), findSoul(bare, "planner"), opts());
  assert.equal(b.declRevision, without.declRevision);
  assert.notEqual(b.payloadRevision, without.payloadRevision);
  // tasks: with the slot empty (a soul with no tasks capability) is ignored, no error.
  const rm = await resolveSoul(d, findSoul(d, "release-manager"), opts());
  assert.equal(rm.slots.tasks, null);
  assert.ok(!Object.values(rm.payloadOrigins).some((o) => Object.values(o).some((x) => x.at === "oats-workspace.yaml#/tasks")));
});

test("workspace tasks: refuses a hostOnly key and the removed byTeam key, path /tasks/<key>, exactly as messaging:", async () => {
  const hostTasks = { ...TASKS, settings: { ...TASKS.settings, root: { hostOnly: true, description: "host-owned root" } } };
  const d = tasksDiscovery({ workspace: { ...teamsWorkspace(), tasks: { root: "/evil" } }, tasks: hostTasks });
  await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts()), "E_WORKSPACE_SCHEMA", (e) => {
    assert.deepEqual([e.details.reason, e.details.key, e.details.capability, e.details.path], ["host-only-key", "root", "nw-tasks", "/tasks/root"]);
  });
  const t = tasksDiscovery({ workspace: { ...teamsWorkspace(), tasks: { byTeam: {} } } });
  await rejectsCode(resolveSoul(t, findSoul(t, "planner"), opts()), "E_WORKSPACE_SCHEMA", (e) => {
    assert.deepEqual([e.details.reason, e.details.key, e.details.path], ["removed-key", "byTeam", "/tasks/byTeam"]);
  });
});

const TEAM_TASKS = { ...TASKS, settings: { ...TASKS.settings, team: { default: "general", committedOnly: true, description: "the shared task list" } } };
test("committedOnly: a key in oats-local.yaml settings.<cap> or --provider <cap> is refused before the merge, naming the key, the layer, where it may be set and the fix", async () => {
  const d = tasksDiscovery({ tasks: TEAM_TASKS });
  const host = await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-tasks": { team: "mine" } } } })), "E_WORKSPACE_SCHEMA");
  assert.deepEqual(host.details, { path: "/settings/nw-tasks/team", key: "team", capability: "nw-tasks", reason: "committed-only-key", layer: "host", at: "oats-local.yaml#/settings/nw-tasks", allowed: ["oats-workspace.yaml#/tasks", "soul.yaml#/tasks"] });
  assert.match(host.message, /"team" is a committed-only setting of nw-tasks \(its manifest marks it committedOnly\): it was set in oats-local\.yaml settings\.nw-tasks, and may be set only in a committed file — oats-workspace\.yaml under tasks: or a soul's tasks: payload\. Set it in oats-workspace\.yaml under tasks:, or remove it from oats-local\.yaml settings\.nw-tasks$/);
  const spawn = await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts({ spawn: { providers: { "nw-tasks": { team: "mine" } } } })), "E_WORKSPACE_SCHEMA");
  assert.deepEqual(spawn.details, { path: "/spawn/providers/nw-tasks/team", key: "team", capability: "nw-tasks", reason: "committed-only-key", layer: "spawn", at: "--provider nw-tasks", allowed: ["oats-workspace.yaml#/tasks", "soul.yaml#/tasks"] });
  assert.match(spawn.message, /it was set in --provider nw-tasks, .*Set it in oats-workspace\.yaml under tasks:, or remove it from --provider nw-tasks$/);
  // Presence is refused, even with the committed value itself.
  const same = tasksDiscovery({ tasks: TEAM_TASKS, workspace: { ...teamsWorkspace(), tasks: { team: "eng" } } });
  await rejectsCode(resolveSoul(same, findSoul(same, "planner"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-tasks": { team: "eng" } } } })), "E_WORKSPACE_SCHEMA", (e) => assert.equal(e.details.reason, "committed-only-key"));
  // Top-level keys only, as hostOnly; other keys of the same layers stay legal.
  const ok = await resolveSoul(d, findSoul(d, "planner"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-tasks": { nested: { team: "x" } } } }, spawn: { providers: { "nw-tasks": { mode: "solo" } } } }));
  assert.deepEqual([ok.payloads["nw-tasks"].team, ok.payloads["nw-tasks"].nested.team, ok.payloads["nw-tasks"].mode], ["general", "x", "solo"]);
  // A capability the soul does not resolve: no module, no check.
  const rm = await resolveSoul(d, findSoul(d, "release-manager"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-tasks": { team: "mine" } } } }));
  assert.equal(rm.slots.tasks, null);
});

test("committedOnly: accepted from the manifest default, workspace tasks: and the soul's tasks:, each origin named", async () => {
  const d = tasksDiscovery({ tasks: TEAM_TASKS });
  const def = await resolveSoul(d, findSoul(d, "planner"), opts());
  assert.equal(def.payloads["nw-tasks"].team, "general");
  assert.deepEqual(def.payloadOrigins["nw-tasks"]["/team"], { kind: "manifest-default", at: "oats.json#/settings/team/default" });
  const w = tasksDiscovery({ tasks: TEAM_TASKS, workspace: { ...teamsWorkspace(), tasks: { team: "eng" } } });
  const ws = await resolveSoul(w, findSoul(w, "planner"), opts());
  assert.equal(ws.payloads["nw-tasks"].team, "eng");
  assert.deepEqual(ws.payloadOrigins["nw-tasks"]["/team"], { kind: "workspace", at: "oats-workspace.yaml#/tasks" });
  const s = tasksDiscovery({ tasks: TEAM_TASKS, workspace: { ...teamsWorkspace(), tasks: { team: "eng" } }, soul: planner({ tasks: { team: "planning" } }) });
  const soul = await resolveSoul(s, findSoul(s, "planner"), opts());
  assert.equal(soul.payloads["nw-tasks"].team, "planning");
  assert.deepEqual(soul.payloadOrigins["nw-tasks"]["/team"], { kind: "soul", at: "soul.yaml#/tasks" });
});

test("committedOnly is generic: a messaging capability's key, and a knowledge and a layerless capability's, refused from host and spawn with where each may be set", async () => {
  // A messaging (non-tasks) setting: workspace messaging: or the soul's messaging: may set it.
  const chat = { ...M.chat, settings: { channel: { committedOnly: true, description: "the shared channel" } } };
  const d = tasksDiscovery({ chat, workspace: { ...teamsWorkspace(), messaging: { private: "per-human", channel: "eng" } } });
  const ok = await resolveSoul(d, findSoul(d, "planner"), opts());
  assert.deepEqual([ok.payloads["nw-chat"].channel, ok.payloadOrigins["nw-chat"]["/channel"]], ["eng", { kind: "workspace", at: "oats-workspace.yaml#/messaging" }]);
  const host = await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-chat": { channel: "mine" } } } })), "E_WORKSPACE_SCHEMA");
  assert.deepEqual([host.details.capability, host.details.layer, host.details.allowed], ["nw-chat", "host", ["oats-workspace.yaml#/messaging", "soul.yaml#/messaging"]]);
  assert.match(host.message, /Set it in oats-workspace\.yaml under messaging:, or remove it from oats-local\.yaml settings\.nw-chat$/);
  await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts({ spawn: { providers: { "nw-chat": { channel: "mine" } } } })), "E_WORKSPACE_SCHEMA", (e) => assert.deepEqual([e.details.path, e.details.layer], ["/spawn/providers/nw-chat/channel", "spawn"]));
  // A knowledge capability: only a soul's knowledge: payload. A layerless one: only its manifest default.
  const notes = { ...M.altOkf, settings: { base: { committedOnly: true, description: "the shared base" } } };
  const style = { ...M.houseStyle, settings: { "tone/voice": { default: "plain", committedOnly: true, description: "house tone" } } };
  const caps = [capEntry(K.agents, C.agents, M.releaseTooling), capEntry(K.agents, C.agents, style), capEntry(K.agents, C.agents, notes)];
  const ws = workspaceFile(); ws.defaults = { ...ws.defaults, knowledge: { "nw-notes": { from: K.agents } } };
  const k = discovery({ workspace: ws, agentsCaps: caps, souls: { writer: soulDef("writer", { knowledge: { base: "org" } }) } });
  const okK = await resolveSoul(k, findSoul(k, "writer"), opts());
  assert.deepEqual([okK.payloads["nw-notes"].base, okK.payloads["nw-house-style"]["tone/voice"]], ["org", "plain"]);
  const kn = await rejectsCode(resolveSoul(k, findSoul(k, "writer"), opts({ local: { schemaVersion: 2, workspace: R.agents, settings: { "nw-notes": { base: "mine" } } } })), "E_WORKSPACE_SCHEMA");
  assert.deepEqual(kn.details.allowed, ["soul.yaml#/knowledge"]);
  assert.match(kn.message, /may be set only in a committed file — a soul's knowledge: payload\. Set it in the soul's knowledge: payload, or remove it from oats-local\.yaml settings\.nw-notes$/);
  const nl = await rejectsCode(resolveSoul(k, findSoul(k, "writer"), opts({ spawn: { providers: { "nw-house-style": { "tone/voice": "loud" } } } })), "E_WORKSPACE_SCHEMA");
  assert.deepEqual([nl.details.layer, nl.details.at, nl.details.allowed], ["spawn", "--provider nw-house-style", ["oats.json#/settings/tone~1voice/default"]]);
  assert.match(nl.message, /— its manifest default .*\. Remove it from --provider nw-house-style$/);
});

test("a setting marked both hostOnly and committedOnly is a manifest fault: E_CAPABILITY_MISSING for a member capability, E_PACKAGE_MANIFEST for a package one, why settings-flag-conflict", async () => {
  const both = { ...TASKS, settings: { team: { hostOnly: true, committedOnly: true, description: "contradictory" } } };
  const d = tasksDiscovery({ tasks: both });
  await rejectsCode(resolveSoul(d, findSoul(d, "planner"), opts()), "E_CAPABILITY_MISSING", (e) => {
    assert.deepEqual(e.details, { capability: "nw-tasks", key: "team", why: "settings-flag-conflict" });
    assert.match(e.message, /both hostOnly and committedOnly/);
  });
  // The package path: nw-deploy (package nw.tools) carries the same contradiction.
  const repos = remoteRepos();
  repos[K.tools][C.toolsPkg]["oats-package/capabilities/nw-deploy/oats.json"] = { ...M.deploy, settings: { target: { hostOnly: true, committedOnly: true } } };
  const r = discovery();
  await rejectsCode(resolveSoul(r, findSoul(r, "release-manager"), opts({ remote: fakeRemote(repos) })), "E_PACKAGE_MANIFEST", (e) => {
    assert.deepEqual([e.details.capability, e.details.key, e.details.why], ["nw-deploy", "target", "settings-flag-conflict"]);
  });
});

/* ───────────────────────── resolveCapabilityChoice ────────────────────── */

/** One capability choice, as the startup resolver looks it up: each case runs the exported lookup and resolveSoul
 *  over a soul that names only that choice. Both give the same facts, or the same error (code, message, details). */
const packageSoul = (definition) => ({ name: definition.name, path: `oats-package/souls/${definition.name}`, repoKey: K.tools, commit: C.toolsPkg, private: false, definition, package: "nw.tools", version: "0.4.0", qualifiedName: `nw.tools/${definition.name}` });
function choiceCase(name, choice, { soul: makeSoul = null, edit = null, extra = {} } = {}) {
  const definition = soulDef("chooser", { capabilities: { [name]: choice } });
  const d = discovery({ souls: makeSoul ? {} : { chooser: definition } });
  let soul;
  if (makeSoul) { soul = makeSoul(definition); d.packageSouls = [soul]; } else soul = findSoul(d, "chooser");
  if (edit) edit(d);
  return { d, soul, name, from: choice.from, o: opts(extra) };
}
const outcome = (promise) => promise.then((value) => ({ value }), (error) => ({ error: { code: error.code, message: error.message, details: error.details } }));
async function sameAsStartup(c, check) {
  const { resolveCapabilityChoice } = resolveLib;
  const looked = await outcome(resolveCapabilityChoice(c.d, c.soul, { name: c.name, from: c.from, via: "soul" }, { lock: c.o.lock, catalog: c.o.catalog, remote: c.o.remote }));
  const started = await outcome(resolveSoul(c.d, c.soul, c.o));
  if (started.error) assert.deepEqual(looked.error, started.error);
  else {
    assert.equal(looked.error, undefined, looked.error?.message);
    assert.deepEqual(looked.value, started.value.modules.find((m) => m.name === c.name).from);
  }
  if (check) check(looked);
}

test("resolveCapabilityChoice: a member capability (from: here, from: <repo>) gives startup's member facts", async () => {
  await sameAsStartup(choiceCase("nw-release-tooling", { from: "here" }), (r) => assert.deepEqual(r.value, { kind: "member", repoKey: K.agents, commit: C.agents }));
  await sameAsStartup(choiceCase("nw-warehouse-access", { from: K.data }), (r) => assert.deepEqual(r.value, { kind: "member", repoKey: K.data, commit: C.data }));
});

test("resolveCapabilityChoice: a package capability (from: package, and from: here in a package soul) gives startup's package facts", async () => {
  await sameAsStartup(choiceCase("nw-lint", { from: "package" }), (r) => assert.deepEqual(r.value, { kind: "package", package: "nw.tools", version: "0.4.0", commit: C.toolsPkg, integrity: DIGEST("3"), repoKey: K.tools }));
  await sameAsStartup(choiceCase("nw-deploy", { from: "here" }, { soul: packageSoul }), (r) => assert.equal(r.value.package, "nw.tools"));
});

test("resolveCapabilityChoice: each member refusal is startup's own (code, message, details)", async () => {
  await sameAsStartup(choiceCase("x", { from: K.stranger }), (r) => assert.equal(r.error.details.reason, "not-listed"));
  await sameAsStartup(choiceCase("x", { from: K.billing }), (r) => assert.equal(r.error.details.reason, "no-backlink"));
  await sameAsStartup(choiceCase("nw-absent", { from: "here" }), (r) => assert.equal(r.error.code, "E_CAPABILITY_MISSING"));
  await sameAsStartup(choiceCase("nw-lint", { from: K.agents }), (r) => assert.match(r.error.details.hint, /from: package/));
  await sameAsStartup(choiceCase("nw-broken", { from: "here" }, { edit: (d) => d.problems.push({ code: "E_WORKSPACE_SCHEMA", repoKey: K.agents, path: "capabilities/nw-broken/oats.json#/hooks", message: "bad hook" }) }),
    (r) => assert.equal(r.error.details.reason, "manifest-contract"));
  await sameAsStartup(choiceCase("nw-warehouse-access", { from: K.data }, { edit: (d) => { d.members[2].capabilities[0] = { ...d.members[2].capabilities[0], private: true }; } }),
    (r) => assert.equal(r.error.code, "E_CAPABILITY_PRIVATE"));
});

test("resolveCapabilityChoice: each package refusal is startup's own (code, message, details)", async () => {
  await sameAsStartup(choiceCase("nw-lint", { from: "package" }, { extra: { lock: null } }), (r) => assert.equal(r.error.details.reason, "no-lock"));
  await sameAsStartup(choiceCase("nw-unknown", { from: "package" }), (r) => assert.equal(r.error.code, "E_PACKAGE_MISSING"));
  await sameAsStartup(choiceCase("nw-lint", { from: "package" }, { edit: (d) => { delete d.workspace.packages["nw.tools"]; } }), (r) => assert.equal(r.error.details.reason, "undeclared"));
  await sameAsStartup(choiceCase("nw-lint", { from: "package" }, { extra: { lock: lockV3({ packages: { "nw.tools": { ...lockV3().packages["nw.tools"], capabilities: ["nw-lint"] } } }) } }), (r) => assert.equal(r.error.code, "E_PACKAGE_INTEGRITY"));
  await sameAsStartup(choiceCase("nw-absent", { from: "here" }, { soul: packageSoul }), (r) => assert.equal(r.error.code, "E_CAPABILITY_MISSING"));
  await sameAsStartup(choiceCase("nw-deploy", { from: "here" }, { soul: packageSoul, extra: { lock: (() => { const l = lockV3(); delete l.packages["nw.tools"]; return l; })() } }), (r) => assert.equal(r.error.details.reason, "no-lock"));
});

test("resolveSoul takes a kept package module's repo key only after a slot none has dropped a default: a skipped default never reaches it, a kept one does", async () => {
  // A remote that refuses the oats.okf package's repo ref: only taking the module's repo key asks it.
  const refusing = () => { const remote = fakeRemote(remoteRepos()); return { ...remote, parseRepoRef: (ref) => { if (ref === R.okf) throw detailed("E_REPO_REF", `refused ${ref}`, { ref }); return parseRepoRef(ref); } }; };
  // oats.okf (layer knowledge) comes through defaults.capabilities, not the knowledge slot: composition keeps it,
  // and only the lookup's layer tells resolveSoul to drop it for a soul that says knowledge: none.
  const workspace = () => { const w = workspaceFile(); w.defaults = { ...w.defaults, capabilities: { ...w.defaults.capabilities, "oats.okf": { from: "package" } } }; delete w.defaults.knowledge; return w; };
  const skipped = discovery({ workspace: workspace(), souls: { quiet: soulDef("quiet", { knowledge: "none" }) } });
  const r = await resolveSoul(skipped, findSoul(skipped, "quiet"), opts({ remote: refusing() }));
  assert.deepEqual(r.turnedOff.filter((t) => t.name === "oats.okf").map((t) => t.reason), ["slot-none"]);
  assert.equal(r.modules.some((m) => m.name === "oats.okf"), false);
  const kept = discovery({ workspace: workspace(), souls: { reader: soulDef("reader") } });
  await rejectsCode(resolveSoul(kept, findSoul(kept, "reader"), opts({ remote: refusing() })), "E_REPO_REF");
});

/* ───────────────────────── requiresLayers (design record 2026-12-07, section 2) ───────────── */

test("requiresLayers: a workspace default whose layer is empty is left out with threads-default-omitted (and what it filled empties too); a filled slot composes it; a soul that names it with the slot empty resolves with it, and composing it refuses", async () => {
  const floor = REQUIRES_LAYERS_SINCE;
  const needs = (capability, layers, extra = {}) => manifest(capability, { compatibility: { oats: `>=${floor}` }, requiresLayers: layers, ...extra });
  const threads = needs("nw-threads", ["messaging"], { inject: "injects/threads.md" });
  const tasker = needs("nw-tasker", ["messaging"], { layer: "tasks" });      // fills tasks, needs messaging
  const planner = needs("nw-planner", ["tasks"]);                            // needs what nw-tasker fills
  const repos = remoteRepos();
  Object.assign(repos[K.agents][C.agents], {
    "capabilities/nw-threads/oats.json": threads, "capabilities/nw-threads/injects/threads.md": "## Threads\n",
    "capabilities/nw-tasker/oats.json": tasker, "capabilities/nw-planner/oats.json": planner,
  });
  const ws = workspaceFile({ defaults: { capabilities: { "oats.core": { from: "package" }, "nw-threads": { from: K.agents }, "nw-tasker": { from: K.agents }, "nw-planner": { from: K.agents } }, knowledge: "none", messaging: "none", tasks: "none" } });
  const mytasks = manifest("nw-mytasks", { layer: "tasks" });                // the soul's own tasks provider
  repos[K.agents][C.agents]["capabilities/nw-mytasks/oats.json"] = mytasks;
  const d = discovery({ workspace: ws, agentsCaps: [threads, tasker, planner, mytasks, M.chat].map((m) => capEntry(K.agents, C.agents, m)), souls: {
    plain: soulDef("plain"),
    ownTasks: soulDef("own-tasks", { capabilities: { "nw-mytasks": { from: K.agents } } }),
    talkative: soulDef("talkative", { capabilities: { "nw-chat": { from: K.agents } } }),
    named: soulDef("named", { capabilities: { "nw-threads": { from: K.agents } } }),
    declines: soulDef("declines", { capabilities: { "nw-threads": "off", "nw-tasker": "off", "nw-planner": "off" } }),
  } });
  const o = (extra = {}) => opts({ remote: fakeRemote(repos), kernel: floor, ...extra });

  // No messaging: every default that needs it is left out, and nw-planner with them, since the tasks slot nw-tasker filled is empty again.
  const plain = await resolveSoul(d, findSoul(d, "plain"), o());
  assert.deepEqual(plain.modules.map((m) => m.name), ["oats.core"]);
  assert.deepEqual(plain.slots, { knowledge: null, messaging: null, tasks: null });
  assert.deepEqual(plain.injects.map((i) => i.module), ["oats.core"], "a default left out leaves no inject behind");
  assert.ok(!("nw-threads" in plain.payloads));
  assert.deepEqual(plain.warnings.map((w) => [w.code, w.capability, w.layer, w.message]), [
    ["threads-default-omitted", "nw-tasker", "messaging", "plain has no messaging capability, so the workspace default nw-tasker is left out"],
    ["threads-default-omitted", "nw-threads", "messaging", "plain has no messaging capability, so the workspace default nw-threads is left out"],
    ["threads-default-omitted", "nw-planner", "tasks", "plain has no tasks capability, so the workspace default nw-planner is left out"],
  ]);
  // A default left out never meets the soul's own capability of its layer: own-tasks keeps its tasks provider
  // (no E_SLOT_CONFLICT with nw-tasker, which is left out), and that tasks slot keeps nw-planner.
  const ownTasks = await resolveSoul(d, findSoul(d, "own-tasks"), o());
  assert.deepEqual(ownTasks.modules.map((m) => m.name), ["nw-mytasks", "nw-planner", "oats.core"]);
  assert.deepEqual(ownTasks.slots, { knowledge: null, messaging: null, tasks: "nw-mytasks" });
  assert.deepEqual(ownTasks.warnings.map((w) => [w.code, w.capability]), [["threads-default-omitted", "nw-tasker"], ["threads-default-omitted", "nw-threads"]]);
  // A filled slot satisfies it, whoever filled it (here the soul's own messaging).
  const talkative = await resolveSoul(d, findSoul(d, "talkative"), o());
  assert.deepEqual(talkative.modules.map((m) => m.name), ["nw-chat", "nw-planner", "nw-tasker", "nw-threads", "oats.core"]);
  assert.deepEqual(talkative.slots, { knowledge: null, messaging: "nw-chat", tasks: "nw-tasker" });
  assert.deepEqual(talkative.warnings, []);
  // An explicit choice is diagnosed, never dropped: resolving the soul keeps it (an existing home of the soul
  // resolves, and starts, with it), and composing the soul refuses it.
  const named = await resolveSoul(d, findSoul(d, "named"), o());
  assert.ok(named.modules.some((m) => m.name === "nw-threads"), "kept");
  assert.deepEqual(named.warnings.filter((w) => w.capability === "nw-threads"), [], "not left out");
  await rejectsCode(composes(d, "named", o()), "E_CAPABILITY_LAYER_MISSING", (e) => {
    assert.equal(e.message, "nw-threads needs a messaging capability, and named has messaging: none. Fill the messaging slot, or turn nw-threads off for named.");
    assert.deepEqual(e.details, { capability: "nw-threads", layer: "messaging", soul: "named" });
  });
  // A soul that turns them off has nothing to check.
  assert.deepEqual((await resolveSoul(d, findSoul(d, "declines"), o())).warnings, []);
  // The layer rule comes before each capability's own range: a default left out is never judged by it, nor is
  // one the soul names with its layer empty (composing refuses that one, naming the layer); a composed one
  // still is (a kernel older than the floor refuses it).
  assert.deepEqual((await resolveSoul(d, findSoul(d, "plain"), o({ kernel: "0.70.8" }))).modules.map((m) => m.name), ["oats.core"]);
  await rejectsCode(composes(d, "named", o({ kernel: "0.70.8" })), "E_CAPABILITY_LAYER_MISSING");
  await rejectsCode(resolveSoul(d, findSoul(d, "talkative"), o({ kernel: "0.70.8" })), "E_CAPABILITY_INCOMPATIBLE");
});

test("the work briefing: one carrier resolves (no warning); none warns no-work-briefing; two, or oats.core without one, resolve and are refused by composing the soul (E_WORK_BRIEFING_CONFLICT, E_CORE_BRIEFING_MISSING)", async () => {
  const d0 = discovery();
  assert.deepEqual((await resolveSoul(d0, findSoul(d0, "release-manager"), opts())).warnings, [], "the framework's oats.core carries it");
  const d = discovery({ souls: { bare: soulDef("bare", { capabilities: { "oats.core": "off" } }) } });
  assert.deepEqual((await resolveSoul(d, findSoul(d, "bare"), opts())).warnings, [{ code: "no-work-briefing", message: "bare composes no instance-boundary or work-mode briefing" }]);
  // A member capability of its own that carries one too.
  const own = manifest("nw-briefing", { workBriefing: M.core.workBriefing });
  const repos = remoteRepos(); repos[K.agents][C.agents]["capabilities/nw-briefing/oats.json"] = own;
  const d2 = discovery({ agentsCaps: [capEntry(K.agents, C.agents, own), capEntry(K.agents, C.agents, M.houseStyle)], souls: {
    both: soulDef("both", { capabilities: { "nw-briefing": { from: K.agents } } }),
    own: soulDef("own", { capabilities: { "oats.core": "off", "nw-briefing": { from: K.agents } } }),
  } });
  assert.deepEqual((await resolveSoul(d2, findSoul(d2, "both"), opts({ remote: fakeRemote(repos) }))).warnings, [], "resolves, with no warning");
  await rejectsCode(composes(d2, "both", opts({ remote: fakeRemote(repos) })), "E_WORK_BRIEFING_CONFLICT", (e) => {
    assert.equal(e.message, "nw-briefing and oats.core both carry the work briefing; a soul composes one. Turn one off in both's soul.yaml.");
  });
  assert.deepEqual((await resolveSoul(d2, findSoul(d2, "own"), opts({ remote: fakeRemote(repos) }))).warnings, []);
  // The framework pinned at a release whose oats.core carries none (a kernel upgraded before its framework pin).
  const old = remoteRepos(); const { workBriefing, ...oldCore } = M.core; void workBriefing;
  old[K.framework][C.framework]["oats-package/capabilities/oats-core/oats.json"] = oldCore;
  assert.deepEqual((await resolveSoul(d0, findSoul(d0, "release-manager"), opts({ remote: fakeRemote(old), kernel: "9.9.9" }))).warnings, [], "resolves, with no warning: composing it refuses");
  await rejectsCode(composes(d0, "release-manager", opts({ remote: fakeRemote(old), kernel: "9.9.9" })), "E_CORE_BRIEFING_MISSING", (e) => {
    assert.match(e.message, /^oats\.core 1\.1\.3 \(oats\.framework 1\.1\.3\) carries no work briefing, and OATS 9\.9\.9 no longer composes one itself\. Pin oats\.framework \d+\.\d+\.\d+ or later in oats-workspace\.yaml and run oats sync; or turn oats\.core off for the souls that should run without one\.$/);
  });
});
