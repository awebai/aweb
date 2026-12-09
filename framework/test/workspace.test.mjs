// lib/workspace.mjs — declarations, membership, discovery (module contract §2).
// Runs against an in-memory fake remote (contract §1 API, REAL parseRepoRef) — no git, no network —
// plus one integration pass over the Northwind fixture with the real lib/remote.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import YAML from "yaml";
import { oatsError } from "../lib/errors.mjs";
import { parseRepoRef } from "../lib/remote.mjs";
import {
  confirmMembership, discoverRepo, discoverWorkspace, loadLocal, observeWorkspace, standaloneRepo,
  validateLocal, validateMembership, validateSoul, validateWorkspace,
} from "../lib/workspace.mjs";

/* ───────────────────────────── fake remote (contract §1) ──────────────── */

const OID = (seed) => seed.repeat(40).slice(0, 40);
const detailed = (code, message, details) => { const e = oatsError(code, message, details); e.details = details; return e; };

/**
 * repos: { <key>: { commit, files: { <path>: string|object }, unreadable?: true } }
 * Object file values are YAML-encoded (or JSON for *.json).
 */
function fakeRemote(repos) {
  const calls = [];
  const repoOf = (ref) => {
    const parsed = parseRepoRef(ref);
    const repo = repos[parsed.key];
    if (!repo) throw detailed("E_REMOTE_UNREADABLE", `cannot read ${parsed.url}`, { url: parsed.url, reason: "not-found" });
    if (repo.unreadable) throw detailed("E_REMOTE_UNREADABLE", `cannot read ${parsed.url}`, { url: parsed.url, reason: "auth" });
    return { parsed, repo };
  };
  const encode = (path, value) => {
    if (typeof value === "string" || Buffer.isBuffer(value)) return Buffer.from(value);
    return Buffer.from(path.endsWith(".json") ? JSON.stringify(value, null, 2) + "\n" : YAML.stringify(value, { lineWidth: 0 }));
  };
  return {
    calls,
    parseRepoRef,
    async observeRemote(ref, { at } = {}) {
      calls.push(["observeRemote", ref, at]);
      const { parsed, repo } = repoOf(ref);
      const commit = at && /^[0-9a-f]{40}$/.test(at) ? at : repo.commit;
      return { key: parsed.key, url: parsed.url, commit, ref: at ? null : "refs/heads/main", observedAt: "2026-09-23T10:00:00.000Z" };
    },
    async readRemoteFile(ref, commit, path) {
      calls.push(["readRemoteFile", ref, commit, path]);
      const { repo } = repoOf(ref);
      if (repo.faults?.read?.[path]) throw repo.faults.read[path];
      const tree = repo.history?.[commit] ?? (commit === repo.commit ? repo.files : null);
      if (!tree) throw detailed("E_REMOTE_UNREADABLE", `unknown commit ${commit}`, { url: ref, reason: "not-found" });
      if (!Object.hasOwn(tree, path)) throw detailed("E_REMOTE_PATH_MISSING", `${path} is not in ${ref}@${commit}`, { path });
      const bytes = encode(path, tree[path]);
      return { bytes, size: bytes.length };
    },
    async listRemoteTree(ref, commit, dir, { depth = 2 } = {}) {
      calls.push(["listRemoteTree", ref, commit, dir]);
      const { repo } = repoOf(ref);
      if (repo.faults?.list?.[dir]) throw repo.faults.list[dir];
      const tree = repo.history?.[commit] ?? (commit === repo.commit ? repo.files : {});
      const out = [];
      const seenDirs = new Set();
      for (const path of Object.keys(tree)) {
        if (!path.startsWith(`${dir}/`)) continue;
        const rel = path.slice(dir.length + 1);
        const parts = rel.split("/");
        if (parts.length <= depth) out.push({ path: rel, type: "blob", size: encode(path, tree[path]).length });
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

const WS = "git:github.com/northwind/agents";
const R = {
  agents: "git:github.com/northwind/agents",
  platform: "git:github.com/northwind/platform",
  data: "git:github.com/northwind/data",
  billing: "git:github.com/northwind/billing",   // listed, no backlink
  vault: "git:github.com/northwind/vault",       // listed, unreadable
  fork: "git:github.com/northwind/fork",         // listed, backlinks elsewhere
  knowledge: "git:github.com/northwind/knowledge",
  experts: "git:github.com/oss-collective/experts",
  stranger: "git:github.com/acme/stranger",      // not listed
};
const K = Object.fromEntries(Object.entries(R).map(([n, ref]) => [n, parseRepoRef(ref).key]));
const C = { agents: OID("a"), platform: OID("b"), data: OID("c"), billing: OID("d"), vault: OID("e"), fork: OID("f"), experts: OID("9"), stranger: OID("5") };

const soul = (name, extra = {}) => ({ schemaVersion: 2, name, description: `${name} soul`, work: "directory", capabilities: {}, ...extra });
const manifest = (capability, extra = {}) => ({ capability, version: "0.0.0-workspace", description: `${capability} capability`, compatibility: { oats: ">=0.24.0" }, ...extra });

function workspaceFile(overrides = {}) {
  return {
    schemaVersion: 2,
    name: "northwind",
    members: [R.agents, R.platform, R.data, R.billing, R.vault, R.fork],
    packages: { "oats.framework": "v1.1.3", "oats.okf": "v2.1.3" },
    teams: {
      global: { description: "Org-wide" },
      engineering: { description: "Platform + data" },
      marketing: { description: "Campaigns" },
    },
    defaults: {
      capabilities: { "oats.core": { from: "package" }, "nw-house-style": { from: K.agents } },
      knowledge: { "oats.okf": { from: "package" } },
      messaging: "none",
      tasks: "none",
    },
    stores: { org: R.knowledge },
    messaging: { private: "per-human", channels: ["northwind-eng"] },
    external: [{ source: `${R.experts}@${C.experts}`, soul: "souls/security-reviewer" }],
    ...overrides,
  };
}

function northwind({ workspace = workspaceFile(), mutate = () => {} } = {}) {
  const repos = {
    [K.agents]: {
      commit: C.agents,
      files: {
        "oats-workspace.yaml": workspace,
        "oats-membership.yaml": { schemaVersion: 2, workspace: WS },
        "souls/release-manager/soul.yaml": soul("release-manager", { work: "worktree", capabilities: { "nw-release-tooling": { from: "here" } }, knowledge: { owns: "release-manager" } }),
        "souls/release-manager/AGENTS.md": "# release-manager\n",
        "souls/support-triager/soul.yaml": soul("support-triager", { capabilities: { "nw-house-style": "off" }, knowledge: "none" }),
        "capabilities/nw-release-tooling/oats.json": manifest("nw-release-tooling", { commands: { cut: "bin/nw-release.mjs cut" } }),
        "capabilities/nw-release-tooling/bin/nw-release.mjs": "#!/usr/bin/env node\n",
        "capabilities/nw-house-style/oats.json": manifest("nw-house-style", { inject: "injects/house-style.md" }),
        "capabilities/nw-house-style/injects/house-style.md": "## House style\n",
      },
    },
    [K.platform]: {
      commit: C.platform,
      files: {
        "src/index.mjs": "export {};\n",
        "oats-membership.yaml": { schemaVersion: 2, workspace: WS },
        "souls/platform-engineer/soul.yaml": soul("platform-engineer", { work: "worktree" }),
        "souls/platform-reviewer/soul.yaml": soul("platform-reviewer", { work: "checkout", private: true }),
        "souls/README.md": "not a soul\n",
        "capabilities/nw-experimental-linter/oats.json": manifest("nw-experimental-linter", { private: true }),
      },
    },
    [K.data]: {
      commit: C.data,
      files: {
        "oats-membership.yaml": { schemaVersion: 2, workspace: `https://github.com/northwind/agents.git` }, // same key, other spelling
        "souls/data-analyst/soul.yaml": soul("data-analyst", { capabilities: { "nw-warehouse-access": { from: "here" }, "nw-house-style": { from: K.agents }, "oats.core": { from: "package" } } }),
        "souls/growth-hacker/soul.yaml": soul("growth-hacker", { team: "growth" }),            // the removed `team:` key (0.30)
        "souls/broken/soul.yaml": { schemaVersion: 2, name: "Broken Name", work: "nowhere" },  // schema problems
        "souls/legacy/soul.yaml": { schemaVersion: 1, name: "legacy" },                        // v1 file at a v2 path
        "capabilities/nw-warehouse-access/oats.json": manifest("nw-warehouse-access", { commands: { query: "bin/nw-wh.mjs query" } }),
        "capabilities/nw-secret/oats.json": manifest("nw-secret", { team: "ops" }),            // a manifest `team` is ignored since 0.30
        "capabilities/nw-garbage/oats.json": "{ not json",
      },
    },
    [K.billing]: { commit: C.billing, files: { "souls/biller/soul.yaml": soul("biller") } },   // no oats-membership.yaml
    [K.vault]: { commit: C.vault, unreadable: true, files: {} },
    [K.fork]: { commit: C.fork, files: { "oats-membership.yaml": { schemaVersion: 2, workspace: "git:github.com/someone-else/agents" } } },
    [K.stranger]: { commit: C.stranger, files: { "oats-membership.yaml": { schemaVersion: 2, workspace: WS }, "souls/intruder/soul.yaml": soul("intruder") } },
    [K.experts]: {
      commit: OID("8"), // default branch moved past the pin
      files: { "souls/security-reviewer/soul.yaml": soul("security-reviewer", { description: "NEWER — must not be read" }) },
      history: { [C.experts]: { "souls/security-reviewer/soul.yaml": soul("security-reviewer", { work: "worktree", compatibility: { "oats.okf": ">=2.1" } }) } },
    },
  };
  mutate(repos);
  return fakeRemote(repos);
}

/* ───────────────────────────── schema tests ───────────────────────────── */

test("workspace schema accepts the Northwind file", () => {
  const remote = northwind();
  assert.deepEqual(validateWorkspace(workspaceFile(), { remote }), []);
});

test("workspace schema refusals each name the offending path", () => {
  const remote = northwind();
  const refuse = (overrides, path, re) => {
    const problems = validateWorkspace(workspaceFile(overrides), { remote });
    assert.ok(problems.length, `expected refusal for ${JSON.stringify(overrides)}`);
    const hit = problems.find((p) => p.path === path);
    assert.ok(hit, `expected a problem at ${path}, got ${JSON.stringify(problems)}`);
    if (re) assert.match(hit.message, re);
  };
  refuse({ members: [R.agents, `${R.platform}@main`] }, "/members/1", /does not match/);
  refuse({ members: [R.agents, "git:github.com/northwind/platform@" + OID("1")] }, "/members/1");
  refuse({ bogus: 1 }, "/bogus", /unknown property/);
  refuse({ name: "North Wind" }, "/name", /does not match/);
  refuse({ name: "Northwind" }, "/name");
  refuse({ schemaVersion: 1 }, "/schemaVersion", /expected 2/);
  refuse({ stores: { org: "/Users/ana/knowledge" } }, "/stores/org", /absolute paths are refused/);
  // (L2, 0.25.1: the messaging payload is opaque to the kernel — no absolute-path scan there; see the lane-4 block at the end)
  refuse({ external: [{ source: `${R.experts}@9c4e1f2a`, soul: "souls/x" }] }, "/external/0/source", /does not match/);
  refuse({ external: [{ source: R.experts, soul: "souls/x" }] }, "/external/0/source");
  refuse({ external: [{ source: `${R.experts}@${C.experts}`, soul: "../escape" }] }, "/external/0/soul");
  refuse({ external: [{ source: `${R.experts}@${C.experts}`, soul: "souls/x", team: "engineering" }] }, "/external/0/team", /a soul's teams are decided by souls: in oats-workspace\.yaml \(team model 3, OATS 0\.38\.0\)/);
  refuse({ defaults: { knowledge: { a: { from: "package" }, b: { from: "package" } } } }, "/defaults/knowledge", /at most 1/);
  refuse({ defaults: { knowledge: { a: "off" } } }, "/defaults/knowledge/a");
  refuse({ defaults: { capabilities: { x: { from: "package", version: "1" } } } }, "/defaults/capabilities/x/version", /unknown property/);
  refuse({ defaults: { capabilities: { x: { from: "/abs/path" } } } }, "/defaults/capabilities/x/from");
  refuse({ defaults: { capabilities: { x: "maybe" } } }, "/defaults/capabilities/x");
  // 0.30 (team model v2): the team keys the committed file lost are refused, naming the replacement.
  refuse({ defaults: { byTeam: { engineering: { capabilities: {} } } } }, "/defaults/byTeam", /defaults\.byTeam was removed in 0\.30: capabilities compose from defaults\.capabilities and the soul only/);
  refuse({ messaging: { byTeam: { engineering: { team: "x" } } } }, "/messaging/byTeam", /messaging\.byTeam was removed in 0\.30: a team's provider id is teams\.<label>\.team/);
  refuse({ messaging: { byTeam: [] } }, "/messaging/byTeam", /removed in 0\.30/);
  refuse({ teams: { engineering: { team: "" } } }, "/teams/engineering/team");
  refuse({ teams: { engineering: { id: "x" } } }, "/teams/engineering/id", /unknown property/);
  refuse({ teams: { "Eng Team": {} } }, "/teams/Eng Team", /invalid key/);
  // A shared team, with its provider id or declared without one yet.
  assert.deepEqual(validateWorkspace(workspaceFile({ teams: { engineering: { team: "engineering:northwind.aweb.ai", description: "d" }, later: {} } }), { remote }), []);
  refuse({ members: [R.agents, "nonsense:not-a-ref"] }, "/members/1", /not a repo ref/);
  refuse({ members: [R.agents, "https://github.com/northwind/agents.git"] }, "/members/1", /duplicates member 0/);
  refuse({ packages: { "oats.okf": "" } }, "/packages/oats.okf");
});

test("#1719: a top-level tasks: payload is an opaque object; a non-object and byTeam in it are refused", () => {
  const remote = northwind();
  assert.deepEqual(validateWorkspace(workspaceFile({ tasks: { team: "engineering", nested: { any: ["thing"] } } }), { remote }), []);
  for (const bad of ["engineering", ["a"], 1, null]) {
    const hit = validateWorkspace(workspaceFile({ tasks: bad }), { remote }).find((p) => p.path === "/tasks");
    assert.ok(hit, `tasks: ${JSON.stringify(bad)} is refused at /tasks`);
  }
  assert.deepEqual(validateWorkspace(workspaceFile({ tasks: { byTeam: {} } }), { remote }).map((p) => [p.path, p.reason]), [["/tasks/byTeam", "removed-key"]]);
});

test("amendment 1 (#1719): an unknown ROOT key says the workspace may be newer than the kernel; a nested one, and a removed key, keep their own message", async () => {
  const remote = northwind();
  const { KERNEL_VERSION } = await import("../lib/resolve.mjs");
  const [root] = validateWorkspace(workspaceFile({ knowledge: { a: 1 } }), { remote });
  assert.deepEqual(root, { path: "/knowledge", reason: "unknown-root-key", message: `unknown property "knowledge" — if this is not a typo, the workspace uses a feature newer than this kernel (OATS ${KERNEL_VERSION}): upgrade OATS` });
  const nested = validateWorkspace(workspaceFile({ teams: { engineering: { id: "x" } } }), { remote }).find((p) => p.path === "/teams/engineering/id");
  assert.deepEqual(nested, { path: "/teams/engineering/id", message: 'unknown property "id"' });
  const removed = validateWorkspace(workspaceFile({ defaults: { ...workspaceFile().defaults, byTeam: {} } }), { remote }).find((p) => p.path === "/defaults/byTeam");
  assert.equal(removed.reason, "removed-key"); assert.doesNotMatch(removed.message, /newer than this kernel/);
  // Read from a remote, the error lifts the single reason.
  await assert.rejects(observeWorkspace(WS, { remote: northwind({ workspace: workspaceFile({ frobnicate: true }) }) }), (e) => {
    assert.equal(e.code, "E_WORKSPACE_SCHEMA"); assert.equal(e.details.reason, "unknown-root-key");
    assert.match(e.message, /\/frobnicate: unknown property "frobnicate" — if this is not a typo, the workspace uses a feature newer than this kernel \(OATS [^)]+\): upgrade OATS/);
    return true;
  });
});

test("workspace schema hint names schemaVersion 2 when a v1 file sits at the v2 path", async () => {
  const remote = northwind({ workspace: { schemaVersion: 1, name: "northwind", members: [] } });
  await assert.rejects(observeWorkspace(WS, { remote }), (e) => {
    assert.equal(e.code, "E_WORKSPACE_SCHEMA");
    assert.match(e.message, /schemaVersion 2 only; found 1/);
    assert.equal(e.details.path, "oats-workspace.yaml");
    assert.equal(e.provenance, e.details);
    assert.ok(e.details.problems.some((p) => p.path === "/schemaVersion"));
    return true;
  });
});

test("membership, soul and local schemas", () => {
  assert.deepEqual(validateMembership({ schemaVersion: 2, workspace: WS }), []);
  // 0.30 removed a soul's or membership's `team`; the removed key names where a soul's teams live now (souls: in the workspace).
  assert.deepEqual(validateMembership({ schemaVersion: 2, workspace: WS, team: "global" }), [{ path: "/team", reason: "removed-key", message: "a soul's teams are decided by souls: in oats-workspace.yaml (team model 3, OATS 0.38.0)" }]);
  assert.deepEqual(validateSoul(soul("s", { team: ["a", "b"] })), [{ path: "/team", reason: "removed-key", message: "a soul's teams are decided by souls: in oats-workspace.yaml (team model 3, OATS 0.38.0)" }]);
  assert.equal(validateMembership({ schemaVersion: 2, workspace: WS, exports: {} })[0].path, "/exports");
  assert.equal(validateMembership({ schemaVersion: 2, workspace: `${WS}@main` })[0].path, "/workspace");
  assert.equal(validateMembership({ schemaVersion: 1, exports: {} }).length, 3);

  assert.deepEqual(validateSoul(soul("release-manager", { private: true, capabilities: { a: { from: "here" }, b: { from: "package" }, c: { from: K.data }, d: "off" }, knowledge: "none", messaging: { channels: ["x"] }, compatibility: { "oats.okf": ">=2.1" } })), []);
  const soulProblems = validateSoul({ schemaVersion: 2, name: "Bad", work: "nowhere", capabilities: { a: { from: "package", version: "1.0" }, b: { source: "git:x" } }, private: "yes", extra: 1 });
  const at = (p) => soulProblems.find((x) => x.path === p);
  assert.ok(at("/name"), JSON.stringify(soulProblems));
  assert.ok(at("/work"));
  assert.ok(at("/capabilities/a/version"));
  assert.match(at("/capabilities/b").message, /missing required property "from"/);
  assert.ok(at("/private"));
  assert.match(at("/extra").message, /unknown property/);

  assert.deepEqual(validateLocal({ schemaVersion: 2, workspace: WS, clones: { [K.platform]: "~/src/nw-platform" }, settings: { "oats.okf": { "state-dir": "/Users/ana/.oats/okf" } }, souls: { disabled: ["data-analyst"] } }), []);
  assert.equal(validateLocal({ schemaVersion: 2, workspace: WS, souls: { disabled: ["Data Analyst"] } })[0].path, "/souls/disabled/0");
  assert.equal(validateLocal({ schemaVersion: 2, workspace: WS, capabilities: {} })[0].path, "/capabilities");
  assert.equal(validateLocal({ schemaVersion: 2 })[0].message, 'missing required property "workspace"');
  // Team model 3: local teams and the local default (applied where the workspace allows them); a soul's
  // teams and default are the workspace's souls:, so souls.teams / souls.default are removed keys.
  assert.deepEqual(validateLocal({ schemaVersion: 2, workspace: WS, teams: { mine: { team: "mine:me.aweb.ai", description: "d" } }, defaultTeam: "mine" }), []);
  assert.equal(validateLocal({ schemaVersion: 2, workspace: WS, teams: { mine: {} } })[0].path, "/teams/mine");
  assert.deepEqual(validateLocal({ schemaVersion: 2, workspace: WS, souls: { teams: { "**": ["x"] }, default: { dev: "x" } } }).map((p) => [p.path, p.reason]),
    [["/souls/teams", "removed-key"], ["/souls/default", "removed-key"]]);
});

/* ───────────────────────────── observe + confirm ──────────────────────── */

test("observeWorkspace returns the parsed, validated file with its commit", async () => {
  const remote = northwind();
  const obs = await observeWorkspace(WS, { remote });
  assert.equal(obs.key, K.agents);
  assert.equal(obs.commit, C.agents);
  assert.equal(obs.workspace.name, "northwind");
  assert.equal(obs.observedAt, "2026-09-23T10:00:00.000Z");
  assert.ok(remote.calls.some(([fn, , at]) => fn === "observeRemote" && at === undefined));
});

test("observeWorkspace with `at` reads at that commit and E_REMOTE_UNREADABLE propagates", async () => {
  const remote = northwind();
  const obs = await observeWorkspace(WS, { at: C.agents, remote });
  assert.equal(obs.commit, C.agents);
  await assert.rejects(observeWorkspace(R.vault, { remote }), (e) => e.code === "E_REMOTE_UNREADABLE" && e.details.reason === "auth");
  // a member handed in as the workspace: not a workspace host → E_WORKSPACE_SCHEMA (contract), never a leaked E_REMOTE_PATH_MISSING
  await assert.rejects(observeWorkspace(R.platform, { remote }), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.cause === "E_REMOTE_PATH_MISSING" && /not a workspace host/.test(e.message));
});

test("confirmMembership: confirmed (same key across ref spellings) carries its commit (a soul's teams are the workspace's souls:)", async () => {
  const remote = northwind();
  const ws = await observeWorkspace(WS, { remote });
  const platform = await confirmMembership(ws, R.platform, { remote });
  assert.deepEqual(platform, { key: K.platform, commit: C.platform, confirmed: true });
  // data backlinks with the https spelling — parseRepoRef(...).key makes them equal
  const data = await confirmMembership(ws, "https://github.com/northwind/data", { remote });
  assert.equal(data.confirmed, true);
  assert.equal(data.key, K.data);
  // the host repo backlinks to itself like any other member
  const self = await confirmMembership(ws, R.agents, { remote });
  assert.equal(self.confirmed, true);
  assert.equal("team" in self, false);
});

test("confirmMembership: all four unconfirmed reasons, never a throw", async () => {
  const remote = northwind();
  const ws = await observeWorkspace(WS, { remote });
  const stranger = await confirmMembership(ws, R.stranger, { remote });
  assert.equal(stranger.confirmed, false);
  assert.equal(stranger.reason, "not-listed");
  assert.match(stranger.detail, /not in members/);
  assert.ok(!remote.calls.some(([fn, ref]) => fn === "observeRemote" && ref === R.stranger), "not-listed must not touch the remote");

  const billing = await confirmMembership(ws, R.billing, { remote });
  assert.equal(billing.reason, "no-backlink");
  assert.equal(billing.commit, C.billing);
  assert.match(billing.detail, /no oats-membership.yaml/);

  const fork = await confirmMembership(ws, R.fork, { remote });
  assert.equal(fork.reason, "backlink-elsewhere");
  assert.equal(fork.backlink, "github.com/someone-else/agents");
  assert.match(fork.detail, /someone-else\/agents, not github.com\/northwind\/agents/);

  const vault = await confirmMembership(ws, R.vault, { remote });
  assert.equal(vault.reason, "cannot-read");
  assert.equal(vault.url, "https://github.com/northwind/vault.git");
  assert.match(vault.detail, /cannot read .*vault.*\(auth\)/);
});

test("confirmMembership: an invalid backlink file is no-backlink with the schema problems in detail", async () => {
  const remote = northwind({ mutate: (repos) => { repos[K.platform].files["oats-membership.yaml"] = { schemaVersion: 1, workspace: { source: WS }, exports: {} }; } });
  const ws = await observeWorkspace(WS, { remote });
  const row = await confirmMembership(ws, R.platform, { remote });
  assert.equal(row.reason, "no-backlink");
  assert.ok(row.problems.some((p) => p.path === "/schemaVersion"));
  assert.ok(row.problems.some((p) => p.path === "/exports"));
});

test("confirmMembership throws only for a broken WORKSPACE file", async () => {
  const remote = northwind();
  const ws = await observeWorkspace(WS, { remote });
  const broken = { ...ws, workspace: { ...ws.workspace, members: [...ws.workspace.members, `${R.platform}@main`] } };
  await assert.rejects(confirmMembership(broken, R.platform, { remote }), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.problems.some((p) => p.path === "/members/6"));
});

/* ───────────────────────────── discovery ──────────────────────────────── */

test("discoverWorkspace: the whole picture — rows, souls, capabilities, private, external, problems", async () => {
  const remote = northwind();
  const d = await discoverWorkspace(WS, { remote });
  assert.equal(d.workspace.name, "northwind");
  assert.equal(d.key, K.agents);
  assert.equal(d.commit, C.agents);
  const rows = Object.fromEntries(d.members.map((m) => [m.key, m]));
  assert.deepEqual(Object.keys(rows), [K.agents, K.platform, K.data, K.billing, K.vault, K.fork]);

  // unconfirmed rows contribute nothing but the row
  assert.equal(rows[K.billing].confirmed, false); assert.equal(rows[K.billing].reason, "no-backlink"); assert.deepEqual(rows[K.billing].souls, []);
  assert.equal(rows[K.vault].reason, "cannot-read"); assert.equal(rows[K.vault].commit, null);
  assert.equal(rows[K.fork].reason, "backlink-elsewhere");

  // agents: rows, souls and capabilities carry no team (a soul's teams are the workspace's souls:)
  const agents = rows[K.agents];
  assert.equal(agents.confirmed, true); assert.equal("team" in agents || "labels" in agents, false);
  const rm = agents.souls.find((s) => s.name === "release-manager");
  assert.equal(rm.private, false); assert.equal(rm.path, "souls/release-manager");
  assert.equal(rm.repoKey, K.agents); assert.equal(rm.commit, C.agents); assert.equal(rm.definition.work, "worktree");
  assert.equal("team" in rm || "labels" in rm, false);
  const tooling = agents.capabilities.find((c) => c.name === "nw-release-tooling");
  assert.equal("team" in tooling, false); assert.equal(tooling.path, "capabilities/nw-release-tooling"); assert.equal(tooling.manifest.commands.cut, "bin/nw-release.mjs cut");

  // platform: a soul's `private: true` has no effect since 0.26.0 — the soul is listed like any other
  // (private: false) and ONE soul-private-ignored warning names it; a private CAPABILITY is listed
  // with private: true (repo-owned). README ignored.
  const platform = rows[K.platform];
  assert.deepEqual(platform.souls.map((s) => [s.name, s.private]).sort(), [["platform-engineer", false], ["platform-reviewer", false]]);
  assert.deepEqual(platform.capabilities.map((c) => [c.name, c.private]), [["nw-experimental-linter", true]]);
  const ignored = d.warnings.filter((w) => w.code === "soul-private-ignored");
  assert.deepEqual(ignored.map((w) => [w.soul, w.repoKey, w.path]), [["platform-reviewer", K.platform, `${K.platform}:souls/platform-reviewer/soul.yaml#/private`]]);
  assert.equal(ignored[0].message, "`private` has no effect on a soul since 0.26.0; remove it from souls/platform-reviewer/soul.yaml");
  assert.ok(!d.problems.some((p) => p.code === "soul-private-ignored"), "a warning, never a problem");

  // data: good items listed, bad items become problems without aborting the repo
  const data = rows[K.data];
  // growth-hacker still carries the removed `team:` (0.30): invalid, not listed.
  assert.deepEqual(data.souls.map((s) => s.name).sort(), ["data-analyst"]);
  // A capability manifest's `team` is ignored (it listed the capability under a label before 0.30).
  assert.deepEqual(data.capabilities.map((c) => c.name).sort(), ["nw-secret", "nw-warehouse-access"]);

  // external: read at the pinned OID only
  assert.equal(d.external.length, 1);
  const ext = d.external[0];
  assert.equal(ext.commit, C.experts); assert.equal(ext.key, K.experts);
  assert.equal(ext.soul.name, "security-reviewer"); assert.equal(ext.soul.definition.work, "worktree"); assert.equal("team" in ext.soul, false);
  assert.ok(!remote.calls.some(([fn, ref]) => fn === "observeRemote" && ref === R.experts), "external must not consult the default branch");
  assert.ok(remote.calls.some(([fn, ref, commit]) => fn === "readRemoteFile" && ref === R.experts && commit === C.experts));

  // problems: collected, not thrown
  const codes = d.problems.map((p) => [p.code, p.repoKey, p.path]);
  const moved = d.problems.find((p) => p.path === "souls/growth-hacker/soul.yaml#/team");
  assert.deepEqual([moved?.code, moved?.repoKey, moved?.message], ["E_WORKSPACE_SCHEMA", K.data, "a soul's teams are decided by souls: in oats-workspace.yaml (team model 3, OATS 0.38.0)"], JSON.stringify(codes));
  assert.ok(!codes.some(([c]) => c === "E_TEAM_UNKNOWN"), "discovery checks no team label any more");
  assert.ok(codes.some(([c, k, p]) => c === "E_WORKSPACE_SCHEMA" && k === K.data && p === "souls/broken/soul.yaml#/name"));
  assert.ok(codes.some(([c, k, p]) => c === "E_WORKSPACE_SCHEMA" && k === K.data && p === "souls/broken/soul.yaml#/work"));
  const legacy = d.problems.find((p) => p.path === "souls/legacy/soul.yaml#/schemaVersion");
  assert.match(legacy.message, /schemaVersion 2 only; found 1/);
  assert.ok(codes.some(([c, k, p]) => c === "E_WORKSPACE_SCHEMA" && k === K.data && p.startsWith("capabilities/nw-garbage/oats.json#")));
  assert.ok(!d.problems.some((p) => p.code === "E_MEMBERSHIP_UNCONFIRMED"), "unconfirmed members are rows, not problems");
  for (const p of d.problems) { assert.equal(typeof p.code, "string"); assert.equal(typeof p.path, "string"); assert.equal(typeof p.message, "string"); }
});

test("discoverWorkspace: an unreadable or missing external is a problem, not a throw", async () => {
  const remote = northwind({ workspace: workspaceFile({ external: [
    { source: `${R.experts}@${C.experts}`, soul: "souls/nobody" },
    { source: `${R.vault}@${C.vault}`, soul: "souls/x" },
  ] }) });
  const d = await discoverWorkspace(WS, { remote });
  assert.equal(d.external.length, 0);
  assert.ok(d.problems.some((p) => p.code === "E_REMOTE_PATH_MISSING" && p.path === "external/0:souls/nobody/soul.yaml"));
  assert.ok(d.problems.some((p) => p.code === "E_REMOTE_UNREADABLE" && p.path.startsWith("external/1:")));
});

test("discoverWorkspace: a membership still carrying the removed `team:` is an unconfirmed no-backlink row naming the move; a broken workspace file throws", async () => {
  const remote = northwind({ mutate: (repos) => { repos[K.platform].files["oats-membership.yaml"].team = "engineering"; } });
  const d = await discoverWorkspace(WS, { remote });
  const row = d.members.find((m) => m.key === K.platform);
  assert.deepEqual([row.confirmed, row.reason, row.souls], [false, "no-backlink", []]);
  assert.match(row.detail, /oats-membership\.yaml is invalid: \/team: a soul's teams are decided by souls: in oats-workspace\.yaml \(team model 3, OATS 0\.38\.0\)/);
  const bad = northwind({ workspace: workspaceFile({ members: [`${R.platform}@v1`] }) });
  await assert.rejects(discoverWorkspace(WS, { remote: bad }), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.problems[0].path === "/members/0");
});

/* ───────────────────────────── standalone ─────────────────────────────── */

test("standaloneRepo: from:here only; other froms become problems; workspace defaults absent", async () => {
  const remote = northwind({ mutate: (repos) => { repos[K.agents].unreadable = true; } });
  await assert.rejects(observeWorkspace(WS, { remote }), (e) => e.code === "E_REMOTE_UNREADABLE");
  const repo = await discoverRepo(R.data, { remote });
  assert.equal(repo.key, K.data); assert.equal(repo.commit, C.data); assert.equal(repo.membership.workspace, "https://github.com/northwind/agents.git");
  const s = standaloneRepo(R.data, C.data, repo, { remote });
  assert.equal(s.standalone, true); assert.equal(s.workspace, null); assert.deepEqual(s.external, []);
  assert.equal(s.members.length, 1);
  const row = s.members[0];
  assert.equal(row.key, K.data); assert.equal(row.confirmed, false); assert.equal(row.reason, "cannot-read"); assert.equal("team" in row, false);
  const analyst = row.souls.find((x) => x.name === "data-analyst");
  // decision 25: the soul's own `oats.core: {from: package}` is honoured standalone (it is the kernel's default anyway)
  assert.deepEqual(analyst.capabilities, { "oats.core": { from: "package" }, "nw-warehouse-access": { from: "here" } });
  assert.ok(row.capabilities.some((c) => c.name === "nw-warehouse-access"));
  const codes = s.problems.map((p) => [p.code, p.path]);
  assert.ok(codes.some(([c, p]) => c === "E_NOT_A_MEMBER" && p === "souls/data-analyst/soul.yaml#/capabilities/nw-house-style"), JSON.stringify(codes));
  assert.ok(!codes.some(([c, p]) => c === "E_PACKAGE_MISSING" && p === "souls/data-analyst/soul.yaml#/capabilities/oats.core"), "oats.core is never a missing package standalone");
  // any OTHER package capability is still unresolvable standalone (no version list without the workspace)
  const other = standaloneRepo(R.data, C.data, { ...repo, souls: [{ ...analyst, definition: { ...analyst.definition, capabilities: { "nw-lint": { from: "package" } } } }] }, { remote });
  assert.ok(other.problems.some((p) => p.code === "E_PACKAGE_MISSING" && p.path.endsWith("/capabilities/nw-lint")));
  assert.deepEqual(other.members[0].souls[0].capabilities, { "aweb.core": { from: "package" } }, "the kernel default, the core under its id, is added when the soul names the core by neither id");
  // discovery checks no team label (a soul's teams are the workspace's souls:)
  assert.ok(!s.problems.some((p) => p.code === "E_TEAM_UNKNOWN"));
  // also accepts a full discovery as input, and refuses a mismatched commit
  const full = await discoverWorkspace(WS, { remote: northwind() });
  assert.equal(standaloneRepo(R.data, C.data, full, { remote }).members[0].souls.length, 1, "data-analyst (growth-hacker carries the removed `team:`)");
  assert.throws(() => standaloneRepo(R.data, OID("0"), repo, { remote }), (e) => e.code === "E_MEMBERSHIP_UNCONFIRMED");
  assert.throws(() => standaloneRepo(R.data, C.data, undefined, { remote }), (e) => e.code === "E_MEMBERSHIP_UNCONFIRMED");
});

/* ───────────────────────────── loadLocal ──────────────────────────────── */

test("loadLocal walks up to oats-local.yaml, validates it, and E_LOCAL_MISSING names the search", () => {
  const root = mkdtempSync(join(tmpdir(), "oats-local-"));
  try {
    const deep = join(root, "platform", "src", "deep");
    mkdirSync(deep, { recursive: true });
    writeFileSync(join(root, "oats-local.yaml"), YAML.stringify({ schemaVersion: 2, workspace: WS, clones: { [K.platform]: join(root, "platform") }, settings: { "oats.okf": { "state-dir": join(root, ".oats") } }, souls: { disabled: ["data-analyst"] } }));
    const found = loadLocal(deep);
    assert.equal(found.path, join(root, "oats-local.yaml"));
    assert.equal(found.local.workspace, WS);
    assert.deepEqual(found.local.souls.disabled, ["data-analyst"]);
    assert.equal(found.local.settings["oats.okf"]["state-dir"], join(root, ".oats"));

    const isolated = mkdtempSync(join(tmpdir(), "oats-nolocal-"));
    try {
      assert.throws(() => loadLocal(join(isolated, "nowhere")), (e) => {
        assert.equal(e.code, "E_LOCAL_MISSING");
        assert.ok(e.details.searched.includes(join(isolated, "nowhere", "oats-local.yaml")));
        return true;
      });
    } finally { rmSync(isolated, { recursive: true, force: true }); }

    writeFileSync(join(root, "oats-local.yaml"), "schemaVersion: 1\nworkspace: x\n");
    assert.throws(() => loadLocal(deep), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.path === join(root, "oats-local.yaml") && e.details.problems.some((p) => p.path === "/schemaVersion"));
  } finally { rmSync(root, { recursive: true, force: true }); }
});

/* ───────────────────────────── adversarial review regressions ─────────── */

test("HIGH: a listed-but-unconfirmed repo can never abort discovery — an oversize/unsafe membership file is an unconfirmed row", async () => {
  const oversize = detailed("E_REMOTE_FILE_OVERSIZE", "oats-membership.yaml is 5242880 bytes (budget 4194304)", { path: "oats-membership.yaml", size: 5242880, budget: 4194304 });
  const remote = northwind({ mutate: (repos) => { repos[K.billing].faults = { read: { "oats-membership.yaml": oversize } }; } });
  const d = await discoverWorkspace(WS, { remote });
  const row = d.members.find((m) => m.key === K.billing);
  assert.equal(row.confirmed, false); assert.equal(row.reason, "no-backlink"); assert.match(row.detail, /oversize|bytes/);
  assert.equal(d.members.find((m) => m.key === K.platform).confirmed, true, "the other members are still discovered");
  const ws = await observeWorkspace(WS, { remote });
  const symlinked = detailed("E_REMOTE_TREE_UNSAFE", "oats-membership.yaml is a symlink", { path: "oats-membership.yaml", why: "symlink" });
  remote.calls.length = 0;
  const r2 = northwind({ mutate: (repos) => { repos[K.platform].faults = { read: { "oats-membership.yaml": symlinked } }; } });
  const row2 = await confirmMembership(ws, R.platform, { remote: r2 });
  assert.equal(row2.reason, "no-backlink"); assert.equal(row2.cause, "E_REMOTE_TREE_UNSAFE");
});

test("MED: a listing failure inside ONE confirmed member is a problem of that member, not an abort", async () => {
  const net = detailed("E_REMOTE_UNREADABLE", "cannot read (network)", { url: "x", reason: "network" });
  const remote = northwind({ mutate: (repos) => { repos[K.platform].faults = { list: { capabilities: net } }; } });
  const d = await discoverWorkspace(WS, { remote });
  const platform = d.members.find((m) => m.key === K.platform);
  assert.equal(platform.confirmed, true);
  assert.deepEqual(platform.souls.map((x) => x.name).sort(), ["platform-engineer", "platform-reviewer"], "souls listed before the failing dir");
  assert.deepEqual(platform.capabilities, []);
  assert.ok(d.problems.some((p) => p.code === "E_REMOTE_UNREADABLE" && p.repoKey === K.platform && p.path === "capabilities"));
  assert.ok(d.members.find((m) => m.key === K.data).souls.length > 0, "later members still enumerated");
});

test("MED: validateWorkspace catches duplicates/bad refs by default (no remote needed) and validates packages: values", () => {
  const dup = validateWorkspace(workspaceFile({ members: ["git:github.com/org/repo", "https://github.com/org/repo.git"] }));
  assert.ok(dup.some((p) => p.path === "/members/1" && /duplicates member 0/.test(p.message)));
  const okPkgs = validateWorkspace(workspaceFile({ packages: { "oats.okf": "v2.1.3", "nw.tools": "git:github.com/northwind/nw-tools@v0.4.0", "loc.pkg": "git:/abs/bare.git@v1", "f.pkg": "git:file:///abs/x.git@v1" } }));
  assert.deepEqual(okPkgs, []);
  for (const [value, re] of [["git:nonsense@v1", /not a repo ref/], ["git:github.com/a/b", /no @<ref>/], ["git:@v1", /git:<repo>@<ref>/], ["git@github.com:a/b.git@v1", /git:<repo>@<ref>/], ["main", /neither a version/], ["https://github.com/a/b@v1", /git:<repo>@<ref>/]]) {
    const problems = validateWorkspace(workspaceFile({ packages: { "oats.okf": value } })).filter((p) => p.path === "/packages/oats.okf");
    assert.ok(problems.length, `refused ${value}`);
    assert.ok(problems.some((p) => re.test(p.message) || /does not match/.test(p.message)), `${value}: ${JSON.stringify(problems)}`);
  }
});

test("MED: capability manifests use the capabilityName grammar (no `/` or `..`), need a version, and duplicate names in one repo are problems", async () => {
  const remote = northwind({ mutate: (repos) => {
    repos[K.platform].files["capabilities/x/oats.json"] = { capability: "x/../../etc", version: "1" };
    repos[K.platform].files["capabilities/y/oats.json"] = { capability: "oats.core/sub", version: "1" };
    repos[K.platform].files["capabilities/z/oats.json"] = { capability: "z" };
    repos[K.platform].files["capabilities/dup1/oats.json"] = manifest("nw-experimental-linter");
    repos[K.platform].files["souls/imposter/soul.yaml"] = soul("platform-engineer");
  } });
  const d = await discoverWorkspace(WS, { remote });
  const platform = d.members.find((m) => m.key === K.platform);
  assert.deepEqual(platform.capabilities.map((c) => c.name), ["nw-experimental-linter"]);
  assert.equal(platform.capabilities[0].path, "capabilities/nw-experimental-linter", "first declaration wins, deterministic");
  assert.deepEqual(platform.souls.map((x) => x.name).sort(), ["platform-engineer", "platform-reviewer"]);
  const paths = d.problems.filter((p) => p.repoKey === K.platform).map((p) => p.path);
  for (const want of ["capabilities/x/oats.json#/capability", "capabilities/y/oats.json#/capability", "capabilities/z/oats.json#", "capabilities/dup1/oats.json#/capability", "souls/imposter/soul.yaml#/name"]) {
    assert.ok(paths.some((p) => p.startsWith(want)), `${want} in ${JSON.stringify(paths)}`);
  }
});

test("MED: non-collapse — a member's oats-package/ is reported as publishes and its capabilities are NOT member capabilities", async () => {
  const remote = northwind({ mutate: (repos) => {
    repos[K.data].files["oats-package/oats-package.json"] = { package: "nw.data", version: "0.9.1", capabilities: ["capabilities/nw-etl"] };
    repos[K.data].files["oats-package/capabilities/nw-etl/oats.json"] = manifest("nw-etl");
    repos[K.platform].files["oats-package/oats-package.json"] = "{ not json";
  } });
  const d = await discoverWorkspace(WS, { remote });
  const data = d.members.find((m) => m.key === K.data);
  assert.deepEqual(data.publishes, { package: "nw.data", version: "0.9.1" });
  assert.ok(!data.capabilities.some((c) => c.name === "nw-etl"), "package capabilities are not member capabilities");
  assert.equal(d.members.find((m) => m.key === K.agents).publishes, null);
  assert.equal(d.members.find((m) => m.key === K.billing).publishes, null, "unconfirmed rows carry publishes: null");
  assert.equal(d.members.find((m) => m.key === K.platform).publishes, null);
  assert.ok(d.problems.some((p) => p.repoKey === K.platform && p.path.startsWith("oats-package/oats-package.json#")), "a broken package manifest is a problem, not a throw");
});

test("LOW: confirmMembership never throws for an unparseable memberRef; a case-only backlink mismatch says so in detail", async () => {
  const remote = northwind({ mutate: (repos) => { repos[K.fork].files["oats-membership.yaml"] = { schemaVersion: 2, workspace: "git:github.com/Northwind/Agents" }; } });
  const ws = await observeWorkspace(WS, { remote });
  const bad = await confirmMembership(ws, "not a ref", { remote });
  assert.equal(bad.confirmed, false); assert.equal(bad.reason, "not-listed"); assert.match(bad.detail, /not a repo ref/);
  const fork = await confirmMembership(ws, R.fork, { remote });
  assert.equal(fork.reason, "backlink-elsewhere"); assert.equal(fork.caseOnly, true); assert.match(fork.detail, /letter case/);
});

/* ───────────────────────────── integration: real remote + Northwind fixture ─ */

test("integration: real lib/remote.mjs over the Northwind fixture — nw-tools publishes nw.tools, its package caps are not member caps, and packages resolve the git:<abs path>@v0.4.0 form", { timeout: 180_000 }, async () => {
  const { buildNorthwind } = await import("./fixtures/northwind/build.mjs");
  const { resolvePackages, packageProviding, readPackageManifests, bindRemote } = await import("../lib/packages.mjs");
  const remote = await import("../lib/remote.mjs");
  const base = mkdtempSync(join(tmpdir(), "oats-ws-int-"));
  try {
    const fx = await buildNorthwind(base);
    const remoteOptions = { cacheDir: join(base, "cache") };
    const d = await discoverWorkspace(fx.refs.agents, { remoteOptions });
    assert.ok(existsSync(join(base, "cache")), "remoteOptions.cacheDir reaches the real remote (nothing under ~/.cache from this test)");
    assert.deepEqual(d.problems, []);
    assert.equal(d.members.length, 5);
    const rows = Object.fromEntries(d.members.map((m) => [m.key, m]));
    const tools = rows[fx.keys["nw-tools"]];
    assert.equal(tools.confirmed, true); assert.equal(tools.commit, fx.commits["nw-tools"]);
    assert.deepEqual(tools.publishes, { package: "nw.tools", version: "0.4.0" });
    assert.deepEqual(tools.capabilities.map((c) => c.name), ["nw-tools-dev"], "oats-package/capabilities/* are NOT member capabilities");
    assert.deepEqual(tools.souls.map((s) => s.name), ["tools-expert"]);
    for (const k of ["agents", "platform", "data", "marketing"]) assert.equal(rows[fx.keys[k]].publishes, null);

    // packages: bare versions through the catalog + the direct git ref to a local bare repo
    const { lock, changes } = await resolvePackages(d.workspace, { catalog: fx.catalog, remoteOptions });
    assert.deepEqual(Object.keys(lock.packages), ["nw.tools", "oats.framework", "oats.okf"]);
    const nw = lock.packages["nw.tools"];
    assert.equal(nw.source, `git:${fx.keys["nw-tools"]}@v0.4.0`);
    assert.equal(nw.version, "0.4.0"); assert.equal(nw.commit, fx.commits["nw-tools"]);
    assert.deepEqual(nw.capabilities, ["nw-deploy", "nw-lint"]);
    assert.match(nw.integrity, /^sha256-[0-9a-f]{64}$/);
    assert.equal(changes.length, 3);
    assert.equal(packageProviding(lock, "nw-deploy").id, "nw.tools");
    assert.equal(packageProviding(lock, "nw-tools-dev"), null, "member capabilities are never provided by the lock");
    for (const e of Object.values(lock.packages)) assert.ok(!("approved" in e), "lock v3 entries carry no approval record");
    const { capabilities } = await readPackageManifests(bindRemote(remote, remoteOptions), fx.refs["nw-tools"], nw.commit, "oats-package");
    assert.deepEqual(capabilities.map((c) => c.name).sort(), nw.capabilities, "the real remote reads the package manifests at the locked commit");
  } finally { rmSync(base, { recursive: true, force: true }); }
});

test("integration: a catalog package whose payload is nested (framework/oats-package) under a prefixed tag resolves to that commit, path and integrity over the real remote", { timeout: 180_000 }, async () => {
  const { buildNorthwind, AUTHOR, BASE_DATE } = await import("./fixtures/northwind/build.mjs");
  const { resolvePackages } = await import("../lib/packages.mjs");
  const { execFileSync } = await import("node:child_process");
  const base = mkdtempSync(join(tmpdir(), "oats-ws-nested-"));
  try {
    const fx = await buildNorthwind(base);
    const remoteOptions = { cacheDir: join(base, "cache") };
    // The same v1.1.3 payload bytes, placed at framework/oats-package of another repository and tagged
    // framework/v1.1.3: a project that carries its framework package in a subdirectory.
    const nested = join(base, "nested.git");
    const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: AUTHOR.name, GIT_AUTHOR_EMAIL: AUTHOR.email, GIT_COMMITTER_NAME: AUTHOR.name, GIT_COMMITTER_EMAIL: AUTHOR.email, GIT_AUTHOR_DATE: BASE_DATE, GIT_COMMITTER_DATE: BASE_DATE };
    const git = (args, input) => execFileSync("git", ["-C", nested, ...args], { env, input, encoding: "utf8" }).trim();
    execFileSync("git", ["clone", "-q", "--bare", fx.refs["pkg-framework"], nested], { env });
    const payload = git(["rev-parse", "v1.1.3^{tree}:oats-package"]);
    const framework = git(["mktree"], `040000 tree ${payload}\toats-package\n`);
    const root = git(["mktree"], `040000 tree ${framework}\tframework\n`);
    const commit = git(["commit-tree", root, "-m", "a project with its framework package under framework/"]);
    git(["tag", "framework/v1.1.3", commit]);

    const workspace = { schemaVersion: 2, name: "nested", packages: { "oats.framework": "v1.1.3" } };
    const top = (await resolvePackages(workspace, { catalog: fx.catalog, remoteOptions })).lock.packages["oats.framework"];
    const catalog = { ...fx.catalog, "oats.framework": { url: nested, ref: "framework/v1.1.3", path: "framework/oats-package" } };
    const fw = (await resolvePackages(workspace, { catalog, remoteOptions })).lock.packages["oats.framework"];
    assert.equal(fw.version, "1.1.3");
    assert.equal(fw.commit, commit, "the prefixed tag framework/v1.1.3 is recomposed from the version");
    assert.equal(fw.path, "framework/oats-package");
    assert.deepEqual(fw.capabilities, top.capabilities);
    assert.match(fw.integrity, /^sha256-[0-9a-f]{64}$/);
    assert.equal(fw.integrity, top.integrity, "the same payload bytes have the same integrity wherever they sit");
    // The path is what is read: the repository root holds no package.
    await assert.rejects(resolvePackages(workspace, { catalog: { ...catalog, "oats.framework": { ...catalog["oats.framework"], path: "oats-package" } }, remoteOptions }), (e) => e.code === "E_PACKAGE_MANIFEST");
  } finally { rmSync(base, { recursive: true, force: true }); }
});

/* ───────────────────────────── Phase B regressions (deletion lane MED-4/MED-5) ── */

test("MED-4: `from:` must be a canonical repo key (parseRepoRef(...).key) — git:/https:/uppercase spellings are schema problems at validation, not E_NOT_A_MEMBER at spawn", () => {
  const remote = northwind();
  const bad = (from) => validateSoul(soul("s", { capabilities: { x: { from } } }), { remote });
  for (const from of ["git:github.com/northwind/data", "GitHub.com/northwind/data", "https://github.com/northwind/data.git", "local/Users/x/repo.git", "github.com/northwind/data.git"]) {
    const problems = bad(from);
    assert.equal(problems.length, 1, `${from}: ${JSON.stringify(problems)}`);
    assert.equal(problems[0].path, "/capabilities/x/from");
    assert.match(problems[0].message, /not a canonical repo key/);
  }
  for (const from of [K.data, "here", "package", parseRepoRef("/tmp/oats-fixture/remotes/agents.git").key]) assert.deepEqual(bad(from), [], from);
  // the same rule on every workspace default tier; `here` has no referent there
  const ws = (defaults) => validateWorkspace(workspaceFile({ defaults: { ...workspaceFile().defaults, ...defaults } }), { remote });
  assert.equal(ws({ capabilities: { x: { from: "git:github.com/northwind/agents" } } })[0]?.path, "/defaults/capabilities/x/from");
  assert.equal(ws({ knowledge: { x: { from: "here" } } })[0]?.path, "/defaults/knowledge/x/from");
});

test("MED-5: soul schema requires name, description AND work (contract §2); packageVersion pattern mirrors classifyPackageValue", () => {
  const p = validateSoul({ schemaVersion: 2, name: "x" });
  assert.deepEqual(p.map((x) => x.message).sort(), ["missing required property \"description\"", "missing required property \"work\""].sort().map((m) => p.find((x) => x.message.includes(m.split('"')[1]))?.message));
  assert.equal(p.length, 2);
  const remote = northwind();
  const ws = (v) => validateWorkspace(workspaceFile({ packages: { p: v } }), { remote });
  // schema AND code refuse these (previously schema-accepted, code-refused)
  for (const v of ["git:github.com/x/y@v1@v2", "git:github.com/x/y@-x", "git:github.com/x/y@v1.0^{}"]) {
    const problems = ws(v);
    assert.ok(problems.length >= 1 && problems.every((q) => q.path === "/packages/p"), `${v}: ${JSON.stringify(problems)}`);
  }
  for (const v of ["v2.1.3", "git:github.com/x/y@v1", "git:git@github.com:x/y.git@v1", `git:${parseRepoRef("/tmp/p.git").url}@v0.4.0`]) assert.deepEqual(ws(v), [], v);
});

/* ───────────────────────────── Phase C regressions (adversarial review) ── */

test("M9 (0.30): `byTeam` was removed — refused (reason removed-key, path named) in soul slot payloads, local settings[cap] and the workspace's messaging", () => {
  const BY_TEAM_REMOVED = "byTeam was removed in 0.30: a team's provider id is teams.<label>.team (oats-workspace.yaml for a shared team, oats-local.yaml for a local one)";
  const removed = (problems, path) => problems.filter((p) => p.reason === "removed-key").map((p) => p.path).includes(path);
  // soul.yaml: each slot payload
  for (const slot of ["knowledge", "messaging", "tasks"]) {
    const problems = validateSoul(soul("s", { [slot]: { byTeam: { engineering: {} } } }));
    assert.ok(removed(problems, `/${slot}/byTeam`), `${slot}: ${JSON.stringify(problems)}`);
    assert.equal(problems.find((p) => p.reason === "removed-key").message, BY_TEAM_REMOVED);
  }
  assert.deepEqual(validateSoul(soul("s", { knowledge: { owns: "s", nested: { byTeam: 1 } } })), [], "only the payload's top level is the kernel's; deeper keys belong to the provider");
  // oats-local.yaml: settings[cap]
  const local = { schemaVersion: 2, workspace: WS, settings: { "oats.aweb": { byTeam: { engineering: {} } }, "oats.okf": { storeRoot: "x" } } };
  const lp = validateLocal(local);
  assert.ok(removed(lp, "/settings/oats.aweb/byTeam"), JSON.stringify(lp));
  assert.deepEqual(validateLocal({ schemaVersion: 2, workspace: WS, settings: { "oats.okf": { storeRoot: "x" } } }), []);
  // loadLocal surfaces it as E_WORKSPACE_SCHEMA with details.reason
  const dir = mkdtempSync(join(tmpdir(), "oats-ws-removed-"));
  try {
    writeFileSync(join(dir, "oats-local.yaml"), YAML.stringify(local));
    assert.throws(() => loadLocal(dir), (e) => e.code === "E_WORKSPACE_SCHEMA" && e.details.reason === "removed-key" && e.details.problems.some((p) => p.path === "/settings/oats.aweb/byTeam"));
  } finally { rmSync(dir, { recursive: true, force: true }); }
  // oats-workspace.yaml: messaging.byTeam is no longer legal anywhere; the rest of the payload stays opaque
  const wp = validateWorkspace(workspaceFile({ messaging: { private: "per-human", byTeam: { engineering: { channels: ["eng"] } } } }));
  assert.ok(removed(wp, "/messaging/byTeam"), JSON.stringify(wp));
  assert.deepEqual(validateWorkspace(workspaceFile({ messaging: { private: "per-human", nested: { byTeam: {} } } })), []);
});

test("S4: standaloneRepo — ANY soul mention of the core by either id, aweb.core or oats.core (from: package, from: here, from: <repo>, off) suppresses the kernel default; only its absence adds it", async () => {
  const remote = northwind();
  const repo = await discoverRepo(R.data, { remote });
  const analyst = repo.souls.find((s) => s.name === "data-analyst");
  const withCaps = (capabilities) => ({ ...repo, souls: [{ ...analyst, definition: { ...analyst.definition, capabilities } }] });
  const view = (capabilities) => standaloneRepo(R.data, C.data, withCaps(capabilities), { remote });
  // absent → the default, aweb.core, is added (resolveSoul reads it as oats.core when the lock's package provides only that)
  assert.deepEqual(view({}).members[0].souls[0].capabilities, { "aweb.core": { from: "package" } });
  // the core under its id, from a package or off: the soul's own choice
  assert.deepEqual(view({ "aweb.core": { from: "package" } }).members[0].souls[0].capabilities, { "aweb.core": { from: "package" } });
  assert.deepEqual(view({ "aweb.core": "off" }).members[0].souls[0].capabilities, {});
  // off → gone, no problem recorded
  const off = view({ "oats.core": "off" });
  assert.deepEqual(off.members[0].souls[0].capabilities, {});
  assert.ok(!off.problems.some((p) => p.path.endsWith("/capabilities/oats.core")));
  // from: package → the soul's own choice, honoured
  assert.deepEqual(view({ "oats.core": { from: "package" } }).members[0].souls[0].capabilities, { "oats.core": { from: "package" } });
  // from: here → judged like any other capability: the repo has no such capability → E_CAPABILITY_MISSING, and NO default is re-added
  const here = view({ "oats.core": { from: "here" } });
  assert.deepEqual(here.members[0].souls[0].capabilities, {});
  assert.ok(here.problems.some((p) => p.code === "E_CAPABILITY_MISSING" && p.path.endsWith("/capabilities/oats.core")));
  // from: <other repo> → E_NOT_A_MEMBER standalone, and NO default is re-added
  const other = view({ "oats.core": { from: K.agents } });
  assert.deepEqual(other.members[0].souls[0].capabilities, {});
  assert.ok(other.problems.some((p) => p.code === "E_NOT_A_MEMBER" && p.path.endsWith("/capabilities/oats.core")));
});

/* ───────────────────────────── 0.25.1 fix lanes: L2 (lane 4) ───────────── */

test("L2: the absolute-path refusal applies to REF/PATH fields only — members, packages, stores, external source/soul, defaults from — never to teams.*.description or the opaque messaging payload", () => {
  const remote = northwind();
  const paths = (overrides) => validateWorkspace(workspaceFile(overrides), { remote }).map((p) => p.path);
  // free text and provider payloads may mention or carry host paths: not the kernel's business
  assert.deepEqual(paths({ teams: { ...workspaceFile().teams, engineering: { description: "Owns /srv/platform, C:\\build and \\\\share\\ops" } } }), []);
  assert.deepEqual(paths({ messaging: { private: "per-human", statePath: "/var/oats/state", socket: "C:\\oats\\sock", channels: ["/dev/null"] } }), []);
  // ref/path fields are still refused, each at its own path
  const abs = (overrides, path) => assert.ok(validateWorkspace(workspaceFile(overrides), { remote }).some((p) => p.path === path && /absolute paths are refused/.test(p.message)), `expected an absolute-path refusal at ${path}`);
  abs({ members: [R.agents, "/Users/ana/agents"] }, "/members/1");
  abs({ stores: { org: "/Users/ana/knowledge" } }, "/stores/org");
  abs({ stores: { org: "C:\\knowledge" } }, "/stores/org");
  abs({ packages: { "x.pkg": "/abs/bare.git" } }, "/packages/x.pkg");
  abs({ external: [{ source: `/abs/experts@${C.experts}`, soul: "souls/x" }] }, "/external/0/source");
  abs({ external: [{ source: `${R.experts}@${C.experts}`, soul: "/abs/souls/x" }] }, "/external/0/soul");
  abs({ defaults: { capabilities: { x: { from: "/abs/path" } } } }, "/defaults/capabilities/x/from");
  abs({ defaults: { knowledge: { x: { from: "C:\\abs" } } } }, "/defaults/knowledge/x/from");
  // a LOCAL REMOTE is a repo ref, not an absolute path (contract §2 Phase B): file:/// and git:/abs/bare.git@<ref> pass
  assert.deepEqual(paths({ members: [R.agents, "file:///abs/bare.git"], packages: { "loc.pkg": "git:/abs/bare.git@v1" } }).filter((p) => /members|packages/.test(p)), []);
});

/* ─────────────────── team model v2 (0.30): discovery carries no team ─────────────────── */

test("discovery reads no team label: no unmapped-team-label warning, no E_TEAM_UNKNOWN; the warnings are soul-private-ignored only", async () => {
  const ws = workspaceFile({ teams: { engineering: { team: "engineering:northwind.aweb.ai" }, later: {} } });
  const d = await discoverWorkspace(WS, { remote: northwind({ workspace: ws }) });
  assert.deepEqual(d.warnings.map((x) => x.code), ["soul-private-ignored"]);
  assert.ok(!d.problems.some((p) => p.code === "E_TEAM_UNKNOWN" || p.code === "unmapped-team-label"));
});

test("soul.yaml and oats-membership.yaml refuse any `team:` — a label, a list, even an empty one (E_WORKSPACE_SCHEMA, naming the move)", async () => {
  const remote = northwind({ mutate: (repos) => {
    repos[K.agents].files["souls/release-manager/soul.yaml"].team = [];
    repos[K.agents].files["souls/support-triager/soul.yaml"].team = ["global", "engineering"];
  } });
  const d = await discoverWorkspace(WS, { remote });
  const names = d.members.find((m) => m.key === K.agents).souls.map((s) => s.name);
  assert.ok(!names.includes("release-manager") && !names.includes("support-triager"), "a soul carrying `team:` is not listed");
  for (const soulName of ["release-manager", "support-triager"]) {
    const p = d.problems.find((x) => x.path === `souls/${soulName}/soul.yaml#/team`);
    assert.deepEqual([p?.code, p?.message], ["E_WORKSPACE_SCHEMA", "a soul's teams are decided by souls: in oats-workspace.yaml (team model 3, OATS 0.38.0)"], JSON.stringify(d.problems.map((x) => x.path)));
  }
  const m = northwind({ mutate: (repos) => { repos[K.platform].files["oats-membership.yaml"].team = []; } });
  const d2 = await discoverWorkspace(WS, { remote: m });
  const row = d2.members.find((x) => x.key === K.platform);
  assert.equal(row.confirmed, false, "an invalid membership file confirms nothing");
});

test("live teams of a home read ONE repository (the host) and the deployment's oats-local.yaml, never a discovery; keyed by the soul (a package soul by <package>/<soul>)", async () => {
  const { liveTeams } = await import("../lib/instance-resolution.mjs");
  const ws = workspaceFile({ teams: { engineering: { team: "engineering:northwind.aweb.ai" }, global: {} }, localTeams: true,
    souls: { "platform/platform-engineer": { teams: ["engineering"] }, "oats.okf/harvester": { teams: ["global"] } } });
  const inner = northwind({ workspace: ws });
  const calls = [];
  const remote = { ...inner };
  for (const fn of ["observeRemote", "readRemoteFile", "listRemoteTree"]) remote[fn] = (...a) => { calls.push([fn, parseRepoRef(a[0]).key, fn === "observeRemote" ? null : a[2]]); return inner[fn](...a); };
  const base = mkdtempSync(join(tmpdir(), "oats-live-teams-"));
  try {
    const dep = join(base, "dep"), home = join(dep, "agents", "platform-engineer", "instances", "pe-1");
    mkdirSync(home, { recursive: true });
    writeFileSync(join(dep, "oats-local.yaml"), YAML.stringify({ schemaVersion: 2, workspace: WS, teams: { mine: { team: "mine:me.aweb.ai" } }, defaultTeam: "mine" }));
    const MINE = { label: "mine", team: "mine:me.aweb.ai", default: true, from: "local", via: ["default", "local"] };
    const meta = { agent: "platform-engineer", workspace: { soul: { repoKey: K.platform } }, teams: [MINE], defaultTeam: { label: "mine", team: "mine:me.aweb.ai", from: "deployment" } };
    const live = await liveTeams(home, meta, { remote });
    assert.deepEqual(live, { teams: [MINE, { label: "engineering", team: "engineering:northwind.aweb.ai", default: false, from: "shared", via: ["workspace"] }],
      defaultTeam: { label: "mine", team: "mine:me.aweb.ai", from: "deployment" }, source: "live" });
    assert.deepEqual(calls.filter(([fn]) => fn === "observeRemote").map(([, key]) => key), [K.agents], "exactly one repository observed: the host");
    assert.equal(calls.some(([fn]) => fn === "listRemoteTree"), false, "no tree listing: no discovery");
    assert.deepEqual(calls.filter(([fn]) => fn === "readRemoteFile").map(([, key, path]) => `${key === K.agents ? "host" : key}:${path}`), ["host:oats-workspace.yaml"]);
    // A member soul is keyed by <member>/<soul>, a package soul by <package>/<soul>.
    const pkg = await liveTeams(home, { agent: "harvester", workspace: { soul: { repoKey: "github.com/awebai/oats-okf", qualifiedName: "oats.okf/harvester", package: { id: "oats.okf" } } } }, { remote });
    assert.deepEqual(pkg.teams.map((r) => [r.label, r.team]), [["mine", "mine:me.aweb.ai"], ["global", null]]);
    // The host unreadable → the spawn record, marked recorded; a pre-0.30 record (old rows) is unknown, never guessed.
    const down = northwind({ workspace: ws, mutate: (repos) => { repos[K.agents].unreadable = true; } });
    const rec = await liveTeams(home, meta, { remote: down });
    assert.deepEqual([rec.source, rec.teams, rec.defaultTeam], ["recorded", [MINE], meta.defaultTeam]);
    const old = await liveTeams(home, { ...meta, teams: [{ label: "x", team: null, mapped: false, payload: {} }] }, { remote: down });
    assert.deepEqual([old.source, old.teams, old.defaultTeam], ["recorded", null, null]);
  } finally { rmSync(base, { recursive: true, force: true }); }
});

test("live teams of a STANDALONE deployment come from its oats-local.yaml alone: no remote is read, and there are no shared teams", async () => {
  const { liveTeams } = await import("../lib/instance-resolution.mjs");
  const touched = [];
  const remote = new Proxy({}, { get: (_t, fn) => (...a) => { touched.push(fn); throw new Error(`a standalone deployment read the remote (${String(fn)})`); } });
  const base = mkdtempSync(join(tmpdir(), "oats-live-teams-standalone-"));
  try {
    const dep = join(base, "dep"), home = join(dep, "agents", "dev", "instances", "dev-1");
    mkdirSync(home, { recursive: true });
    const local = { schemaVersion: 2, workspace: WS, standalone: "git:github.com/acme/tools", teams: { mine: { team: "mine:me.aweb.ai" }, ops: { team: "ops:me.aweb.ai" } },
      defaultTeam: "mine" };
    writeFileSync(join(dep, "oats-local.yaml"), YAML.stringify(local));
    const meta = { agent: "dev", workspace: { soul: { repoKey: "github.com/acme/tools" } }, teams: [], defaultTeam: null };
    const MINE = { label: "mine", team: "mine:me.aweb.ai", default: true, from: "local", via: ["default", "local"] };
    const OPS = { label: "ops", team: "ops:me.aweb.ai", default: false, from: "local", via: ["local"] };
    assert.deepEqual(await liveTeams(home, meta, { remote }), { teams: [MINE, OPS], defaultTeam: { label: "mine", team: "mine:me.aweb.ai", from: "deployment" }, source: "live" });
    assert.deepEqual(touched, [], "no remote call at all");
    // …and live means live: the local file changes, the answer follows (the spawn record does not matter).
    writeFileSync(join(dep, "oats-local.yaml"), YAML.stringify({ ...local, defaultTeam: "ops" }));
    const next = await liveTeams(home, meta, { remote });
    assert.deepEqual([next.defaultTeam, next.teams.map((r) => [r.label, r.default])], [{ label: "ops", team: "ops:me.aweb.ai", from: "deployment" }, [["ops", true], ["mine", false]]]);
    // A shared label cannot exist standalone: a reference to one is an unknown team, and the record answers.
    writeFileSync(join(dep, "oats-local.yaml"), YAML.stringify({ ...local, defaultTeam: "engineering" }));
    const bad = await liveTeams(home, meta, { remote });
    assert.deepEqual([bad.source, bad.reason, bad.error.code], ["recorded", "invalid-teams", "E_TEAM_UNKNOWN"]);
  } finally { rmSync(base, { recursive: true, force: true }); }
});

/* ───────────────────── bounded parallel discovery (read path) ───────────────────── */

test("parallel discovery assembles rows and problems in declaration order, unconfirmed members interleaved, whatever order the reads finish in", async () => {
  const serialized = (d) => JSON.parse(JSON.stringify({ members: d.members, problems: d.problems, external: d.external, warnings: d.warnings }));
  const reference = serialized(await discoverWorkspace(WS, { remote: northwind() }));
  // Every member's reads are delayed so that the LAST declared member finishes first.
  const members = workspaceFile().members.map((r) => parseRepoRef(r).key);
  const slow = northwind();
  for (const name of ["observeRemote", "readRemoteFile", "listRemoteTree"]) {
    const inner = slow[name];
    slow[name] = async (ref, ...rest) => {
      const i = members.indexOf(parseRepoRef(ref).key);
      await new Promise((r) => setTimeout(r, i < 0 ? 0 : (members.length - i) * 15));
      return inner(ref, ...rest);
    };
  }
  const discovered = await discoverWorkspace(WS, { remote: slow });
  assert.deepStrictEqual(serialized(discovered), reference);
  assert.deepEqual(discovered.members.map((m) => m.key), members);
  assert.deepEqual(discovered.members.map((m) => m.confirmed), [true, true, true, false, false, false]);
});

test("parallel discovery throws what the serial loop threw: the failure of the LOWEST member index, even when a later one fails first", async () => {
  const boom = (what) => Object.assign(new TypeError(`${what} exploded`), { code: undefined });
  const remote = northwind({ mutate: (repos) => {
    repos[K.platform].faults = { read: { "oats-membership.yaml": boom("platform") } };
    repos[K.data].faults = { read: { "oats-membership.yaml": boom("data") } };
  } });
  const inner = remote.readRemoteFile;
  remote.readRemoteFile = async (ref, commit, path) => {
    if (parseRepoRef(ref).key === K.platform) await new Promise((r) => setTimeout(r, 60)); // platform (index 1) fails LAST
    return inner(ref, commit, path);
  };
  await assert.rejects(discoverWorkspace(WS, { remote }), /platform exploded/);
});

test("the same repo listed twice under two spellings is refused as before (duplicates member), never discovered twice", async () => {
  const remote = northwind({ workspace: workspaceFile({ members: [R.agents, R.platform, "https://github.com/northwind/platform.git"] }) });
  await assert.rejects(discoverWorkspace(WS, { remote }), (err) => err.code === "E_WORKSPACE_SCHEMA" && err.details.problems.some((p) => p.path === "/members/2" && /duplicates member 1/.test(p.message)));
});
