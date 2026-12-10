import "../../../scripts/test-file-tmpdir.mjs";
// /api/panel per-instance contract projection (review 2092e0f): renderer
// clustering and its cluster-first overview consume these exact
// fields, but renderer tests inject them directly — a dropped or typo'd
// projection field would stay green there. The projection is the shared
// home's (packages/client/deployment-panel.mjs `panelInstance`), which the
// server calls: assert the relation contract fields end to end.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { panelInstance } from "../../client/deployment-panel.mjs";

const SRV = join(dirname(fileURLToPath(import.meta.url)), "..", "server", "oats-web.mjs");

function projection() {
  const src = readFileSync(SRV, "utf8");
  assert.ok(/import \{[^}]*\bpanelInstances\b[^}]*\} from "\.\.\/\.\.\/client\/deployment-panel\.mjs"/.test(src) && !/projectPanelInstance|OATSWEB_PANELPROJ/.test(src),
    "the server serves the shared projection and holds none of its own");
  return panelInstance;
}

test("/api/panel projection forwards the agent-relations contract fields (present values)", () => {
  const project = projection();
  const out = project({
    instance: "dev-a", agent: "dev", description: "", repo: "/r", work: "worktree",
    running: true, home: "/h", agentsRoot: "/ws/agents",
    parentInstance: "coord-1", siblingInstance: "peer-9",
    relation: "sibling", relativeTo: "peer-9",
    tmux: {}, git: {}, task: "t", next: "n",
  });
  assert.equal(out.parentInstance, "coord-1");
  assert.equal(out.siblingInstance, "peer-9", "siblingInstance must reach the renderer");
  assert.equal(out.relation, "sibling");
  assert.equal(out.relativeTo, "peer-9");
});

test("/api/panel projection: absent relation metadata is stable null, never undefined/dropped", () => {
  const project = projection();
  const out = project({ instance: "loner", agentsRoot: "/ws/agents", tmux: {}, git: {} });
  for (const field of ["parentInstance", "siblingInstance", "relation", "relativeTo"]) {
    assert.ok(field in out, `${field} present in the payload`);
    assert.equal(out[field], null, `${field} is a stable null when absent`);
  }
});

test("/api/panel projection: waitingOnYou (Needs input) is forwarded when present (a claim or null), never added when absent", () => {
  const project = projection();
  const claim = { since: "2026-10-03T10:00:00.000Z", producer: "claude-hook", reason: "question", message: null };
  assert.deepEqual(project({ instance: "dev-a", agentsRoot: "/ws/agents", running: true, runtimeState: "running", waitingOnYou: claim }).waitingOnYou, claim);
  const unknown = project({ instance: "dev-a", agentsRoot: "/ws/agents", waitingOnYou: null });
  assert.ok(Object.hasOwn(unknown, "waitingOnYou") && unknown.waitingOnYou === null, "null (unknown) is forwarded as reported");
  assert.equal(Object.hasOwn(project({ instance: "dev-a", agentsRoot: "/ws/agents" }), "waitingOnYou"), false, "absent stays absent");
});

/* ── /api/spawn error shaping (review f1e3211) ── */

function spawnError() {
  const src = readFileSync(SRV, "utf8");
  const m = src.match(/\/\* OATSWEB_SPAWNERR_BEGIN[^*]*\*\/([\s\S]*?)\/\* OATSWEB_SPAWNERR_END \*\//);
  assert.ok(m, "SPAWNERR block markers present");
  return new Function(m[1] + "\nreturn spawnErrorPayload;")();
}

test("/api/spawn errors: E_RELATIVE_AMBIGUOUS passes through UNSLICED; others stay tightly capped", () => {
  const shape = spawnError();
  // realistic case-(d) inherited-edge message: two absolute homes, ambiguous
  // name differs from any picked anchor, >300 chars end to end
  const homes = [
    "/Users/someone/very/long/workspace/path/agents/dev-coordinator/instances/dev-coordinator-parallel",
    "/Users/someone/other/equally/long/team/second-deployment/agents/dev-coordinator/instances/dev-coordinator-parallel",
  ];
  const long = `relation "sibling": inherited lineage edge "dev-coordinator-parallel" is ambiguous — `
    + `it matches ${homes[0]} and ${homes[1]}; qualify with --relative-root or rename one instance`;
  assert.ok(long.length > 300, "fixture exercises the truncation boundary");
  const err = Object.assign(new Error(long), { code: "E_RELATIVE_AMBIGUOUS" });
  const { status, body } = shape(err);
  assert.equal(status, 409);
  assert.equal(body.code, "E_RELATIVE_AMBIGUOUS");
  assert.equal(body.error, long, "the full kernel message survives — both homes and the remedy tail reach the renderer");
  // other codes keep the tight cap (unbounded upstream text guard)
  const noisy = Object.assign(new Error("x".repeat(1000)), { code: "E_SPAWN_FAILED" });
  assert.equal(shape(noisy).body.error.length, 300, "non-ambiguity errors stay capped at 300");
  // NO fixed cap for this code: even paths past any arbitrary threshold
  // survive (the adapter's 4 MiB envelope bound is the real upstream guard;
  // review 835a05f)
  const huge = Object.assign(new Error("y".repeat(5000)), { code: "E_RELATIVE_AMBIGUOUS" });
  assert.equal(shape(huge).body.error.length, 5000, "deeply nested multi-home diagnostics are never sliced");
  // degradation code maps to 503
  assert.equal(shape(Object.assign(new Error("no cli"), { code: "cli-unavailable" })).status, 503);
});

/* ── instance-addressed route resolution (merged-state review @7dd1e7b) ── */

function findInstanceFns() {
  const src = readFileSync(SRV, "utf8");
  const m = src.match(/\/\* OATSWEB_FINDINST_BEGIN[^*]*\*\/([\s\S]*?)\/\* OATSWEB_FINDINST_END \*\//);
  assert.ok(m, "FINDINST block markers present");
  // the block references the module-level snapshot + Date — inject stubs
  const make = new Function("snapshot", "Date", "send",
    m[1] + "\nreturn { findInstance, resolveInstanceOr };");
  return (byWs) => make({ byWs }, Date, null);
}

test("instance routes: same name across TWO ROOTS in one workspace — home qualifier resolves exactly, bare name refuses 409", () => {
  const twinA = { instance: "dev-1", home: "/ws/agents/dev/instances/dev-1", agentsRoot: "/ws/agents", running: true };
  const twinB = { instance: "dev-1", home: "/ws/second/agents/dev/instances/dev-1", agentsRoot: "/ws/second/agents", running: false };
  const solo = { instance: "solo", home: "/ws/agents/s/instances/solo", agentsRoot: "/ws/agents" };
  const { findInstance, resolveInstanceOr } = findInstanceFns()(new Map([
    ["w1", { instances: [twinA, twinB, solo] }],
    ["w2", { instances: [{ instance: "dev-1", home: "/other/agents/dev/instances/dev-1" }] }],
  ]));
  // exact home qualifier → precisely that instance (privileged routes:
  // the home a start or restart launches must never be the twin's)
  assert.equal(findInstance("dev-1", "w1", twinA.home), twinA);
  assert.equal(findInstance("dev-1", "w1", twinB.home), twinB);
  // bare name with an intra-workspace twin → AMBIGUOUS sentinel, and the
  // route helper turns it into a 409 with a stable code (never 404, never
  // an arbitrary first-match pick)
  assert.equal(findInstance("dev-1", "w1"), findInstance.AMBIGUOUS);
  const r = resolveInstanceOr("dev-1", "w1");
  assert.equal(r.error.status, 409);
  assert.equal(r.error.body.code, "E_INSTANCE_AMBIGUOUS");
  // unique bare name still resolves (legacy path unbroken)
  assert.equal(resolveInstanceOr("solo", "w1").inst, solo);
  // ws scoping still confines resolution — w2's dev-1 is unique THERE
  assert.equal(findInstance("dev-1", "w2").home, "/other/agents/dev/instances/dev-1");
  // unknown → 404 payload
  assert.equal(resolveInstanceOr("ghost", "w1").error.status, 404);
  // home qualifier that matches nothing → 404, not a fallback to name-only
  assert.equal(resolveInstanceOr("dev-1", "w1", "/nope").error.status, 404);
});
