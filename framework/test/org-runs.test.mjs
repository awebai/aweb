import "../scripts/test-file-tmpdir.mjs";
// The automations of an organisation that this machine runs, and their runs, as the native client reports them
// (lib/org-runs.mjs; docs/automation-runs.md). The entries are those that the applied file gives.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const O = await import("../lib/org-automations.mjs");
const S = await import("../lib/schedule.mjs");
const T = await import("../lib/triggers.mjs");
const { orgRuns } = await import("../lib/org-runs.mjs");
const { serviceSubject } = await import("../lib/pair-hook.mjs");
const { parseOrgDefinition } = await import("../lib/org-definition.mjs");
const { parseRepoRef } = await import("../lib/remote.mjs");

const COMMIT = "c".repeat(40), ANA = "did:aw:2CiZ88hVF4JuQim8nnSuyeiV2HF2", KEY = "did:key:z6MkOats", GRANT = "0f8b6a2e-1111-4222-8333-944445555666";
const FILE = `organization: acme.test
teams:
  admin: {}
  product:
    souls: [librarian]
    machines: { build-1: {} }
    repositories: [github.com/acme/web, github.com/acme/api]
    permanent-agents: { desk: { soul: librarian, owner: ${ANA} } }
    automations:
      nightly: { soul: librarian, owner: ${ANA}, runs: build-1, schedule: "0 6 * * *" }
      review: { soul: librarian, owner: ${ANA}, runs: build-1, on: pull_request.opened }
      kept: { permanent-agent: desk, runs: build-1 }
`;

async function deployment(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "org-runs-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { definition, problems } = parseOrgDefinition(Buffer.from(FILE));
  assert.deepEqual(problems ?? [], []);
  const found = O.orgAutomationEntries({ organization: "acme.test", commit: COMMIT, definition }, { origin: null, tz: "Europe/Madrid", parseRepoRef });
  for (const kind of [T.triggerKind(), S.scheduleKind({ dep: dir })]) for (const a of found.byKind[kind.kind]) {
    a.definition = await kind.expand(a);
    a.placement = { runsHere: true, reason: null, enabledHere: true };
    a.soulDescription = "Keeps the knowledge\nin order.";
  }
  const state = (jobs, triggers = {}) => {
    mkdirSync(S.stateDir(dir), { recursive: true });
    writeFileSync(join(S.stateDir(dir), "state.json"), JSON.stringify({ jobs: Object.fromEntries(Object.entries(jobs).map(([id, js]) => [S.scheduleStateKey(id), js])) }));
    writeFileSync(join(S.stateDir(dir), "triggers.json"), JSON.stringify({ version: 1, triggers }));
  };
  return { dir, state, ctx: { schedules: found.byKind.schedule, triggers: found.byKind.trigger } };
}

test("what each automation is, and a trigger of two repositories is one", async (t) => {
  const { dir, state, ctx } = await deployment(t);
  state({});
  const { automations, runs } = orgRuns(dir, { ctx });
  assert.deepEqual(runs, []);
  const said = { organization: "acme.test", team: "product", commit: COMMIT, owner: ANA, soul: "librarian", soul_description: "Keeps the knowledge in order.", harness: null };
  assert.deepEqual(automations.sort((a, b) => a.name.localeCompare(b.name)), [
    { ...said, name: "kept", when: { kind: "always" } },
    { ...said, name: "nightly", when: { kind: "schedule", cron: "0 6 * * *", tz: "Europe/Madrid" } },
    { ...said, name: "review", when: { kind: "trigger", event: "opened", repositories: ["github.com/acme/api", "github.com/acme/web"] } },
  ]);
  // One that runs on another machine, or that this one left out, is not its to report.
  ctx.schedules.forEach((a) => { a.placement.runsHere = false; });
  assert.deepEqual(orgRuns(dir, { ctx }).automations.map((a) => a.name), ["review"]);
});

test("each run says who it is, and a start that failed why, and nothing more", async (t) => {
  const { dir, state, ctx } = await deployment(t);
  const at = (minute) => `2026-12-26T05:${String(minute).padStart(2, "0")}:00.000Z`;
  const row = (minute, more) => { const r = { scheduledFor: at(minute), startedAt: at(minute), ...more }; return { ...r, runId: S.runIdOf(r) }; };
  const gone = row(1, { outcome: "ended", endedAt: at(2), who: { agent: KEY }, harness: "codex" });
  const failed = row(3, { outcome: "launch-failed", error: "/Users/ana/secret", errorCode: "E_LAUNCH_EXECUTABLE" });
  const none = [row(4, { outcome: "skipped", reason: "it runs" }), row(5, { outcome: "unknown", error: "?" }), row(6, { outcome: "ended" }), row(7, { outcome: "skipped", errorCode: "E_LIFECYCLE_BUSY" })];
  const { runId: _id, ...running } = row(8, { outcome: "active", who: { agent: `${KEY}2` }, harness: "claude" });
  const web = ctx.triggers.find((e) => e.definition.on.repo.endsWith("/web"));
  state({
    "product/nightly": { recentRuns: [...none, failed, gone], lastRun: running },
    "product/kept": { recentRuns: [row(9, { outcome: "delivered", who: { grant: GRANT }, harness: "pi", stoppedAt: at(10) }), row(11, { outcome: "skipped", errorCode: "E_AUTOMATION_OWNER" })] },
  }, { [web.id]: {
    fired: { "k#12": { at: at(12), event: "opened", number: 12, who: { grant: GRANT }, home: "/Users/ana/secret" }, "k#1": { at: at(0), event: "opened", number: 1 } },
    failures: [{ key: "k#13", at: at(13), attempt: 2, event: "opened", number: 13, code: "E_REMOTE_UNREADABLE", message: "/Users/ana/secret" }],
  } });
  const { automations, runs } = orgRuns(dir, { ctx });
  const pull = (number) => ({ kind: "trigger", event: "opened", subject: `#${number}`, url: `https://github.com/acme/web/pull/${number}` });
  const of = (automation, minute, cause, more) => ({ organization: "acme.test", team: "product", automation, started_at: at(minute), cause, ...more });
  assert.deepEqual(runs.map(({ id, ...run }) => { assert.match(id, /^[0-9a-f]{24}$/); return run; }), [
    of("review", 13, pull(13), { failure: "repository_unreachable", over: true }),
    of("review", 12, pull(12), { grant: GRANT, over: false }),
    of("kept", 11, { kind: "always" }, { failure: "wrong_owner", over: true }),
    of("kept", 9, { kind: "always" }, { grant: GRANT, over: true }),
    of("nightly", 8, { kind: "schedule", at: at(8) }, { agent: `${KEY}2`, over: false }),
    of("nightly", 3, { kind: "schedule", at: at(3) }, { failure: "harness_missing", over: true }),
    of("nightly", 1, { kind: "schedule", at: at(1) }, { agent: KEY, over: true }),
  ]);
  assert.equal(new Set(runs.map((r) => r.id)).size, runs.length);
  assert.deepEqual(automations.map((a) => [a.name, a.harness]).sort(), [["kept", "pi"], ["nightly", "claude"], ["review", null]]);
  assert.doesNotMatch(JSON.stringify({ automations, runs }), /secret/);
  assert.deepEqual(orgRuns(dir, { ctx }), { automations, runs }, "a run keeps its id");
});

test("a home says who its agent is for the service", (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "org-runs-who-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "01-result.json"), seat = { "aweb.messaging": { v: 1, steps: { create: { state: "done", result: { path } } } } };
  assert.equal(serviceSubject(seat), null);
  writeFileSync(path, JSON.stringify({ seat: { did_key: KEY } }));
  assert.deepEqual(serviceSubject(seat), { agent: KEY });
  assert.deepEqual(serviceSubject({ "aweb.messaging": { kind: "permanent-run", grant_id: GRANT } }), { grant: GRANT });
  for (const none of [{ "aweb.messaging": { kind: "permanent-run" } }, { "aweb.messaging": { steps: { create: { state: "unstarted" } } } }, {}, undefined]) assert.equal(serviceSubject(none), null);
});

test("runs of several automations that one tick starts are several runs", async (t) => {
  const { dir, ctx } = await deployment(t);
  const before = process.env.OATS_HOME_DIR;
  process.env.OATS_HOME_DIR = join(dir, "host");
  t.after(() => { if (before === undefined) delete process.env.OATS_HOME_DIR; else process.env.OATS_HOME_DIR = before; });
  const nightly = ctx.schedules.find((a) => a.name === "nightly"), pointer = nightly.origin.pointer.replace("nightly", "weekly");
  ctx.schedules.push({ ...nightly, id: "product/weekly", name: "weekly", origin: { ...nightly.origin, pointer } });
  const refused = () => { throw Object.assign(new Error("no"), { code: "E_AUTOMATION_OWNER" }); };
  // 06:00 in Madrid; the one that is always on is due as well.
  S.tickWorkspace(dir, { now: new Date("2026-09-07T04:00:10Z"), io: { spawn: refused, makePermanentHome: refused }, reg: { maxConcurrent: 5 }, wsList: [dir], ctx });
  const { runs } = orgRuns(dir, { ctx });
  assert.deepEqual(runs.map((r) => r.automation).sort(), ["kept", "nightly", "weekly"]);
  assert.equal(new Set(runs.map((r) => r.id)).size, 3);
});
