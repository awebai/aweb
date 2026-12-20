import "../scripts/test-file-tmpdir.mjs";
// Workspace triggers and schedules (kernel 0.29.0, docs/design/2026-09-26-okf-knowledge-operations.md
// §2.3a): declared in Git in a confirmed member, discovered by `oats sync` into a snapshot, and run
// ONLY on the host named by runsOn, logged in (gh) as owner. Each kind keeps its own module, its own
// file contract and its own opt-out list; lib/automations.mjs holds what they share. A fake `gh` on
// PATH answers `api user` and the PR poll; spawns are real children with --no-launch.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import YAML from "yaml";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { validateLocal } from "../lib/workspace.mjs";

const A = await import("../lib/automations.mjs");
const T = await import("../lib/triggers.mjs");
const S = await import("../lib/schedule.mjs");
const ok = (r, what) => { assert.equal(r.status, 0, `${what}: ${r.stdout}${r.stderr}`); const j = r.json(); assert.equal(j.ok, true, `${what}: ${r.stdout}`); return j.result; };
const fails = (r, code, what) => { const j = r.json(); assert.equal(j.ok, false, `${what}: ${r.stdout}${r.stderr}`); assert.equal(j.error.code, code, `${what}: ${r.stdout}`); return j.error; };
const KINDS = [T.triggerKind(), S.scheduleKind({ dep: "/dep" })];

const REPO = "github.com/acme/knowledge";
const pr = (number) => ({ number, html_url: `https://github.com/acme/knowledge/pull/${number}`, title: "t", body: "", draft: false, head: { sha: `${number}`.padEnd(40, "a"), ref: `h-${number}` }, base: { ref: "main" }, labels: [{ name: "okf-harvest" }], created_at: `2026-09-26T10:0${number}:00Z`, updated_at: `2026-09-26T11:0${number}:00Z` });

/** A fake `gh`: `api user` answers <dir>/login (exit 1 when absent), the pulls poll <dir>/pulls.json. */
function fakeGh(dir) {
  const bin = join(dir, "bin"); mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "gh"), `#!/bin/sh
echo "$*" >> "${dir}/calls.log"
case "$*" in
  "api user"*) [ -f "${dir}/login" ] || { echo "HTTP 401: Bad credentials" >&2; exit 1; }; cat "${dir}/login"; exit 0 ;;
  *"/pulls"*) cat "${dir}/pulls.json"; exit 0 ;;
esac
echo "unexpected gh $*" >&2; exit 2
`);
  chmodSync(join(bin, "gh"), 0o755);
  writeFileSync(join(dir, "pulls.json"), "[]");
  return { dir, bin, login: (l) => (l === null ? rmSync(join(dir, "login"), { force: true }) : writeFileSync(join(dir, "login"), `${l}\n`)), pulls: (list) => writeFileSync(join(dir, "pulls.json"), JSON.stringify(list)), calls: () => (existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").trim().split("\n") : []) };
}

const trigger = { kind: "oats-trigger", schemaVersion: 1, description: "Review harvest PRs", runsOn: "kb-host", owner: "github.com/kb-bot",
  on: { source: "github.pull_request", repo: REPO, events: ["opened"], labels: ["okf-harvest"], poll: "2m" },
  spawn: { soul: "reviewer", purpose: "review-pr-{number}", task: "Review {repo}#{number} ({url})." } };
const schedule = { kind: "oats-schedule", schemaVersion: 1, runsOn: "kb-host", owner: "github.com/kb-bot", run: "spawn", cron: "0 7 * * *", tz: "UTC", agent: "reviewer", task: "Write the nightly digest." };

// The named host trusts every workspace automation placed on it (0.30 automations.trust).
function fixture({ local = { host: { name: "kb-host" }, automations: { trust: "*" } }, files = {} } = {}) {
  const fx = v2Deployment({
    name: "acme",
    souls: { reviewer: {} },
    local,
    files: {
      "oats-triggers/kb-review.yaml": { yaml: trigger },
      "ops/nightly.oats-schedule.yaml": { yaml: schedule },
      // Not candidates: never scanned, or not following the naming rule.
      "node_modules/x/stray.oats-trigger.yaml": { yaml: trigger },
      "docs/readme.yaml": "a: 1\n",
      ...files,
    },
  });
  fx.gh = fakeGh(join(fx.base, "gh"));
  fx.gh.login("kb-bot");
  fx.env.PATH = `${fx.gh.bin}:${fx.env.PATH}`;
  fx.setLocal = (extra) => writeFileSync(join(fx.dep, "oats-local.yaml"), YAML.stringify({ schemaVersion: 2, workspace: fx.ref, ...extra }));
  /** In process, as the host tick runs it: the fake gh on PATH, until the work has ended (an
   *  asynchronous `fn` goes on after it has returned its promise). */
  fx.inGh = (fn) => fx.inEnv(async () => { const path = process.env.PATH; process.env.PATH = fx.env.PATH; try { return await fn(); } finally { process.env.PATH = path; } });
  return fx;
}

test("fx.inGh keeps the fake gh first on PATH until the work it was given has ended, then gives PATH back", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  const before = process.env.PATH;
  const first = () => process.env.PATH.split(":")[0];
  const seen = await fx.inGh(async () => {
    const atStart = first();
    await new Promise((resolve) => setImmediate(resolve)); // the work goes on after the wrapper has its promise
    return [atStart, first()];
  });
  assert.deepEqual(seen, [fx.gh.bin, fx.gh.bin], "for the whole of an asynchronous work, not only up to its first await");
  assert.equal(process.env.PATH, before, "and PATH is the worker's again when the work has ended");
  await assert.rejects(fx.inGh(async () => { await null; throw new Error("fixture failure"); }), /fixture failure/);
  assert.equal(process.env.PATH, before, "also when the work fails");
  assert.equal(await fx.inGh(() => first()), fx.gh.bin, "a synchronous work as before");
});

test("the file contract: where a trigger or schedule file is, its self-describing header, and each kind's own body", () => {
  assert.deepEqual(A.candidateOf("oats-triggers/a.yaml", KINDS), { kind: "trigger", stem: "a" });
  assert.deepEqual(A.candidateOf("oats-schedules/sub/b.yml", KINDS), { kind: "schedule", stem: "b" });
  assert.deepEqual(A.candidateOf("services/billing/nightly.oats-schedule.yaml", KINDS), { kind: "schedule", stem: "nightly" });
  assert.deepEqual(A.candidateOf("x.oats-trigger.yml", KINDS), { kind: "trigger", stem: "x" });
  for (const p of ["oats-package/oats-triggers/a.yaml", "node_modules/p/a.oats-trigger.yaml", ".git/a.oats-schedule.yaml", "triggers/a.yaml", "oats-triggers/readme.md", "a.oats-trigger.json"]) assert.equal(A.candidateOf(p, KINDS), null, p);

  const parse = (kind, doc, path = `oats-${kind}s/x.yaml`) => A.parseAutomationFile(KINDS.find((k) => k.kind === kind), { stem: "x", path, bytes: Buffer.from(YAML.stringify(doc)), member: "kb", repoKey: "github.com/acme/kb", commit: "c".repeat(40) });
  const t = parse("trigger", trigger).entry;
  assert.deepEqual([t.kind, t.id, t.name, t.runsOn, t.owner, t.origin.kind], ["trigger", "kb/x", "x", "kb-host", "github.com/kb-bot", "workspace"]);
  assert.equal(parse("trigger", { ...trigger, id: "named" }).entry.id, "kb/named", "id: wins over the stem");
  assert.deepEqual(parse("trigger", { kind: "oats-trigger", schemaVersion: 1, runsOn: "h", owner: "github.com/o", from: "oats.okf:harvest-review", set: { repo: REPO, teams: ["okf", "global"] } }).entry.source, { from: "oats.okf:harvest-review", set: { repo: REPO, teams: "okf,global" } });
  assert.equal(parse("schedule", schedule).entry.source.definition.kind, "spawn");
  const problem = (kind, doc, field) => { const r = parse(kind, doc); assert.equal(r.problem?.code, "E_AUTOMATION_SCHEMA", JSON.stringify(doc)); if (field) assert.match(r.problem.path, new RegExp(`#/${field}$`)); return r.problem; };
  assert.match(problem("trigger", schedule, "kind").message, /kind must be "oats-trigger"/, "a schedule file in oats-triggers/ is the wrong kind, never silently read");
  problem("trigger", { ...trigger, kind: undefined }, "kind");
  problem("trigger", { ...trigger, schemaVersion: 2 }, "schemaVersion");
  problem("trigger", { ...trigger, runsOn: undefined }, "runsOn");
  problem("trigger", { ...trigger, owner: "kb-bot" }, "owner");
  problem("trigger", { ...trigger, cron: "* * * * *" }, "cron");
  problem("schedule", { ...schedule, on: {} }, "on");
  problem("trigger", { ...trigger, from: "a:b" }, "from");
  assert.match(problem("schedule", { ...schedule, run: "wake" }, "run").message, /declare it locally/);
});

test("workspace schedule IDs accept 100 characters in the header, expansion and qualified lookup", () => {
  const fx = fixture();
  try {
    const desc = S.scheduleKind({ dep: fx.dep });
    const parse = (id, kind = "schedule", explicit = true) => A.parseAutomationFile(kind === "schedule" ? desc : T.triggerKind(), {
      stem: id, path: `oats-${kind}s/${id}.yaml`, member: "kb", repoKey: REPO, commit: "c".repeat(40),
      bytes: Buffer.from(YAML.stringify({ ...(kind === "schedule" ? { ...schedule, run: "command", agent: undefined, task: undefined, argv: ["oats", "status"] } : trigger), ...(explicit ? { id } : {}) })),
    });
    for (const explicit of [true, false]) {
      const id = "s".repeat(100), entry = parse(id, "schedule", explicit).entry;
      assert.ok(entry);
      entry.definition = S.validateWorkspaceSchedule(fx.dep, entry);
      entry.placement = { runsHere: true };
      assert.equal(S.describe(fx.dep, `kb/${id}`, {}, { ctx: { schedules: [entry] } }).id, `kb/${id}`);
      assert.equal(parse("s".repeat(101), "schedule", explicit).problem.code, "E_AUTOMATION_SCHEMA");
    }
    assert.ok(parse("t".repeat(40), "trigger").entry, "trigger contract unchanged");
    assert.equal(parse("t".repeat(41), "trigger").problem.code, "E_AUTOMATION_SCHEMA");
  } finally { fx.cleanup(); }
});

test("oats sync discovers a member's triggers and schedules into one snapshot, kept per kind; the problems are named", async (t) => {
  const fx = fixture({ files: {
    "oats-triggers/broken.yaml": { yaml: schedule },
    "misc/dup.oats-trigger.yaml": { yaml: { ...trigger, id: "kb-review" } },
  } });
  t.after(() => fx.cleanup());
  const sync = ok(fx.cli(["sync", "--json"]), "sync");
  assert.deepEqual([sync.automations.triggers, sync.automations.schedules], [1, 1]);
  const codes = sync.problems.map((p) => [p.code, p.path]).sort();
  assert.deepEqual(codes, [["E_AUTOMATION_DUPLICATE", "oats-triggers/kb-review.yaml"], ["E_AUTOMATION_SCHEMA", "oats-triggers/broken.yaml#/kind"]].sort(), JSON.stringify(sync.problems));
  const snap = A.readSnapshot(fx.dep);
  assert.deepEqual(snap.triggers.map((a) => a.id), ["ws/kb-review"]);
  assert.equal(snap.triggers[0].origin.path, "misc/dup.oats-trigger.yaml", "the first path (sorted) is listed; the duplicate is reported");
  assert.deepEqual(snap.schedules.map((a) => [a.id, a.origin.path]), [["ws/nightly", "ops/nightly.oats-schedule.yaml"]]);
  assert.ok(snap.members[fx.key].candidates.every((p) => !p.startsWith("node_modules/")));
  const status = ok(fx.cli(["workspace", "status", "--json"]), "workspace status").automations;
  assert.deepEqual(status.rows.map((r) => [r.kind, r.id, r.runsHere]), [["trigger", "ws/kb-review", true], ["schedule", "ws/nightly", true]]);
});

test("the list rows (the Desktop's contract): a trigger and a schedule each answer who, where, the soul, the prompt verbatim and when", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const tl = ok(fx.cli(["trigger", "list", "--json"]), "trigger list");
  assert.equal(tl.host.name, "kb-host");
  const tr = tl.triggers.find((r) => r.id === "ws/kb-review");
  assert.deepEqual({ kind: tr.kind, qualifiedId: tr.qualifiedId, name: tr.name, owner: tr.owner, runsOn: tr.runsOn, runsHere: tr.runsHere, reason: tr.reason, enabledHere: tr.enabledHere, task: tr.task, teams: tr.teams },
    { kind: "trigger", qualifiedId: "ws/kb-review", name: "kb-review", owner: "github.com/kb-bot", runsOn: "kb-host", runsHere: true, reason: null, enabledHere: true, task: "Review {repo}#{number} ({url}).", teams: [] });
  // Where to open it: the web URL (github.com only; this fixture's remote is a local path) and this
  // machine's clone of the member (the convention clone, <deployment>/<member>).
  assert.deepEqual({ ...tr.origin, commit: typeof tr.origin.commit }, { kind: "workspace", repoKey: fx.key, path: "oats-triggers/kb-review.yaml", commit: "string", url: null, localPath: join(fx.member, "oats-triggers/kb-review.yaml") });
  assert.deepEqual(A.originLinks({ kind: "workspace", repoKey: "github.com/acme/knowledge", path: "oats-triggers/x.yaml", commit: "abc123" }, () => null),
    { url: "https://github.com/acme/knowledge/blob/abc123/oats-triggers/x.yaml", localPath: null });
  assert.deepEqual(A.originLinks({ kind: "workspace", repoKey: "gitlab.com/acme/knowledge", path: "x.oats-trigger.yaml", commit: "abc123" }, () => { throw new Error("not a clone of it"); }), { url: null, localPath: null });
  // Who this host's gh is on each GitHub host the rows name, and the host scheduler, on BOTH lists.
  assert.deepEqual(tl.host.ghUser, { "github.com": "kb-bot" });
  for (const k of ["installed", "active", "registered", "lastTick", "maxConcurrent"]) assert.ok(k in tl.scheduler, `trigger list scheduler.${k}`);
  assert.deepEqual(tr.soul, { name: "reviewer", origin: { kind: "member", repoKey: fx.key, member: "ws" } });
  assert.equal(tr.on.repo, REPO);
  const sl = ok(fx.cli(["schedule", "list", "--json"]), "schedule list");
  const sr = sl.schedules.find((r) => r.qualifiedId === "ws/nightly");
  assert.deepEqual({ id: sr.id, name: sr.name, kind: sr.kind, cron: sr.cron, tz: sr.tz, runsHere: sr.runsHere, task: sr.task, soul: sr.soul?.name }, { id: "ws/nightly", name: "nightly", kind: "spawn", cron: "0 7 * * *", tz: "UTC", runsHere: true, task: "Write the nightly digest.", soul: "reviewer" });
  assert.match(sr.nextDue, /T07:00:00/);
  assert.equal(sl.schedules.some((r) => r.kind === "trigger"), false, "a schedule listing never carries a trigger");
  assert.equal(sl.triggers.count, 1);
  assert.deepEqual(sl.host.ghUser, { "github.com": "kb-bot" });
  for (const k of ["installed", "active", "registered", "lastTick", "maxConcurrent"]) assert.ok(k in sl.scheduler, `schedule list scheduler.${k}`);
  assert.equal(sr.origin.localPath, join(fx.member, "ops/nightly.oats-schedule.yaml"));
  // A local schedule keeps its bare id (the 0.28 contract); its qualified form is qualifiedId.
  const mine = ok(fx.cli(["schedule", "add", "mine", "--spec-json", JSON.stringify({ kind: "command", cron: "0 8 * * *", tz: "UTC", cwd: fx.dep, argv: ["oats", "status"] }), "--json"]), "add local").schedule;
  assert.deepEqual([mine.id, mine.qualifiedId, mine.name, mine.origin.kind, mine.runsHere, mine.owner], ["mine", "local/mine", "mine", "local", true, null]);
  assert.deepEqual(mine.origin, { kind: "local", path: "oats-schedules.json", url: null, localPath: join(fx.dep, "oats-schedules.json") });
  // gh logged out: the host's login is null, never an error in the listing.
  fx.gh.login(null);
  assert.deepEqual(ok(fx.cli(["trigger", "list", "--json"]), "trigger list, logged out").host.ghUser, { "github.com": null });
});

test("spawn.launchConfig (a trigger) and launchConfig (a spawn schedule) start the soul on that launch configuration; a template may set it", async (t) => {
  const fx = fixture({
    local: { host: { name: "kb-host" }, automations: { trust: "*" }, "launch-configs": { fast: { harness: "claude", model: "sonnet" } } },
    files: {
      "oats-triggers/kb-review.yaml": { yaml: { ...trigger, spawn: { ...trigger.spawn, launchConfig: "fast" } } },
      "ops/nightly.oats-schedule.yaml": { yaml: { ...schedule, launchConfig: "fast" } },
    },
  });
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  assert.equal(ok(fx.cli(["trigger", "list", "--json"]), "trigger list").triggers[0].launchConfig, "fast");
  assert.equal(ok(fx.cli(["schedule", "list", "--json"]), "schedule list").schedules.find((r) => r.qualifiedId === "ws/nightly").launchConfig, "fast");
  fx.gh.pulls([pr(1)]);
  const ctx = () => fx.inGh(() => S.scopeAutomations(fx.dep, {}));
  const fired = await fx.inGh(async () => T.tickTriggers(fx.dep, { now: new Date("2026-09-26T12:00:00Z"), io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(fired.map((r) => r.action), ["fired"], JSON.stringify(fired));
  const ran = await fx.inGh(async () => S.tickWorkspace(fx.dep, { now: new Date("2026-09-27T07:00:10Z"), io: { noLaunch: true }, reg: { maxConcurrent: 4, workspaces: [fx.dep] }, wsList: [fx.dep], ctx: await ctx() }));
  assert.deepEqual(ran.map((r) => r.action), ["launched"], JSON.stringify(ran));
  const homes = [T.liveTriggerInstances(fx.dep, "ws/kb-review")[0].home, ok(fx.cli(["schedule", "show", "ws/nightly", "--json"]), "show").schedule.lastRun.home];
  for (const home of homes) {
    const meta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
    assert.deepEqual([meta.harness, meta.model], ["claude", "sonnet"], `${home}: started on launch config fast`);
  }
  // A launch configuration name is a name, never a flag or a path.
  assert.throws(() => T.validateTrigger({ id: "x", kind: "trigger", on: trigger.on, spawn: { ...trigger.spawn, launchConfig: "--yolo" } }), /spawn\.launchConfig/);
});

test("oats schedule test <id>: placement, whether the soul resolves (a spawn preview) and the next due; it spawns nothing", async (t) => {
  const fx = fixture({ files: { "ops/ghost.oats-schedule.yaml": { yaml: { ...schedule, agent: "ghost" } } } });
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const instances = () => (existsSync(join(fx.root, "reviewer", "instances")) ? readdirSync(join(fx.root, "reviewer", "instances")) : []);
  const here = ok(fx.cli(["schedule", "test", "ws/nightly", "--json"]), "test here").test;
  assert.deepEqual({ ...here, nextDue: typeof here.nextDue, soul: { ...here.soul, origin: undefined } }, {
    id: "ws/nightly", qualifiedId: "ws/nightly", kind: "spawn",
    placement: { runsHere: true, reason: null, enabledHere: true, runsOn: "kb-host", owner: "github.com/kb-bot", host: "kb-host" },
    soul: { name: "reviewer", origin: undefined, resolves: true, error: null }, nextDue: "string", spawned: false, problems: [], ok: true,
  });
  assert.match(here.nextDue, /T07:00:00/);
  const ghost = ok(fx.cli(["schedule", "test", "ws/ghost", "--json"]), "test ghost").test;
  assert.deepEqual([ghost.ok, ghost.soul.resolves, ghost.soul.error.code], [false, false, "E_SOUL_UNKNOWN"], JSON.stringify(ghost));
  fx.setLocal({ host: { name: "laptop" } });
  const there = ok(fx.cli(["schedule", "test", "ws/nightly", "--json"]), "test elsewhere").test;
  assert.deepEqual([there.ok, there.placement.runsHere, there.placement.reason], [false, false, "assigned-elsewhere"]);
  assert.match(there.problems.join("\n"), /does not run on this host \(assigned-elsewhere/);
  assert.deepEqual(instances(), [], "a test spawns nothing");
  fails(fx.cli(["schedule", "test", "ws/nope", "--json"]), "E_SCHEDULE_UNKNOWN", "unknown");
});

test("placement: runsOn names the host and owner the gh account; otherwise host-unnamed, assigned-elsewhere or owner-mismatch", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const row = () => ok(fx.cli(["trigger", "show", "ws/kb-review", "--json"]), "show").trigger;
  assert.deepEqual([row().runsHere, row().reason], [true, null]);
  fx.gh.login("someone-else");
  assert.deepEqual([row().runsHere, row().reason], [false, "owner-mismatch"]);
  assert.match(row().reasonDetail, /logged in as github\.com\/someone-else/);
  fx.gh.login(null);
  assert.equal(row().reason, "owner-mismatch", "gh not logged in: nothing runs");
  fx.gh.login("KB-Bot");
  assert.equal(row().runsHere, true, "a login compares case-insensitively");
  fx.setLocal({ host: { name: "laptop" } });
  assert.deepEqual([row().runsHere, row().reason], [false, "assigned-elsewhere"]);
  fx.setLocal({});
  assert.deepEqual([row().runsHere, row().reason], [false, "host-unnamed"]);
  const test = ok(fx.cli(["trigger", "test", "ws/kb-review", "--json"]), "test");
  assert.equal(test.ok, false);
  assert.equal(test.placement.reason, "host-unnamed");
  assert.match(test.problems[0], /not run on this host \(host-unnamed\)/);
});

test("0.30 automations.trust: a placed automation runs only when this host trusts it; untrusted is listed, reported by the tick and warned in workspace status with the line to add; '*' admits all; a stale entry warns; the committed workspace file refuses the key", async (t) => {
  const fx = fixture({ local: { host: { name: "kb-host" } } });
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const trig = () => ok(fx.cli(["trigger", "show", "ws/kb-review", "--json"]), "show").trigger;
  const sched = () => ok(fx.cli(["schedule", "show", "ws/nightly", "--json"]), "show").schedule;
  const status = () => ok(fx.cli(["workspace", "status", "--json"]), "status");
  const trustWarnings = () => status().warnings.filter((w) => w.code.startsWith("automation-"));
  // No trust: matched on host and owner, and still nothing runs.
  assert.deepEqual([trig().runsHere, trig().reason], [false, "untrusted"]);
  assert.deepEqual([sched().runsHere, sched().reason], [false, "untrusted"]);
  assert.match(trig().reasonDetail, /declared for this host, not trusted here; to run it, add the line "- ws\/kb-review" under automations: trust: in oats-local\.yaml/);
  assert.deepEqual(trustWarnings().map((w) => [w.code, w.kind, w.id, w.remedy]), [
    ["automation-untrusted", "trigger", "ws/kb-review", 'add the line "- ws/kb-review" under automations: trust: in oats-local.yaml'],
    ["automation-untrusted", "schedule", "ws/nightly", 'add the line "- ws/nightly" under automations: trust: in oats-local.yaml']]);
  assert.equal(status().automations.rows.find((r) => r.id === "ws/kb-review").reason, "untrusted");
  const human = fx.cli(["workspace", "status"]);
  assert.match(human.stdout, /automation-untrusted {2}trigger ws\/kb-review is declared for this host .* but not trusted here, so it does not run\n {4}add the line "- ws\/kb-review"/);
  // The tick never runs it, and says so (it is this host's to decide).
  fx.gh.pulls([pr(1)]);
  const ctx = () => fx.inGh(() => S.scopeAutomations(fx.dep, {}));
  const now = new Date("2026-09-26T12:00:00Z");
  const untrusted = await fx.inGh(async () => T.tickTriggers(fx.dep, { now, io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(untrusted.map((r) => [r.trigger, r.action, r.reason]), [["ws/kb-review", "not-here", "untrusted"]]);
  assert.deepEqual(T.liveTriggerInstances(fx.dep, "ws/kb-review"), []);
  const due = new Date("2026-09-27T07:00:10Z");
  const ran = await fx.inGh(async () => S.tickWorkspace(fx.dep, { now: due, io: { noLaunch: true }, reg: { maxConcurrent: 4, workspaces: [fx.dep] }, wsList: [fx.dep], ctx: await ctx() }));
  assert.deepEqual(ran.filter((r) => r.action === "launched"), []);
  // A trust entry admits exactly that automation; one naming nothing is a warning.
  fx.setLocal({ host: { name: "kb-host" }, automations: { trust: ["ws/kb-review", "ws/gone"] } });
  assert.deepEqual([trig().runsHere, trig().reason], [true, null]);
  assert.deepEqual([sched().runsHere, sched().reason], [false, "untrusted"]);
  assert.deepEqual(trustWarnings().map((w) => [w.code, w.id ?? w.entry]), [["automation-untrusted", "ws/nightly"], ["automation-trust-stale", "ws/gone"]]);
  const fired = await fx.inGh(async () => T.tickTriggers(fx.dep, { now: new Date("2026-09-26T13:00:00Z"), io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(fired.map((r) => [r.trigger, r.action]), [["ws/kb-review", "fired"]]);
  // '*' admits every automation placed here; the opt-out still wins on top.
  fx.setLocal({ host: { name: "kb-host" }, automations: { trust: "*" }, schedules: { disabled: ["ws/nightly"] } });
  assert.deepEqual([trig().runsHere, trig().reason], [true, null]);
  assert.deepEqual([sched().runsHere, sched().reason, sched().enabledHere], [false, null, false]);
  assert.deepEqual(trustWarnings(), []);
  // Trust is a host fact: the committed workspace file refuses the key.
  const wsFile = join(fx.member, "oats-workspace.yaml");
  fx.commit({ "oats-workspace.yaml": { yaml: { ...YAML.parse(readFileSync(wsFile, "utf8")), automations: { trust: "*" } } } }, "trust in the workspace file");
  const refused = fails(fx.cli(["sync", "--json"]), "E_WORKSPACE_SCHEMA", "a committed automations key");
  assert.match(JSON.stringify(refused), /automations/);
});

test("each kind keeps its own opt-out: trigger disable writes triggers.disabled, schedule disable schedules.disabled; Git-defined ones are never edited or removed here", async (t) => {
  const fx = fixture({ files: { "oats-schedules/kb-review.yaml": { yaml: schedule } } });
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const off = ok(fx.cli(["trigger", "disable", "ws/kb-review", "--json"]), "disable").trigger;
  assert.deepEqual([off.enabledHere, off.runsHere], [false, false]);
  let local = YAML.parse(readFileSync(join(fx.dep, "oats-local.yaml"), "utf8"));
  assert.deepEqual(local.triggers, { disabled: ["ws/kb-review"] });
  assert.equal(local.schedules, undefined);
  assert.equal(ok(fx.cli(["schedule", "show", "ws/kb-review", "--json"]), "schedule of the same id").schedule.enabledHere, true, "the schedule named kb-review is a different automation");
  ok(fx.cli(["schedule", "disable", "ws/nightly", "--json"]), "schedule disable");
  local = YAML.parse(readFileSync(join(fx.dep, "oats-local.yaml"), "utf8"));
  assert.deepEqual([local.triggers.disabled, local.schedules.disabled], [["ws/kb-review"], ["ws/nightly"]]);
  assert.equal(ok(fx.cli(["trigger", "enable", "ws/kb-review", "--json"]), "enable").trigger.runsHere, true);
  assert.equal(YAML.parse(readFileSync(join(fx.dep, "oats-local.yaml"), "utf8")).triggers, undefined, "the emptied list goes away");
  fails(fx.cli(["trigger", "remove", "ws/kb-review", "--json"]), "E_AUTOMATION_WORKSPACE", "remove a Git-defined trigger");
  fails(fx.cli(["schedule", "remove", "ws/nightly", "--json"]), "E_AUTOMATION_WORKSPACE", "remove a Git-defined schedule");
  fails(fx.cli(["schedule", "update", "ws/nightly", "--spec-json", JSON.stringify(schedule), "--json"]), "E_AUTOMATION_WORKSPACE", "update a Git-defined schedule");
  fails(fx.cli(["trigger", "show", "ws/nope", "--json"]), "E_TRIGGER_UNKNOWN", "unknown");
  fails(fx.cli(["schedule", "show", "../x", "--json"]), "E_BAD_ARGS", "malformed");
});

for (const length of [41, 100]) {
  test(`qualified schedule ID length ${length} persists through CLI opt-out and named trust placement`, (t) => {
    const id = "s".repeat(length), qid = `ws/${id}`;
    const fx = fixture({ files: { "oats-schedules/long.yaml": { yaml: { ...schedule, id, purpose: "digest" } } } });
    t.after(() => fx.cleanup());
    ok(fx.cli(["sync", "--json"]), "discover committed long schedule");
    const localPath = join(fx.dep, "oats-local.yaml");
    const local = () => YAML.parse(readFileSync(localPath, "utf8"));
    const row = () => ok(fx.cli(["schedule", "show", qid, "--json"]), "show long schedule").schedule;
    assert.equal(row().runsHere, true, JSON.stringify(row()));
    const disabled = ok(fx.cli(["schedule", "disable", qid, "--json"]), "disable long schedule").schedule;
    assert.deepEqual([disabled.enabledHere, disabled.runsHere], [false, false]);
    assert.deepEqual(local().schedules.disabled, [qid]);
    assert.deepEqual(validateLocal(local()), [], "CLI persists valid host config");
    const enabled = ok(fx.cli(["schedule", "enable", qid, "--json"]), "enable long schedule").schedule;
    assert.deepEqual([enabled.enabledHere, enabled.runsHere], [true, true]);
    assert.equal(local().schedules, undefined);

    fx.setLocal({ host: { name: "kb-host" } });
    assert.deepEqual([row().runsHere, row().reason], [false, "untrusted"]);
    fx.setLocal({ host: { name: "kb-host" }, automations: { trust: [qid] } });
    assert.deepEqual(validateLocal(local()), [], "named trust loads through the actual schema");
    assert.equal(row().runsHere, true, "discovered definition, owner and named trust produce real placement");
    ok(fx.cli(["schedule", "disable", qid, "--json"]), "disable while specifically trusted");
    assert.deepEqual(local().automations.trust, [qid], "opt-out preserves the named trust entry");
    assert.equal(row().runsHere, false);
    assert.equal(ok(fx.cli(["schedule", "enable", qid, "--json"]), "restore named placement").schedule.runsHere, true);
  });
}

test("qualified host-list schema retains schedule 101 and trigger 41 refusals, syntax and uniqueness", (t) => {
  const id = "t".repeat(40), qid = `ws/${id}`;
  const fx = fixture({ files: { "oats-triggers/long.yaml": { yaml: { ...trigger, id } } } });
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "discover maximum trigger");
  const localPath = join(fx.dep, "oats-local.yaml");
  ok(fx.cli(["trigger", "disable", qid, "--json"]), "disable maximum trigger");
  assert.deepEqual(YAML.parse(readFileSync(localPath, "utf8")).triggers.disabled, [qid]);
  assert.equal(ok(fx.cli(["trigger", "enable", qid, "--json"]), "enable maximum trigger").trigger.runsHere, true);
  const before = readFileSync(localPath, "utf8");
  const tooLong = `ws/${"s".repeat(101)}`;
  for (const verb of ["disable", "enable"]) {
    fails(fx.cli(["schedule", verb, tooLong, "--json"]), "E_BAD_ARGS", "schedule 101 before mutation");
    assert.equal(readFileSync(localPath, "utf8"), before);
  }
  for (const [kind, invalid] of [["schedule", tooLong], ["trigger", `ws/${"t".repeat(41)}`]]) {
    assert.throws(() => A.setDisabledHere({ deployment: fx.dep, localPath }, kind, invalid, true), { code: "E_WORKSPACE_SCHEMA" });
    assert.equal(readFileSync(localPath, "utf8"), before, "schema refuses before the shared writer mutates config");
  }
  const config = (section, list) => ({ schemaVersion: 2, workspace: fx.ref, [section]: { [section === "automations" ? "trust" : "disabled"]: list } });
  for (const section of ["schedules", "automations", "triggers"]) {
    const max = section === "triggers" ? 40 : 100;
    assert.deepEqual(validateLocal(config(section, [`Member_1.repo/a-${"1".repeat(max - 2)}`])), []);
    for (const bad of [tooLong, "/a", "../a", "ws/a/b", "ws/Upper", "ws/a_1", "ws/", "ws/a b"]) {
      assert.ok(validateLocal(config(section, [bad])).length, `${section} refuses ${bad}`);
    }
    assert.ok(validateLocal(config(section, ["ws/a", "ws/a"])).length, `${section} still requires uniqueness`);
  }
  // Trust is shared by both kinds; allowing a long trust string cannot widen
  // the separate trigger definition parser or its disabled-ID schema.
  assert.deepEqual(validateLocal(config("automations", [`ws/${"t".repeat(41)}`])), []);
  assert.ok(validateLocal(config("triggers", [`ws/${"t".repeat(41)}`])).length);
  const parsed = A.parseAutomationFile(T.triggerKind(), { stem: "t".repeat(41), path: "oats-triggers/too-long.yaml", member: "ws", repoKey: REPO, commit: "c".repeat(40), bytes: Buffer.from(YAML.stringify(trigger)) });
  assert.equal(parsed.problem.code, "E_AUTOMATION_SCHEMA");
});

test("the tick runs what this host runs: a workspace trigger fires under its qualified id; a workspace schedule launches at its minute; another host's are left alone", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  fx.gh.pulls([pr(1)]);
  const ctx = () => fx.inGh(() => S.scopeAutomations(fx.dep, {}));
  const fired = await fx.inGh(async () => T.tickTriggers(fx.dep, { now: new Date("2026-09-26T12:00:00Z"), io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(fired.map((r) => [r.trigger, r.action, r.key]), [["ws/kb-review", "fired", `ws/kb-review:${REPO}#1:opened:2026-09-26T10:01:00Z`]]);
  const [live] = T.liveTriggerInstances(fx.dep, "ws/kb-review");
  assert.equal(JSON.parse(readFileSync(join(live.home, "instance.json"), "utf8")).trigger.id, "ws/kb-review");
  assert.match(readFileSync(join(live.home, "TASK.md"), "utf8"), /OATS trigger "ws\/kb-review"/);

  const due = new Date("2026-09-27T07:00:10Z");
  const ran = await fx.inGh(async () => S.tickWorkspace(fx.dep, { now: due, io: { noLaunch: true }, reg: { maxConcurrent: 4, workspaces: [fx.dep] }, wsList: [fx.dep], ctx: await ctx() }));
  assert.deepEqual(ran.map((r) => [r.id, r.action]), [["ws~nightly", "launched"]], JSON.stringify(ran));
  const row = ok(fx.cli(["schedule", "show", "ws/nightly", "--json"]), "show").schedule;
  assert.equal(row.lastRun.outcome, "launched");
  assert.match(row.lastRun.instance, /^reviewer-nightly-/);

  // Another host: nothing runs, nothing is reported every minute.
  fx.setLocal({ host: { name: "laptop" } });
  fx.gh.pulls([pr(1), pr(2)]);
  const elsewhere = await fx.inGh(async () => T.tickTriggers(fx.dep, { now: new Date("2026-09-26T13:00:00Z"), io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(elsewhere, []);
  // The named host logged in as another account: reported (it is this host's to fix).
  fx.setLocal({ host: { name: "kb-host" }, automations: { trust: "*" } });
  fx.gh.login("someone-else");
  const mismatch = await fx.inGh(async () => T.tickTriggers(fx.dep, { now: new Date("2026-09-26T13:00:00Z"), io: { noLaunch: true }, ctx: await ctx() }));
  assert.deepEqual(mismatch.map((r) => [r.trigger, r.action, r.reason]), [["ws/kb-review", "not-here", "owner-mismatch"]]);
});

test("add --workspace writes the file into a checkout of the member (or prints it); what is written reads back as the same trigger or schedule", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const defFile = join(fx.base, "t.json");
  writeFileSync(defFile, JSON.stringify({ on: trigger.on, spawn: trigger.spawn }));
  const printed = ok(fx.cli(["trigger", "add", "--file", defFile, "--id", "second", "--workspace", "ws", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--json"]), "print");
  assert.equal(printed.written, false, "the deployment directory is not a checkout of the member");
  assert.equal(printed.file.path, "oats-triggers/second.yaml");
  assert.deepEqual(YAML.parse(printed.file.content), { kind: "oats-trigger", schemaVersion: 1, id: "second", runsOn: "kb-host", owner: "github.com/kb-bot", on: trigger.on, spawn: trigger.spawn });
  const wrote = ok(fx.cli(["trigger", "add", "--file", defFile, "--id", "second", "--workspace", "ws", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--dir", fx.member, "--json"]), "write");
  assert.equal(wrote.written, true);
  assert.equal(readFileSync(join(fx.member, "oats-triggers", "second.yaml"), "utf8"), printed.file.content);
  fails(fx.cli(["trigger", "add", "--file", defFile, "--id", "second", "--workspace", "ws", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--dir", fx.member, "--json"]), "E_TRIGGER_EXISTS", "twice");
  const sched = ok(fx.cli(["schedule", "add", "digest", "--spec-json", JSON.stringify({ kind: "spawn", cron: "0 6 * * *", tz: "UTC", agent: "reviewer", task: "Digest." }), "--workspace", "ws", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--dir", fx.member, "--json"]), "schedule add --workspace");
  assert.equal(sched.id, "ws/digest");
  assert.deepEqual(YAML.parse(readFileSync(join(fx.member, "oats-schedules", "digest.yaml"), "utf8")), { kind: "oats-schedule", schemaVersion: 1, id: "digest", runsOn: "kb-host", owner: "github.com/kb-bot", run: "spawn", cron: "0 6 * * *", tz: "UTC", agent: "reviewer", task: "Digest." });
  fails(fx.cli(["trigger", "add", "--file", defFile, "--id", "x", "--workspace", "ws", "--runs-on", "kb-host", "--owner", "nobody", "--json"]), "E_BAD_ARGS", "owner");
  fails(fx.cli(["trigger", "add", "--file", defFile, "--id", "x", "--workspace", "nope", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--json"]), "E_AUTOMATION_MEMBER", "member");
  const bad = join(fx.base, "bad.json");
  writeFileSync(bad, JSON.stringify({ on: trigger.on, spawn: { ...trigger.spawn, task: "Review {title}" } }));
  fails(fx.cli(["trigger", "add", "--file", bad, "--id", "x", "--workspace", "ws", "--runs-on", "kb-host", "--owner", "github.com/kb-bot", "--json"]), "E_TRIGGER_INVALID", "the definition is validated before the file is written");
});

test("the tick refreshes a stale snapshot at most once per interval, keeping the last good one on failure", async (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const local = { workspace: fx.ref, host: { name: "kb-host" }, automations: { trust: "*" } };
  let calls = 0;
  const io = { gh: () => ({ status: 0, stdout: "kb-bot\n" }), refresh: () => { calls++; return { ok: false, error: "remote down" }; } };
  const taken = Date.parse(A.readSnapshot(fx.dep).takenAt);
  const at = (min) => new Date(taken + min * 60_000);
  assert.equal(A.automationContext(fx.dep, { local, io, now: at(5), refresh: true }).refresh, null, "fresh: no refresh");
  const failed = A.automationContext(fx.dep, { local, io, now: at(11), refresh: true });
  assert.deepEqual([failed.refresh.ok, failed.triggers.length, calls], [false, 1, 1], "the last good snapshot keeps serving");
  assert.equal(A.automationContext(fx.dep, { local, io, now: at(12), refresh: true }).refresh, null, "one attempt per interval");
  A.automationContext(fx.dep, { local, io, now: at(22), refresh: true });
  assert.equal(calls, 2);
  const refreshed = ok(fx.cli(["automations", "refresh", "--json"]), "automations refresh");
  assert.deepEqual([refreshed.triggers, refreshed.schedules], [1, 1]);
});

// Re-review B #3: `local/<id>` is this host's own automations (their state, live counts, CLI edits,
// schedule keys); a member repository labelled `local` would collide with them.
test("a member labelled `local` is E_AUTOMATION_DUPLICATE (the name is reserved) and none of its automations are listed", async () => {
  const calls = [];
  const remote = { async listRemoteTree(...a) { calls.push(a); return [{ type: "blob", path: "oats-triggers/kb-review.yaml" }]; }, async readRemoteFile() { throw new Error("not reached"); } };
  const discovery = { members: [{ key: "github.com/acme/local", commit: "c".repeat(40), confirmed: true }] };
  const found = await A.discoverAutomations(discovery, { remote, memberName: (k) => k.split("/").pop(), kinds: [{ kind: "trigger", dir: "oats-triggers" }, { kind: "schedule", dir: "oats-schedules" }] });
  assert.deepEqual(found.problems.map((p) => [p.code, p.repoKey]), [["E_AUTOMATION_DUPLICATE", "github.com/acme/local"]]);
  assert.match(found.problems[0].message, /reserved for this host's own triggers and schedules/);
  assert.deepEqual([found.byKind.trigger, found.byKind.schedule, calls.length], [[], [], 0], "nothing listed; the member's tree is not even read");
});

// Re-review B #4: a workspace command's cwd comes from Git; it must stay inside the deployment.
test("a workspace command schedule's cwd stays inside the deployment: `..` and a symlink out are E_SCHEDULE_INVALID", (t) => {
  const fx = v2Deployment({ name: "acme" }); t.after(fx.cleanup);
  mkdirSync(join(fx.dep, "tools"), { recursive: true });
  symlinkSync(fx.base, join(fx.dep, "out"));
  const spec = (cwd) => ({ name: "sweep", source: { definition: { kind: "command", cron: "0 7 * * *", tz: "UTC", argv: ["oats", "status"], ...(cwd === undefined ? {} : { cwd }) } } });
  assert.equal(S.validateWorkspaceSchedule(fx.dep, spec("tools")).cwd, join(fx.dep, "tools"));
  assert.equal(S.validateWorkspaceSchedule(fx.dep, spec(undefined)).cwd, fx.dep);
  for (const cwd of ["../../..", "tools/../..", "out"]) {
    assert.throws(() => S.validateWorkspaceSchedule(fx.dep, spec(cwd)), (e) => e.code === "E_SCHEDULE_INVALID" && e.field === "cwd" && /leaves the deployment/.test(e.message), cwd);
  }
});

// #1630: under --max-age a status display may reuse a recent gh login, as it reuses heads. An act that places or
// fires an automation never does: with a fresh record present, each one still asks gh.
test("--max-age reuses the gh login for the status display only: a schedule tick and a trigger poll ask gh live", (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const logins = () => fx.gh.calls().filter((c) => c.startsWith("api user")).length;
  const shown = (maxAge) => ok(fx.cli(["workspace", "status", ...(maxAge === null ? [] : ["--max-age", String(maxAge)]), "--json"]), "workspace status");
  const trigger = (ws) => ws.automations.rows.find((r) => r.kind === "trigger");

  const first = shown(60);
  assert.deepEqual([trigger(first).id, trigger(first).runsHere], ["ws/kb-review", true]);
  const recorded = logins();
  assert.equal(recorded, 1, "the display asked gh once and recorded the login");
  const reused = shown(60);
  assert.equal(logins(), recorded, "within --max-age the display reuses the recorded login");
  assert.equal(reused.observation.reused, true);
  assert.deepEqual(trigger(reused), trigger(first));

  // The record is fresh; every act asks.
  ok(fx.cli(["schedule", "tick", "--dry-run", "--json"]), "schedule tick");
  assert.equal(logins(), recorded + 1, "a schedule tick places automations with a live login");
  const poll = fx.cli(["trigger", "poll", "ws/kb-review", "--max-age", "60", "--json"]);
  assert.equal(logins(), recorded + 2, `a trigger poll asks gh live, --max-age or not: ${poll.stdout}${poll.stderr}`);
  // And a display without --max-age, or with 0, asks too.
  shown(null); shown(0);
  assert.equal(logins(), recorded + 4);
});

test("a failed gh login in any status display, with --max-age or without, ends the reuse of the login before it (#1630)", (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const logins = () => fx.gh.calls().filter((c) => c.startsWith("api user")).length;
  const shown = (maxAge) => ok(fx.cli(["workspace", "status", ...(maxAge === null ? [] : ["--max-age", String(maxAge)]), "--json"]), "workspace status")
    .automations.rows.find((r) => r.kind === "trigger");
  assert.equal(shown(60).runsHere, true, "recorded");
  fx.gh.login(null); // gh now answers HTTP 401
  for (const maxAge of [null, 0]) {
    assert.equal(shown(maxAge).reason, "owner-mismatch", `--max-age ${maxAge}: the live display sees the failure`);
    const asked = logins();
    assert.equal(shown(60).reason, "owner-mismatch", `after a failed display (--max-age ${maxAge}), --max-age 60 does not reuse the login before it`);
    assert.equal(logins(), asked + 1, "it asks gh again");
    fx.gh.login("kb-bot");
    assert.equal(shown(60).runsHere, true, "and a success is recorded again");
    fx.gh.login(null);
  }
});

test("a hung gh costs a status display 5 s, not 30 (#1630)", { timeout: 60_000 }, (t) => {
  const fx = fixture();
  t.after(() => fx.cleanup());
  ok(fx.cli(["sync", "--json"]), "sync");
  const hung = join(fx.base, "hung-gh");
  mkdirSync(hung);
  writeFileSync(join(hung, "gh"), "#!/bin/sh\nexec sleep 40\n", { mode: 0o755 });
  const started = Date.now();
  const ws = ok(fx.cli(["workspace", "status", "--max-age", "0", "--json"], { env: { ...fx.env, PATH: `${hung}:${fx.env.PATH}` } }), "workspace status");
  const took = Date.now() - started;
  assert.ok(took >= 5_000 && took < 25_000, `the display waited the display bound, not 30 s: ${took} ms`);
  assert.equal(ws.automations.rows.find((r) => r.kind === "trigger").reason, "owner-mismatch", "a login that did not answer is not logged in");
});
