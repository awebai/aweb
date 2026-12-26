import "../scripts/test-file-tmpdir.mjs";
// An organisation's automations (product spec section 12; aweb-adyk.24): declared in aweb-org.yaml, run only
// as the organisation applied them (the Git blob at the signed record's definition_commit, never the working
// file) and only on the machine they name (aweb-local.yaml machine:). The repositories are real Git
// repositories; the signed record's read is the native client's (cli/go/aweb org_apply_test.go tests it
// against the real registry), so here it is the `applied` seam, answering as that command does.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const O = await import("../lib/org-automations.mjs");
const A = await import("../lib/automations.mjs");
const T = await import("../lib/triggers.mjs");
const S = await import("../lib/schedule.mjs");
const { parseRepoRef } = await import("../lib/remote.mjs");
const { parseOrgDefinition } = await import("../lib/org-definition.mjs");

const ORG = "acme.test";
const git = (cwd, ...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main", ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const orgFile = (automations, { repositories = "" } = {}) => `organization: ${ORG}
teams:
  admin: {}
  product:
    souls: [reviewer]
    machines: { build-1: {}, build-2: {} }${repositories}
    automations:
${automations}`;
const NIGHTLY = '      nightly: { soul: reviewer, owner: carla, runs: build-1, schedule: "0 6 * * *" }\n';
const REVIEW = "      review: { soul: reviewer, owner: carla, runs: build-1, on: pull_request.opened }\n";

/** An organisation's repository: a bare origin, at a path that names it as a github.com repository, and the
 *  organisation's directory, a clone of it with aweb-org.yaml committed and pushed. */
function organisation(t, text = orgFile(NIGHTLY + REVIEW)) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "org-automations-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const origin = join(root, "github.com", "acme", "org.git");
  mkdirSync(origin, { recursive: true });
  git(origin, "init", "-q", "--bare");
  const dir = join(root, "org");
  git(root, "clone", "-q", origin, dir);
  writeFileSync(join(dir, "aweb-org.yaml"), text);
  git(dir, "add", "aweb-org.yaml");
  git(dir, "commit", "-q", "-m", "organisation");
  git(dir, "push", "-q", "origin", "HEAD:main");
  // The origin's URL as the organisation names it, so originOf reads github.com/acme/org.
  git(dir, "remote", "set-url", "origin", `file://${origin}`);
  git(dir, "config", "url.file://" + join(root, "github.com") + "/.insteadOf", "https://github.com/");
  git(dir, "remote", "set-url", "origin", "https://github.com/acme/org.git");
  return { root, origin, dir, head: git(dir, "rev-parse", "HEAD") };
}
const answered = (commit, organization = ORG) => () => ({ organization, registry_url: "https://registry.acme.test", definition_commit: commit });
const KINDS = (dir) => [T.triggerKind(), S.scheduleKind({ dep: dir })];
const discover = (dir, io, taken) => O.discoverOrgAutomations(dir, { kinds: KINDS(dir), taken, io: { tz: "Europe/Madrid", ...io } });
// The fixtures' triggers watch the organisation's own repository (no team repositories).
const REVIEW_ID = `product/${O.repositoryTriggerName("review", "github.com/acme/org")}`;
const ids = (found) => [...found.byKind.schedule, ...found.byKind.trigger].map((a) => a.id);

test("the applied commit's automations are what runs, whatever the working file says", async (t) => {
  const o = organisation(t);
  // Added, changed and removed in the working file only: none of it is read.
  writeFileSync(join(o.dir, "aweb-org.yaml"), orgFile('      extra: { soul: reviewer, owner: carla, runs: build-1, schedule: "* * * * *" }\n'));
  const found = await discover(o.dir, { applied: answered(o.head) });
  assert.deepEqual(found.problems, []);
  assert.deepEqual(ids(found), ["product/nightly", REVIEW_ID]);
  assert.equal(found.organisation.commit, o.head);
  const [nightly] = found.byKind.schedule;
  assert.deepEqual(nightly.definition, { ...nightly.definition, kind: "spawn", cron: "0 6 * * *", tz: "Europe/Madrid", agent: "reviewer" });
  assert.match(nightly.definition.task, /^Automation nightly of team product \(acme\.test\) started you on its schedule \(0 6 \* \* \*\)\./);
  assert.deepEqual([nightly.runsOn, nightly.owner, nightly.origin.kind, nightly.origin.team, nightly.origin.commit], ["product/build-1", "carla", "organisation", "product", o.head]);
  const [review] = found.byKind.trigger;
  assert.deepEqual(review.definition.on, { source: "github.pull_request", repo: "github.com/acme/org", events: ["opened"], labels: [], poll: "2m" });
  assert.equal(review.definition.spawn.soul, "reviewer");
  // A pull request's title and body never reach the task: only its repository, number and link.
  assert.deepEqual(T.templateFields(review.definition.spawn.task), ["repo", "number", "url"]);
});

test("an automation that is only in the working file does not run", async (t) => {
  const o = organisation(t, orgFile(NIGHTLY));
  writeFileSync(join(o.dir, "aweb-org.yaml"), orgFile(NIGHTLY + REVIEW));
  git(o.dir, "commit", "-q", "-am", "add review, not applied");
  const found = await discover(o.dir, { applied: answered(o.head) });
  assert.deepEqual(ids(found), ["product/nightly"]);
});

test("a commit that is on origin but not here is fetched once, and then runs", async (t) => {
  const o = organisation(t, orgFile(NIGHTLY));
  const other = join(o.root, "other");
  git(o.root, "clone", "-q", o.origin, other);
  writeFileSync(join(other, "aweb-org.yaml"), orgFile(NIGHTLY + REVIEW));
  git(other, "commit", "-q", "-am", "add review");
  git(other, "push", "-q", "origin", "HEAD:main");
  const applied = git(other, "rev-parse", "HEAD");
  let fetches = 0;
  const found = await discover(o.dir, { applied: answered(applied), fetchOrigin: async (dir) => { fetches++; git(dir, "fetch", "-q", "origin"); return {}; } });
  assert.equal(fetches, 1);
  assert.deepEqual(found.problems, []);
  assert.deepEqual(ids(found), ["product/nightly", REVIEW_ID]);
  // The fetch only adds objects: the working tree and its branch are as they were.
  assert.equal(git(o.dir, "rev-parse", "HEAD"), o.head);
  assert.equal(readFileSync(join(o.dir, "aweb-org.yaml"), "utf8"), orgFile(NIGHTLY));
});

test("a commit that was never pushed runs nothing, and says why", async (t) => {
  const o = organisation(t);
  const other = join(o.root, "other");
  git(o.root, "clone", "-q", o.origin, other);
  git(other, "commit", "-q", "--allow-empty", "-m", "applied here, never pushed");
  const found = await discover(o.dir, { applied: answered(git(other, "rev-parse", "HEAD")), fetchOrigin: async (dir) => { git(dir, "fetch", "-q", "origin"); return {}; } });
  assert.deepEqual(ids(found), []);
  assert.equal(found.organisation, null);
  assert.equal(found.problems.length, 1);
  assert.equal(found.problems[0].code, "E_ORG_APPLIED_UNAVAILABLE");
  assert.match(found.problems[0].message, /not in this repository even after fetching origin: it was most likely applied from a commit that was never pushed/);
});

test("a record that cannot be read, or names no commit, runs nothing", async (t) => {
  const o = organisation(t);
  for (const [applied, says] of [
    [() => ({ why: "DNS names no organization at acme.test", code: "organization_not_found" }), /could not be read, so none of its automations run: DNS names no organization/],
    [() => ({ organization: ORG, registry_url: "https://r", definition_commit: null }), /names no full commit id/],
    [() => ({ organization: ORG, registry_url: "https://r", definition_commit: "abc123" }), /names no full commit id/],
  ]) {
    const found = await discover(o.dir, { applied, fetchOrigin: async () => assert.fail("nothing is fetched for a record that names no commit") });
    assert.deepEqual(ids(found), []);
    assert.equal(found.problems.length, 1);
    assert.match(found.problems[0].message, says);
  }
});

test("a record whose commit is another organisation's runs nothing", async (t) => {
  const o = organisation(t);
  const found = await discover(o.dir, { applied: answered(o.head, "other.test") });
  assert.deepEqual(ids(found), []);
  assert.match(found.problems[0].message, /the record read is other\.test's, but the aweb-org\.yaml at its commit [0-9a-f]+ is acme\.test's/);
});

test("a team's own repositories are what its trigger watches, one trigger each, named by the full repository", async (t) => {
  // Two repositories with the same last name are two triggers, each with its own name and run state.
  const o = organisation(t, orgFile(REVIEW, { repositories: "\n    repositories: [github.com/acme/web, github.com/other/web, github.com/acme/api]" }));
  const found = await discover(o.dir, { applied: answered(o.head) });
  assert.deepEqual(found.problems, []);
  const named = (key) => `product/${O.repositoryTriggerName("review", key)}`;
  assert.deepEqual(found.byKind.trigger.map((a) => [a.id, a.definition.on.repo]),
    [[named("github.com/acme/web"), "github.com/acme/web"], [named("github.com/other/web"), "github.com/other/web"], [named("github.com/acme/api"), "github.com/acme/api"]]);
  assert.equal(new Set(found.byKind.trigger.map((a) => a.id)).size, 3);
  assert.match(named("github.com/acme/web"), /^product\/review-[0-9a-f]{8}$/);
  // Each is selected by its own name: show answers the repository it watches, and its run state is its own.
  const placed = found.byKind.trigger.map((a) => ({ ...a, placement: { runsHere: true, reason: null, enabledHere: true } }));
  for (const key of ["github.com/acme/web", "github.com/other/web"]) {
    assert.equal(T.describeTrigger(o.dir, named(key), { triggers: placed }).on.repo, key);
    assert.equal(T.eventKey({ ...placed.find((a) => a.id === named(key)).definition, qid: named(key) }, { number: 7 }, { event: "opened", stamp: "s" }), `${named(key)}:${key}#7:opened:s`);
  }
  // Adding a repository leaves the others' names, and so their state, as they were.
  const more = organisation(t, orgFile(REVIEW, { repositories: "\n    repositories: [github.com/acme/web, github.com/other/web, github.com/acme/api, github.com/acme/docs]" }));
  const again = await discover(more.dir, { applied: answered(more.head) });
  for (const key of ["github.com/acme/web", "github.com/other/web", "github.com/acme/api"]) assert.ok(again.byKind.trigger.some((a) => a.id === named(key)));
});

test("adding a repository keeps the trigger of the one it watched, its past runs and what it already handled", async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "org-trigger-state-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const at = "2026-12-21T12:00:00.000Z", now = new Date(at);
  const poll = { complete: true, prs: [{ number: 7, url: "https://github.com/acme/web/pull/7", headSha: "h", base: "main", draft: false, labels: [], createdAt: at, updatedAt: at }] };
  const triggers = async (repositories) => {
    const parsed = parseOrgDefinition(Buffer.from(`organization: ${ORG}\nteams:\n  admin: {}\n  product:\n    repositories: ${JSON.stringify(repositories)}\n    souls: [reviewer]\n    machines: { build-1: {} }\n    automations:\n${REVIEW}`));
    assert.deepEqual(parsed.problems, []);
    const found = O.orgAutomationEntries({ organization: ORG, commit: "0".repeat(40), definition: parsed.definition }, { origin: null, tz: "UTC", parseRepoRef });
    assert.deepEqual(found.problems, []);
    for (const e of found.byKind.trigger) { e.definition = await T.triggerKind().expand(e); e.placement = { runsHere: true, reason: null, enabledHere: true }; }
    return found.byKind.trigger;
  };
  const asDef = (e) => ({ ...e.definition, qid: e.id });
  // One repository: the PR is handled and recorded under the trigger's name.
  const [alone] = await triggers(["github.com/acme/web"]);
  const state = { prs: {}, pending: {}, fired: {} };
  const [handled] = T.foldPoll(asDef(alone), state, poll, now);
  state.fired[handled] = { ...state.pending[handled], at };
  delete state.pending[handled];
  mkdirSync(S.stateDir(root), { recursive: true });
  writeFileSync(join(S.stateDir(root), "triggers.json"), JSON.stringify({ version: 1, triggers: { [alone.id]: state } }));
  // Two repositories: the first's trigger has the same name, its past run, and does not take the PR again.
  const both = await triggers(["github.com/acme/web", "github.com/acme/api"]);
  const web = both.find((e) => e.definition.on.repo === "github.com/acme/web");
  assert.equal(web.id, alone.id);
  assert.equal(T.triggerStatus(root, web.id, { triggers: both }).triggers[0].fired.length, 1);
  assert.deepEqual(T.foldPoll(asDef(web), T.readTriggerState(root).triggers[web.id], poll, now), []);
  // Two spellings of one repository are one trigger.
  const spelled = await triggers(["github.com/acme/web", "https://github.com/acme/web.git"]);
  assert.deepEqual(spelled.map((e) => [e.id, e.definition.on.repo]), [[alone.id, "github.com/acme/web"]]);
});

test("org check refuses, at its line, an automation name the scheduler could not run, and passes one that fits", async () => {
  const file = (schedule, trigger) => Buffer.from(`organization: ${ORG}\nteams:\n  admin: {}\n  product:\n    souls: [reviewer]\n    machines: { build-1: {} }\n    automations:\n`
    + `      ${schedule}: { soul: reviewer, owner: carla, runs: build-1, schedule: "0 6 * * *" }\n      ${trigger}: { soul: reviewer, owner: carla, runs: build-1, on: pull_request.opened }\n`);
  const kinds = [S.scheduleKind(), T.triggerKind()];
  const name = (n, c) => c + "a".repeat(n - 1);
  // The longest that run: a trigger's 25 (+9 for its repository, +6 for a pull request's number, in 40), and a
  // schedule's 42 (reviewer-<name>-<YYYYMMDDHHMM> in 64).
  const fits = await O.checkOrgDefinition(file(name(42, "s"), name(25, "t")), { kinds });
  assert.deepEqual(fits.problems, []);
  assert.equal(fits.valid, true);
  const over = await O.checkOrgDefinition(file(name(43, "s"), name(26, "t")), { kinds });
  assert.equal(over.valid, false);
  assert.deepEqual(over.problems, [
    { pointer: `/teams/product/automations/${name(43, "s")}`, line: 8, message: `automation ${name(43, "s")} of team product would name its agents reviewer-${name(43, "s")}-<YYYYMMDDHHMM>, 65 characters, and an agent's name has at most 64. Use a shorter name.` },
    { pointer: `/teams/product/automations/${name(26, "t")}`, line: 9, message: `automation ${name(26, "t")} of team product has a name of 26 characters; an automation on pull requests may have at most 25, because aweb adds 9 to name the trigger of each repository it watches, and 6 more to name the agents it starts. Use a shorter name.` },
  ]);
  // It is what aweb org check runs: the launcher's private org-definition command.
  const launched = JSON.parse(execFileSync(process.execPath, [join(import.meta.dirname, "..", "aweb-framework"), "org-definition"], { input: file(name(43, "s"), name(26, "t")), encoding: "utf8" }));
  assert.deepEqual(launched, over);
  const fine = JSON.parse(execFileSync(process.execPath, [join(import.meta.dirname, "..", "aweb-framework"), "org-definition"], { input: file(name(42, "s"), name(25, "t")), encoding: "utf8" }));
  assert.equal(fine.valid, true);
});

test("an automation whose id a member's automation already has is not listed, and the team's others are", async (t) => {
  const o = organisation(t);
  const found = await discover(o.dir, { applied: answered(o.head) }, { schedule: new Set(["product/nightly"]), trigger: new Set() });
  assert.deepEqual(ids(found), [REVIEW_ID]);
  assert.deepEqual(found.problems.map((p) => [p.code, p.message]), [["E_AUTOMATION_DUPLICATE", "schedule product/nightly is also a member repository's; the organisation's is not listed — rename the automation or the member"]]);
});

test("aweb-local.yaml says which declared machine this is, with its two keys and nothing else", (t) => {
  const o = organisation(t);
  const origin = O.originOf(o.dir, { parseRepoRef });
  assert.deepEqual(origin, { key: "github.com/acme/org", ref: "git:github.com/acme/org" });
  const machine = (text) => { if (text !== null) writeFileSync(join(o.dir, "aweb-local.yaml"), text); return O.machineOf(o.dir, { origin, parseRepoRef }); };
  assert.match(machine(null).reason, /this machine has no aweb-local\.yaml beside aweb-org\.yaml, so it runs none of the organisation's automations/);
  assert.deepEqual(machine("organization: github.com/acme/org\nmachine: product/build-1\n"), { machine: "product/build-1" });
  assert.match(machine("organization: github.com/acme/org\nmachine: product/build-1\nlaunch: { harness: claude }\n").reason, /has launch, which this version of aweb does not read/);
  assert.match(machine("organization: github.com/acme/org\nmachine: build-1\n").reason, /machine: names this machine as <team>\/<machine>/);
  assert.match(machine("organization: github.com/acme/other\nmachine: product/build-1\n").reason, /names organization github\.com\/acme\/other, but this directory's origin is github\.com\/acme\/org/);
  assert.match(machine("machine: product/build-1\n").reason, /organization: names the repository/);
  // A directory that no other computer has, a repository with no origin, has no address to name.
  execFileSync("git", ["-C", o.dir, "remote", "remove", "origin"]);
  const alone = O.originOf(o.dir, { parseRepoRef });
  assert.equal(alone, null);
  assert.deepEqual(O.machineOf(o.dir, { origin: alone, parseRepoRef }), { machine: "product/build-1" });
  // An origin that cannot be named, a directory that is no repository and a configuration that cannot be read
  // are not that: the file still has to name the repository.
  const refused = (dir) => {
    const origin = O.originOf(dir, { parseRepoRef });
    assert.equal(origin, undefined);
    assert.match(O.machineOf(dir, { origin, parseRepoRef }).reason, /organization: names the repository/);
  };
  execFileSync("git", ["-C", o.dir, "config", "remote.origin.url", "../elsewhere"]);
  refused(o.dir);
  execFileSync("git", ["-C", o.dir, "remote", "remove", "origin"]);
  const bare = mkdtempSync(join(tmpdir(), "no-repository-"));
  t.after(() => rmSync(bare, { recursive: true, force: true }));
  writeFileSync(join(bare, "aweb-local.yaml"), "machine: product/build-1\n");
  refused(bare);
  const config = join(o.dir, ".git", "config"), kept = readFileSync(config, "utf8");
  writeFileSync(config, "[broken\n");
  refused(o.dir);
  writeFileSync(config, kept);
  writeFileSync(join(o.dir, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: product/build-1\n");
  assert.match(O.machineOf(o.dir, { origin: alone, parseRepoRef }).reason, /names organization github\.com\/acme\/org, but this directory's origin is not a repository/);
});

test("an organisation's automation runs on the machine it names, with no owner or trust check", async (t) => {
  const o = organisation(t);
  const found = await discover(o.dir, { applied: answered(o.head) });
  const [nightly] = found.byKind.schedule;
  // No gh is asked: io.gh fails the test if it is.
  const io = { gh: () => assert.fail("an organisation's automation asks no gh login") };
  const place = (machine) => A.placementOf(nightly, { host: A.hostOf({ organisation: o.dir }, { machine }), io, cache: new Map() });
  assert.deepEqual(place({ machine: "product/build-1" }), { runsHere: true, reason: null, enabledHere: true });
  assert.deepEqual(place({ machine: "product/build-2" }), { runsHere: false, reason: "assigned-elsewhere", detail: "runs on product/build-1; this machine is product/build-2", enabledHere: true });
  assert.deepEqual(place({ machine: null, reason: "no file" }), { runsHere: false, reason: "host-unnamed", detail: "no file", enabledHere: true });
  // A member's automation keeps its owner and trust checks.
  const member = { ...nightly, origin: { kind: "workspace" }, runsOn: "kb-host", owner: "github.com/kb-bot", id: "ws/nightly" };
  assert.equal(A.placementOf(member, { host: A.hostOf({ host: { name: "kb-host" } }), io: { gh: () => ({ status: 0, stdout: "someone-else\n" }) }, cache: new Map() }).reason, "owner-mismatch");
});

/** A stand-in for the kernel's own CLI child: it records its argv and answers a spawn or a preview. */
function recordingOats(root) {
  const bin = join(root, "oats-recorder.mjs"), record = join(root, "argv.json");
  writeFileSync(bin, `import { appendFileSync } from "node:fs";
appendFileSync(${JSON.stringify(record)}, JSON.stringify(process.argv.slice(2)) + "\\n");
console.log(JSON.stringify({ ok: true, result: { agent: "reviewer", modules: [], instance: "reviewer-nightly-1", home: ${JSON.stringify(join(root, "no-home"))} } }));
`);
  chmodSync(bin, 0o755);
  return { bin, calls: () => readFileSync(record, "utf8").trim().split("\n").map((l) => JSON.parse(l)) };
}

test("an organisation's automation starts its agent in the team that declared it", async (t) => {
  const o = organisation(t);
  const found = await discover(o.dir, { applied: answered(o.head) });
  const oats = recordingOats(o.root);
  const placed = (a) => ({ ...a, placement: { runsHere: true, reason: null, enabledHere: true } });
  const ctx = { schedules: found.byKind.schedule.map(placed), triggers: found.byKind.trigger.map(placed) };
  // The schedule's preview (schedule test) and its run name the same team.
  const tested = S.testSchedule(o.dir, "product/nightly", { oatsBin: oats.bin }, { now: new Date("2026-12-21T05:00:00Z"), ctx });
  assert.equal(tested.soul.resolves, true, JSON.stringify(tested));
  S.runNow(o.dir, "product/nightly", { now: new Date("2026-12-21T05:00:00Z"), io: { oatsBin: oats.bin, noLaunch: true }, ctx });
  const [preview, spawned] = oats.calls();
  assert.deepEqual([preview[0], preview[1], preview.includes("--preview")], ["spawn", "reviewer", true]);
  assert.ok(preview.includes("--team=product") && preview.includes("--answers-to=carla"), `the schedule's preview names its team and owner: ${JSON.stringify(preview)}`);
  assert.deepEqual([spawned[0], spawned[1], spawned.includes("--preview")], ["spawn", "reviewer", false]);
  assert.ok(spawned.includes("--team=product") && spawned.includes("--answers-to=carla"), `the scheduled spawn names its team and owner: ${JSON.stringify(spawned)}`);
  // The trigger's own path (trigger test, through its run definition) names it too.
  const gh = (args) => (args[0] === "auth" ? { status: 0, stdout: "Logged in to github.com account kb-bot (keyring)\n", stderr: "" } : { status: 0, stdout: "{}", stderr: "" });
  await T.testTrigger(o.dir, REVIEW_ID, { io: { oatsBin: oats.bin, gh }, ctx });
  const triggered = oats.calls().slice(2);
  assert.ok(triggered.length > 0 && triggered.every((argv) => argv.includes("--team=product") && argv.includes("--answers-to=carla")), `the trigger's spawn names its team and owner: ${JSON.stringify(triggered)}`);
});

test("a permanent agent's automations are messages to it, never new agents of its soul", async (t) => {
  const o = organisation(t, orgFile('      nightly: { permanent-agent: librarian, runs: build-1, schedule: "0 6 * * *" }\n      review: { permanent-agent: librarian, runs: build-1, on: pull_request.opened }\n      desk: { permanent-agent: librarian, runs: build-1 }\n')
    .replace("    automations:\n", "    permanent-agents: { librarian: { soul: reviewer, owner: did:aw:36BhQPTiSs6zPR3yMoBoPQ5zJQXL } }\n    automations:\n"));
  const found = await discover(o.dir, { applied: answered(o.head) });
  assert.deepEqual(found.problems, []);
  const librarian = { name: "librarian", soul: "reviewer", team: "product" };
  const [nightly, desk] = found.byKind.schedule, [review] = found.byKind.trigger;
  // One with neither a time nor an event is always on.
  assert.deepEqual([desk.definition.kind, desk.definition.alwaysOn, desk.definition.cron, desk.definition.permanentAgent], ["wake", true, "* * * * *", librarian]);
  assert.equal(nightly.definition.alwaysOn, undefined);
  assert.match(desk.definition.message, /^Automation desk of team product \(acme\.test\) keeps you on, and has just started you\./);
  assert.deepEqual([nightly.definition.kind, nightly.definition.permanentAgent, nightly.definition.agent], ["wake", librarian, undefined]);
  assert.match(nightly.definition.message, /^Automation nightly of team product \(acme\.test\) started you on its schedule/);
  assert.deepEqual(review.definition.spawn.permanentAgent, librarian);
  // Only the organisation's own file may name one.
  await assert.rejects(T.triggerKind().expand({ name: "x", origin: { kind: "workspace" }, source: { definition: review.definition } }), { code: "E_TRIGGER_INVALID" });
});

test("an applied file whose permanent agent has no owner stops that agent and its automations, and nothing else", async (t) => {
  const text = orgFile('      nightly: { soul: reviewer, owner: carla, runs: build-1, schedule: "0 6 * * *" }\n      watch: { permanent-agent: librarian, runs: build-1, schedule: "0 7 * * *" }\n')
    .replace("    automations:\n", "    permanent-agents: { librarian: { soul: reviewer } }\n    automations:\n")
    .replace("teams:\n", "rules: { every-agent-answers-to-a-person: false }\nteams:\n"); // what 0.1.9 took
  const o = organisation(t, text);
  const found = await discover(o.dir, { applied: answered(o.head) });
  assert.deepEqual(ids(found), ["product/nightly"]);
  assert.equal(found.problems.length, 1);
  assert.match(found.problems[0].message, /automation watch of team product does not run: permanent agent librarian has no owner.*Add owner:/);
  // Every start of the organisation reads its file: another agent starts, and this one is refused with what to add.
  const { readOrganisation } = await import("../lib/organisation.mjs");
  assert.deepEqual(readOrganisation(Buffer.from(text), "aweb-org.yaml").teams[1].souls, ["reviewer"]);
  const { locatePermanentAgent } = await import("../lib/permanent-agent-definition.mjs");
  assert.throws(() => locatePermanentAgent(join(o.dir, "aweb-org.yaml"), { name: "librarian", team: "product", soul: "reviewer" }),
    (e) => e.code === "E_PERMANENT_AGENT_UNAVAILABLE" && /librarian has no owner in aweb-org\.yaml.*add owner:/.test(e.message));
  // Nobody writes it anew: the check, and with it the plan and the apply, refuses the file.
  const checked = await O.checkOrgDefinition(Buffer.from(text), { kinds: KINDS(o.dir) });
  assert.deepEqual([checked.valid, checked.problems.map((p) => p.pointer)], [false, ["/teams/product/permanent-agents/librarian"]]);
});
