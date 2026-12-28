import "../scripts/test-file-tmpdir.mjs";
// A scheduled spawn job keeps its slot while the instance it launched has a home. When that
// instance's recorded tmux server is gone (a reboot, a crash), the instance reads `stopped` and the
// job is skipped with what to do, never "still running" with an `unknown` it cannot leave (#921).
// Gone is judged as session start and stop judge it (#624): a socket no server listens on is gone;
// a missing socket file is gone only when no process works in the home. Real tmux servers on
// private sockets, and the fixture's own `oats` server for the reboot.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { leaveEnclosingInstance, oatsSocket, waitUntil } from "./helpers/host-fixture.mjs";
import { alive, endServers, killServer, recordLaunch, startServer } from "./helpers/recorded-tmux-server.mjs";
import { addSchedule, jobLockInfo, readState, tickWorkspace } from "../lib/schedule.mjs";
import { readStartExited } from "../lib/session-end.mjs";
import { inspectInstanceSession, shq, startInstanceSession, stopInstanceSession } from "../lib/core.mjs";

const fixtures = [];
test.afterEach(() => {
  endServers();
  for (const fx of fixtures.splice(0)) fx.cleanup();
});

/** A deployment whose soul dev works in a worktree, with the spawn job `nightly` every five minutes,
 *  or none (`{ job: false }`). */
async function scheduled({ job = true } = {}) {
  const fx = v2Deployment({ souls: { dev: { soul: { work: "worktree" } } } });
  fixtures.push(fx);
  for (const [k, v] of [["user.email", "test@example.invalid"], ["user.name", "Test"]]) execFileSync("git", ["-C", fx.member, "config", k, v]);
  await fx.prepare("dev"); // the soul's definition under agents/, as a spawn leaves it
  if (job) await fx.inEnv(() => addSchedule(fx.dep, { id: "nightly", cron: "*/5 * * * *", tz: "UTC", kind: "spawn", agent: "dev", task: "Fixture only." }));
  return fx;
}
/** One tick of the deployment's schedules at `iso`, as the host runs it. */
const tick = (fx, iso, io) => fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(iso), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep] }));
const lastRun = (fx) => readState(fx.dep).jobs.nightly.lastRun;
/** The tick's spawn: a real `oats spawn` without a launch, then its home recorded as launched on a
 *  private server at `socket` that runs its window (in `cwd`, when given). Collects what it spawned. */
function spawnOnServer(fx, socket, spawned, { cwd } = {}) {
  return (root, agent, opts) => {
    const r = fx.cli(["spawn", "dev", "--purpose", opts.purpose, "--no-launch", "--json"]);
    assert.equal(r.status, 0, `${r.stderr}\n${r.stdout}`);
    const { home, instance } = r.json().result;
    recordLaunch(home, instance, socket);
    startServer(socket, instance, { cwd: cwd === "home" ? home : cwd });
    spawned.push({ home, instance });
    return { instance, home, launched: true };
  };
}
/** Run `fn`, in which a session start creates the fixture's `oats` server: the start says that it could
 *  not read the login environment (the fixture's login shell cannot run), that warning and nothing else. */
function creatingServer(fn) {
  const write = process.stderr.write;
  let written = "";
  process.stderr.write = (chunk) => { written += chunk; return true; };
  let result;
  try { result = fn(); } finally { process.stderr.write = write; }
  assert.match(written, /^oats: warning: could not read your login environment \([^\n]*\n$/);
  return result;
}
/** A real `oats spawn` without a launch whose session, once started on the fixture's own `oats`
 *  server, runs a frozen command in place of a harness: a fixture that writes its pid to
 *  `harness-ready` in the home (atomically) and execs a sleep. */
function startableHome(fx, purpose, runs = "exec sleep 600") {
  const harness = join(fx.base, "fixture-harness");
  writeFileSync(harness, `#!/bin/sh\necho $$ > "$OATS_INSTANCE_HOME/harness-ready.tmp"\n/bin/mv "$OATS_INSTANCE_HOME/harness-ready.tmp" "$OATS_INSTANCE_HOME/harness-ready"\n${runs}\n`, { mode: 0o755 });
  const r = fx.cli(["spawn", "dev", "--purpose", purpose, "--harness", "claude", "--no-launch", "--json"]);
  assert.equal(r.status, 0, `${r.stderr}\n${r.stdout}`);
  const { home, instance } = r.json().result;
  const metaPath = join(home, "instance.json");
  const { launch: _recipe, ...meta } = JSON.parse(readFileSync(metaPath, "utf8"));
  const command = `OATS_INSTANCE=${shq(instance)} OATS_INSTANCE_HOME=${shq(home)} ${shq(harness)} --dangerously-skip-permissions -- "$(cat TASK.md)"`;
  writeFileSync(metaPath, JSON.stringify({ ...meta, command, launched: false }));
  return { home, instance };
}
/** What `runs` for a Claude that is told things: it says that it waits at its input line, as Claude Code does (the
 *  kernel types nothing into one that does not), keeps each line in `<home>/told`, and says so again after it.
 *  When its terminal goes away it ends by the hangup's signal, also when its read fails before the signal is there:
 *  else it would end with a status of its own, and the end of its session would read `exited`. */
function toldClaude(fx) {
  const program = join(fx.base, "told-claude.mjs");
  writeFileSync(program, `import { appendFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { writeClaudeStatus } from ${JSON.stringify(new URL("./helpers/claude-status.mjs", import.meta.url).href)};
const home = process.env.OATS_INSTANCE_HOME;
let since = 0;
const waits = () => writeClaudeStatus(join(homedir(), ".claude"), process.pid, { since: ++since });
process.stdin.on("data", (data) => { appendFileSync(join(home, "told"), data); if (String(data).includes("\\n")) waits(); });
const hungUp = () => process.kill(process.pid, "SIGHUP");
process.stdin.on("error", hungUp).on("end", hungUp);
waits();
writeFileSync(join(home, "waits"), String(process.pid));
`);
  return `exec ${shq(process.execPath)} ${shq(program)}`;
}
/** Whether the program that `home`'s start runs now is a toldClaude that has said it waits. */
function atItsInputLine(home) {
  try { return readFileSync(join(home, "waits"), "utf8") === readFileSync(join(home, "harness-ready"), "utf8").trim(); } catch { return false; }
}
/** Whether the pid the harness wrote is now the sleep it execs. Waiting on the pane alone is not
 *  enough: a step of the session's start before the harness (a transient non-shell) reads as running,
 *  and the harness's own shell before its exec reads as a shell, idle, to a stop that comes then. */
function harnessSleeps(home) {
  try {
    const pid = readFileSync(join(home, "harness-ready"), "utf8").trim();
    const comm = execFileSync("ps", ["-o", "comm=", "-p", pid], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).trim();
    return comm.split("/").pop() === "sleep";
  } catch { return false; }
}
/** Whether `home`'s session runs its command: the harness sleeps, and the kernel reads it running. */
const active = (fx, home) => harnessSleeps(home) && fx.inEnv(() => { try { return inspectInstanceSession(home).state === "unknown"; } catch { return false; } });
/** Stop `home`'s session and wait until its start wrapper has exited, so that nothing the session ran
 *  is still exiting when the fixture checks that its processes are gone. */
async function stopSession(fx, home) {
  assert.equal((await fx.inEnv(() => stopInstanceSession(home, { graceMs: 5000 }))).stopped, true);
  await waitUntil(() => existsSync(join(home, ".oats-start-exited")), "the session's start wrapper to exit");
}
/** A reboot: the fixture's `oats` server is gone, and tmux's socket directory with it, and so is
 *  every harness it ran: their `harness-ready` files go too, for the next start to write. */
async function reboot(fx, ...homes) {
  const socket = oatsSocket(fx.env.TMUX_TMPDIR);
  const pid = Number(execFileSync("tmux", ["-S", socket, "display-message", "-p", "#{pid}"], { encoding: "utf8" }).trim());
  execFileSync("tmux", ["-S", socket, "kill-server"]);
  await waitUntil(() => !alive(pid), "the oats tmux server to exit");
  rmSync(dirname(socket), { recursive: true, force: true });
  for (const home of homes) rmSync(join(home, "harness-ready"), { force: true });
}
const stoppedReason = ({ instance, home }) => `previous instance stopped: retire it (oats retire ${instance}) or start it again (oats session start --home ${home})`;

/** Launch `nightly` at 10:05 on a private server; returns the fixture, the spawned instance and its socket. */
async function launched(t, { cwd } = {}) {
  t.diagnostic(execFileSync("tmux", ["-V"], { encoding: "utf8" }).trim());
  const fx = await scheduled();
  const socket = join(fx.base, "tmux-sockets", "tmux.sock");
  const spawned = [];
  const io = { spawn: spawnOnServer(fx, socket, spawned, { cwd: cwd ?? fx.base }) };
  const first = await tick(fx, "2026-09-07T10:05:00Z", io);
  assert.equal(first[0].action, "launched", JSON.stringify(first));
  return { fx, io, socket, spawned, run: spawned[0] };
}
/** The next due minute, 10:10: the instance reads stopped with its note and the job is skipped with what to do. */
async function skippedAsStopped({ fx, io, run }) {
  const c = await tick(fx, "2026-09-07T10:10:00Z", io);
  assert.deepEqual([c[0].action, c[0].reason], ["skipped", stoppedReason(run)]);
  const lr = lastRun(fx);
  assert.equal(lr.outcome, "stopped");
  assert.equal(lr.note, "its tmux server is gone");
  assert.equal(lr.error, undefined, "a stopped instance carries no inspection error");
  assert.ok(jobLockInfo(fx.dep, "nightly"), "a stopped instance keeps the job's slot");
}

test("a spawn job whose instance's server was killed and its socket file removed reads stopped and is skipped with what to do", async (t) => {
  const f = await launched(t);
  await killServer(f.socket);
  rmSync(f.socket);
  await skippedAsStopped(f);
});

test("a spawn job whose instance's server was killed, leaving a socket file no server listens on, reads stopped", async (t) => {
  const f = await launched(t);
  await killServer(f.socket);
  assert.equal(existsSync(f.socket), true, "tmux leaves its socket file behind when the server is killed");
  await skippedAsStopped(f);
});

test("a spawn job whose instance runs reads active and is skipped as still running", async (t) => {
  const { fx, io } = await launched(t);
  const c = await tick(fx, "2026-09-07T10:10:00Z", io);
  assert.deepEqual([c[0].action, c[0].reason], ["skipped", "still running"]);
  assert.equal(lastRun(fx).outcome, "active");
});

test("a spawn job whose instance's socket file is gone while a process still works in its home stays unknown", async (t) => {
  // A tmux server keeps running when its socket file is removed; its window still works in the home.
  const { fx, io, socket } = await launched(t, { cwd: "home" });
  rmSync(socket);
  const c = await tick(fx, "2026-09-07T10:10:00Z", io);
  assert.deepEqual([c[0].action, c[0].reason], ["skipped", "still running"]);
  const lr = lastRun(fx);
  assert.equal(lr.outcome, "unknown");
  assert.match(lr.error, /No such file or directory.*; a process still works in this home \(pid \d+ .*SIGUSR1/);
});

test("a spawn job whose instance's record cannot be read stays unknown", async (t) => {
  const { fx, io, run } = await launched(t);
  writeFileSync(join(run.home, "instance.json"), "{ not json");
  const c = await tick(fx, "2026-09-07T10:10:00Z", io);
  assert.deepEqual([c[0].action, c[0].reason], ["skipped", "still running"]);
  const lr = lastRun(fx);
  assert.equal(lr.outcome, "unknown");
  // The record is named by its path, not called the receipt (#1092).
  assert.match(lr.error, /^cannot read \S*\/instance\.json: Expected property name/);
  assert.doesNotMatch(lr.error, /receipt/);
});

test("retiring a stopped instance frees its job: ended, the slot released, and the next due minute launches", async (t) => {
  const f = await launched(t);
  await killServer(f.socket);
  await skippedAsStopped(f);
  const r = f.fx.cli(["retire", f.run.instance, "--json"]);
  assert.equal(r.status, 0, `${r.stderr}\n${r.stdout}`);
  assert.equal(existsSync(f.run.home), false);
  assert.deepEqual(await tick(f.fx, "2026-09-07T10:11:00Z", f.io), [], "10:11 is not due");
  assert.equal(lastRun(f.fx).outcome, "ended");
  assert.equal(jobLockInfo(f.fx.dep, "nightly"), null, "the slot is released");
  endServers(); // the next run starts its own server on the same socket
  const c = await tick(f.fx, "2026-09-07T10:15:00Z", f.io);
  assert.equal(c[0].action, "launched", JSON.stringify(c));
  assert.equal(f.spawned.length, 2);
});

test("after a reboot a scheduled instance reads stopped with what to do, and once started again it is still running", async (t) => {
  t.diagnostic(execFileSync("tmux", ["-V"], { encoding: "utf8" }).trim());
  const fx = await scheduled();
  const comeBack = leaveEnclosingInstance(fx.base); // this worker starts a tmux server: as no instance
  t.after(comeBack);
  // The tick spawns, then starts the instance's session.
  const spawned = [];
  const io = {
    spawn: (root, agent, opts) => {
      const run = startableHome(fx, opts.purpose);
      creatingServer(() => startInstanceSession(run.home));
      spawned.push(run);
      return { ...run, launched: true };
    },
  };
  const first = await tick(fx, "2026-09-07T10:05:00Z", io);
  assert.equal(first[0].action, "launched", JSON.stringify(first));
  const [run] = spawned;
  await waitUntil(() => active(fx, run.home), "the instance's command runs");
  await reboot(fx, run.home);
  await skippedAsStopped({ fx, io, run });
  // Started again, as the reason says: active, and skipped as still running.
  await fx.inEnv(() => creatingServer(() => startInstanceSession(run.home)));
  await waitUntil(() => active(fx, run.home), "the instance's command runs again");
  const c = await tick(fx, "2026-09-07T10:15:00Z", io);
  assert.deepEqual([c[0].action, c[0].reason], ["skipped", "still running"]);
  assert.equal(lastRun(fx).outcome, "active");
  await stopSession(fx, run.home);
});

test("after a reboot a wake job starts its instance's session at its next due minute", async (t) => {
  t.diagnostic(execFileSync("tmux", ["-V"], { encoding: "utf8" }).trim());
  const fx = await scheduled({ job: false });
  const comeBack = leaveEnclosingInstance(fx.base); // this worker starts a tmux server: as no instance
  t.after(comeBack);
  const { home } = startableHome(fx, "woken");
  await fx.inEnv(() => startInstanceSession(home));
  await waitUntil(() => active(fx, home), "the instance's command runs");
  await reboot(fx, home);
  await fx.inEnv(() => addSchedule(fx.dep, { id: "wake", cron: "*/5 * * * *", tz: "UTC", kind: "wake", home, message: "Fixture only." }));
  const c = await fx.inEnv(() => creatingServer(() => tickWorkspace(fx.dep, { now: new Date("2026-09-07T10:05:00Z"), reg: { maxConcurrent: 5 }, wsList: [fx.dep] })));
  assert.deepEqual([c[0].action, c[0].reason], ["started", "session was stopped; the message is pending until the session is active"]);
  await waitUntil(() => active(fx, home), "the instance's command runs again");
  await stopSession(fx, home);
});

// An automation of an organisation's file: nobody watches its runs on the machine, so a run that is over
// holds nothing (lib/schedule.mjs ofOrganisation). Its definition comes from the applied file, here its context.
const NIGHTLY = "product/nightly", NIGHTLY_KEY = "product~nightly";
const organisationsNightly = {
  schedules: [{ id: NIGHTLY, name: "nightly", member: "product", owner: "carla", runsOn: "product/build-1", enabled: true,
    origin: { kind: "organisation", team: "product" }, placement: { runsHere: true, reason: null, enabledHere: true },
    definition: { kind: "spawn", cron: "0 3 * * *", tz: "UTC", agent: "dev", task: "Fixture only." } }],
  triggers: [],
};
const night = (fx, iso, io) => fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(iso), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx: organisationsNightly }));
const nightlyState = (fx) => readState(fx.dep).jobs[NIGHTLY_KEY];
/** What the spawn of an organisation's run records in its home, beside what the fixture's local spawn does. */
function marked(run, createdAt) {
  const path = join(run.home, "instance.json");
  writeFileSync(path, JSON.stringify({ ...JSON.parse(readFileSync(path, "utf8")), automation: { kind: "schedule", id: NIGHTLY, qualifiedId: NIGHTLY }, ...(createdAt ? { createdAt } : {}) }));
  return run;
}

test("the computer restarts in the middle of an organisation's nightly run, and the next night runs", async (t) => {
  t.diagnostic(execFileSync("tmux", ["-V"], { encoding: "utf8" }).trim());
  const fx = await scheduled({ job: false });
  const comeBack = leaveEnclosingInstance(fx.base); // this worker starts a tmux server: as no instance
  t.after(comeBack);
  const spawned = [];
  const io = { spawn: (root, agent, opts) => {
    const run = startableHome(fx, opts.purpose);
    creatingServer(() => startInstanceSession(run.home));
    spawned.push(run);
    return { ...run, launched: true };
  } };
  assert.equal((await night(fx, "2026-09-07T03:00:00Z", io))[0].action, "launched");
  const [first] = spawned;
  await waitUntil(() => active(fx, first.home), "the first night's command runs");
  // While it runs, it holds the next run.
  assert.deepEqual((await night(fx, "2026-09-08T03:00:00Z", io)).map((c) => [c.action, c.reason]), [["skipped", "still running"]]);
  await reboot(fx, first.home);
  await night(fx, "2026-09-08T09:00:00Z", io);
  assert.deepEqual([nightlyState(fx).lastRun.outcome, jobLockInfo(fx.dep, NIGHTLY_KEY)], ["stopped", null]);
  // Started again by a person, it holds the next run as any other that runs.
  await fx.inEnv(() => creatingServer(() => startInstanceSession(first.home)));
  await waitUntil(() => active(fx, first.home), "the first night's command runs again");
  assert.deepEqual((await night(fx, "2026-09-09T03:00:00Z", io)).map((c) => [c.action, c.reason]), [["skipped", "still running"]]);
  await reboot(fx, first.home);
  assert.deepEqual((await night(fx, "2026-09-10T03:00:00Z", io)).map((c) => c.action), ["launched"]);
  const [, second] = spawned;
  await waitUntil(() => active(fx, second.home), "the next night's command runs");
  assert.notEqual(second.home, first.home);
  assert.ok(existsSync(join(first.home, "instance.json")), "the agent of the first night stays as it is");
  await stopSession(fx, second.home);
});

test("an organisation's start whose outcome is not known is settled by the computer itself", async () => {
  const fx = await scheduled({ job: false });
  let made = null;
  const unclear = { spawn: (root, agent, opts) => {
    if (made === null) made = startableHome(fx, opts.purpose);
    throw Object.assign(new Error("the spawn could not be confirmed"), { code: "E_SPAWN_UNCONFIRMED" });
  } };
  // Its agent is there, whatever it is called: the run is that agent's.
  assert.equal((await night(fx, "2026-09-07T03:00:00Z", unclear))[0].action, "unknown");
  marked(made);
  await night(fx, "2026-09-07T03:01:00Z", unclear);
  assert.deepEqual([nightlyState(fx).attempt, nightlyState(fx).lastRun.instance, nightlyState(fx).lastRun.launched], [undefined, made.instance, true]);
  // No agent is there but the last one's: ten minutes later the start failed, and the next night runs.
  marked(made, "2026-09-07T03:00:01Z");
  assert.equal((await night(fx, "2026-09-08T03:00:00Z", unclear))[0].action, "unknown");
  await night(fx, "2026-09-08T03:09:00Z", unclear);
  assert.ok(nightlyState(fx).attempt, "it is looked for during ten minutes");
  await night(fx, "2026-09-08T03:10:00Z", unclear);
  const { attempt, lastRun: failed } = nightlyState(fx);
  assert.deepEqual([attempt, failed.outcome, failed.errorCode, failed.error, failed.startedAt], [undefined, "launch-failed", "E_SPAWN_UNCONFIRMED", "the spawn could not be confirmed", "2026-09-08T03:00:00.000Z"]);
  assert.equal(jobLockInfo(fx.dep, NIGHTLY_KEY), null);
  const next = { spawn: (root, agent, opts) => ({ instance: `dev-${opts.purpose}`, home: made.home, launched: true }) };
  assert.equal((await night(fx, "2026-09-09T03:00:00Z", next))[0].action, "launched");
});

/** Record `home` as a permanent agent's, as its start does (aweb.messaging, startPermanentRun). */
const GRANT = "0f8b6a2e-1111-4222-8333-944445555666";
function permanent(home) {
  const path = join(home, "instance.json"), meta = JSON.parse(readFileSync(path, "utf8"));
  writeFileSync(path, JSON.stringify({ ...meta, capabilityMeta: { ...meta.capabilityMeta, "aweb.messaging": { kind: "permanent-run", grant_id: GRANT } } }));
}

// An automation of a permanent agent (lib/org-automations.mjs): one home, by the agent's name, made at the first
// run, started when it is stopped, and told its work as a message. The home is made here by a real spawn in place
// of the owner's (`aweb spawn --permanent`), which the installed journey runs.
test("an organisation's automation makes, starts and tells its permanent agent, in one home", async (t) => {
  const fx = await scheduled({ job: false });
  t.after(leaveEnclosingInstance(fx.base)); // this worker starts a tmux server: as no instance
  const permanentAgent = { name: "dev-keeper", soul: "dev", team: "product" };
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "0 3 * * *", tz: "UTC", permanentAgent, message: "Count the oats." } }] };
  const made = [];
  const io = { makePermanentHome: (agent) => {
    assert.deepEqual(agent, permanentAgent);
    const run = startableHome(fx, "keeper", toldClaude(fx));
    permanent(run.home);
    creatingServer(() => startInstanceSession(run.home));
    made.push(run);
    return run;
  } };
  const at = (iso) => fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(iso), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
  const act = async (iso) => { const [c] = await at(iso); return [c?.action, c?.pending]; };
  const told = (home) => (existsSync(join(home, "told")) ? readFileSync(join(home, "told"), "utf8").split("Count the oats.").length - 1 : 0);

  // Its program reads what it is told: it is up once it says that it waits and the kernel sees it.
  const up = (home) => atItsInputLine(home) && fx.inEnv(() => { try { return inspectInstanceSession(home).state === "unknown"; } catch { return false; } });

  assert.deepEqual(await act("2026-09-07T03:00:00Z"), ["started", true]);
  const [{ home }] = made;
  await waitUntil(() => up(home), "its command runs");
  assert.deepEqual(await act("2026-09-07T03:01:00Z"), ["delivered", false]);
  await waitUntil(() => told(home) === 1, "it is told its work");
  const lastRun = () => readState(fx.dep).jobs[NIGHTLY_KEY].lastRun;
  await at("2026-09-07T03:02:00Z");
  assert.equal(lastRun().stoppedAt, undefined, "it still runs");
  assert.deepEqual([lastRun().who, lastRun().harness], [{ grant: GRANT }, JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).harness], "the run says under which grant");
  // The next night it still runs: told again, and nothing is made or started.
  assert.deepEqual(await act("2026-09-08T03:00:00Z"), ["delivered", false]);
  await waitUntil(() => told(home) === 2, "it is told again");
  // Stopped, it stays stopped until the next night, which starts it in the same home.
  await stopSession(fx, home);
  rmSync(join(home, "harness-ready"));
  assert.deepEqual(await act("2026-09-08T09:00:00Z"), [undefined, undefined]);
  // Its run takes no slot, and its record says when it was over, and how.
  assert.deepEqual([lastRun().outcome, lastRun().stoppedAt, lastRun().sessionEnd], ["delivered", "2026-09-08T09:00:00.000Z", "stopped"]);
  await at("2026-09-08T09:01:00Z");
  assert.equal(lastRun().stoppedAt, "2026-09-08T09:00:00.000Z", "said once");
  assert.deepEqual(await act("2026-09-09T03:00:00Z"), ["started", true]);
  await waitUntil(() => up(home), "its command runs again");
  assert.deepEqual(await act("2026-09-09T03:01:00Z"), ["delivered", false]);
  await waitUntil(() => told(home) === 3, "it is told in the same home");
  assert.equal(made.length, 1);
  await stopSession(fx, home);
});

test("a permanent agent takes none of the host's places, and is not kept waiting for one", async () => {
  const fx = await scheduled({ job: false });
  const permanentAgent = { name: "dev-keeper", soul: "dev", team: "product" };
  const [nightly] = organisationsNightly.schedules;
  const ctx = { triggers: [], schedules: [{ ...nightly, definition: { kind: "wake", cron: "0 3 * * *", tz: "UTC", permanentAgent, message: "Count the oats." } }, { ...nightly, id: "product/other", name: "other" }] };
  const io = {
    makePermanentHome: () => { const run = startableHome(fx, "keeper"); permanent(run.home); return run; },
    spawn: (root, agent, opts) => ({ ...startableHome(fx, opts.purpose), launched: true }), inspect: () => ({ present: true, state: "unknown" }),
  };
  const at = (iso) => fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(iso), io, reg: { maxConcurrent: 1 }, wsList: [fx.dep], ctx }));
  // One place, which the new agent takes, whichever of them comes first.
  assert.deepEqual((await at("2026-09-07T03:00:00Z")).map((c) => c.action).sort(), ["launched", "started"]);
  assert.deepEqual([jobLockInfo(fx.dep, NIGHTLY_KEY), jobLockInfo(fx.dep, "product~other") !== null], [null, true]);
});

test("a permanent agent's start that does not complete is said without a place it never had", async () => {
  const fx = await scheduled({ job: false });
  permanent(startableHome(fx, "keeper").home);
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "0 3 * * *", tz: "UTC", permanentAgent: { name: "dev-keeper", soul: "dev", team: "product" }, message: "Count the oats." } }] };
  const io = { start: () => { throw Object.assign(new Error("You are signed out."), { code: "E_LAUNCH_PREPARATION" }); } };
  const [run] = await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date("2026-09-07T03:00:00Z"), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
  assert.equal(run.reason, "start did not complete (E_LAUNCH_PREPARATION): You are signed out.; it is tried again at the next due time");
});

test("an ordinary agent that has the permanent agent's name is told nothing and started for nothing", async () => {
  const fx = await scheduled({ job: false });
  const { home } = startableHome(fx, "keeper"); // stopped, and nobody's permanent agent
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "0 3 * * *", tz: "UTC", permanentAgent: { name: "dev-keeper", soul: "dev", team: "product" }, message: "Count the oats." } }] };
  const io = {
    start: () => assert.fail("the ordinary agent was started"), input: () => assert.fail("the ordinary agent was told"),
    makePermanentHome: () => { throw Object.assign(new Error("the name dev-keeper is taken"), { code: "E_INSTANCE_NAME_TAKEN" }); },
  };
  const [run] = await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date("2026-09-07T03:00:00Z"), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
  assert.match(run.reason, /E_INSTANCE_NAME_TAKEN\): the name dev-keeper is taken/);
  assert.ok(existsSync(join(home, "instance.json")), "it stays as it is");
});

test("a permanent agent that cannot be made says why, and is asked for again the next night", async () => {
  const fx = await scheduled({ job: false });
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "0 3 * * *", tz: "UTC", permanentAgent: { name: "keeper", soul: "dev", team: "product" }, message: "Count the oats." } }] };
  let asked = 0;
  const io = { makePermanentHome: () => { asked += 1; throw Object.assign(new Error("You are signed out."), { code: "E_PERMANENT_AGENT_UNAVAILABLE" }); } };
  const at = (iso) => fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(iso), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
  const [first] = await at("2026-09-07T03:00:00Z");
  assert.match(first.reason, /keeper could not be started \(E_PERMANENT_AGENT_UNAVAILABLE\): You are signed out\./);
  assert.equal(jobLockInfo(fx.dep, NIGHTLY_KEY), null);
  await at("2026-09-07T03:01:00Z");
  assert.equal(asked, 1, "not every minute");
  await at("2026-09-08T03:00:00Z");
  assert.equal(asked, 2);
});

// Always on: the same message to the same home, due only when the agent does not run. What it does then depends on
// how its session ended: one that fell over is started again, one that a person stopped or retired stays so.
test("an always-on agent is started again when it falls over, and stays stopped when a person stops it", async (t) => {
  const fx = await scheduled({ job: false });
  t.after(leaveEnclosingInstance(fx.base));
  const permanentAgent = { name: "dev-watcher", soul: "dev", team: "product" };
  const definition = { kind: "wake", cron: "* * * * *", tz: "UTC", permanentAgent, alwaysOn: true, message: "Count the oats." };
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition }] };
  const made = [];
  const io = { makePermanentHome: () => {
    const run = startableHome(fx, "watcher", toldClaude(fx));
    permanent(run.home);
    creatingServer(() => startInstanceSession(run.home));
    made.push(run);
    return run;
  } };
  let clock = Date.parse("2026-09-07T03:00:00Z");
  /** `minutes` later, one tick: what it did, and why not. */
  const after = async (minutes) => {
    clock += minutes * 60_000;
    const [c] = await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(clock), io, reg: { maxConcurrent: 1 }, wsList: [fx.dep], ctx }));
    return c;
  };
  const told = (home) => (existsSync(join(home, "told")) ? readFileSync(join(home, "told"), "utf8").split("Count the oats.").length - 1 : 0);
  const up = (home) => atItsInputLine(home) && fx.inEnv(() => { try { return inspectInstanceSession(home).state === "unknown"; } catch { return false; } });
  assert.equal((await after(0)).action, "started");
  const [{ home }] = made;
  await waitUntil(() => up(home), "its command runs");
  assert.equal((await after(1)).action, "delivered");
  await waitUntil(() => told(home) === 1, "it is told that it is on");
  // While it runs nothing is told or started, and it holds none of the machine's slots.
  for (const minutes of [1, 5]) assert.deepEqual([(await after(minutes)).reason, jobLockInfo(fx.dep, NIGHTLY_KEY)], ["it runs", null]);

  const lastRun = () => readState(fx.dep).jobs[NIGHTLY_KEY].lastRun;
  // It ran for less than ten minutes: a first pause of a minute has passed. It is told again.
  await reboot(fx, home);
  assert.equal((await after(1)).action, "started");
  await waitUntil(() => up(home), "it runs again");
  assert.equal((await after(1)).action, "delivered");
  await waitUntil(() => told(home) === 2, "and is told so");
  // Again at once: now the pause is longer, and it grows.
  await reboot(fx, home);
  assert.match((await after(0)).reason, /^it did not stay up after 2 starts; it is started again at 2026-09-07T03:10:00\.000Z$/);
  assert.deepEqual([lastRun().outcome, lastRun().sessionEnd], ["delivered", "lost"], "the run before says how it was over");
  assert.equal((await after(1)).action, "started");
  await waitUntil(() => up(home), "a third time");
  await after(1);
  await waitUntil(() => told(home) === 3, "told a third time");
  // Ten minutes up, and it counts as new: no pause.
  assert.equal((await after(10)).reason, "it runs");
  await reboot(fx, home);
  assert.equal((await after(1)).action, "started");
  await waitUntil(() => up(home), "at once");

  // Before it was told, a person stops it. It stays so, for as long as they like, also over a restart.
  await stopSession(fx, home);
  rmSync(join(home, "harness-ready"));
  for (const minutes of [1, 60, 60 * 24]) assert.match((await after(minutes)).reason, /^dev-watcher was stopped, and stays so: aweb start dev-watcher starts it$/);
  // They start it: it is told, and kept on from then.
  await fx.inEnv(() => startInstanceSession(home));
  await waitUntil(() => up(home), "started by hand");
  assert.equal((await after(1)).action, "delivered");
  await reboot(fx, home);
  assert.equal((await after(1)).action, "started");
  await waitUntil(() => up(home), "kept on again");
  await stopSession(fx, home);

  // Retired: it is not made again behind their back.
  rmSync(home, { recursive: true, force: true });
  assert.match((await after(60)).reason, /^dev-watcher was retired here, and stays so: aweb spawn dev --team product --permanent dev-watcher makes it again$/);
  assert.equal(made.length, 1);
});

// A person stops an agent just when it keeps falling over, and then it is down already.
for (const how of ["its program ended with 1", "its session was lost"]) {
  test(`a stop of an always-on agent that is down holds until somebody starts it: ${how}`, async (t) => {
    const fx = await scheduled({ job: false });
    t.after(leaveEnclosingInstance(fx.base));
    const permanentAgent = { name: "dev-watcher", soul: "dev", team: "product" };
    const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "* * * * *", tz: "UTC", permanentAgent, alwaysOn: true, message: "Count the oats." } }] };
    const { home } = startableHome(fx, "watcher", 'while [ ! -e "$OATS_INSTANCE_HOME/end" ]; do /bin/sleep 0.1; done; exit 1');
    permanent(home);
    const ready = join(home, "harness-ready"), end = join(home, "end");
    let clock = Date.parse("2026-09-07T03:00:00Z");
    const after = async (minutes) => {
      clock += minutes * 60_000;
      const [c] = await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(clock), reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
      return c;
    };
    const falls = async () => {
      if (how === "its session was lost") return reboot(fx, home);
      const { startId } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
      writeFileSync(end, "");
      await waitUntil(() => readStartExited(home)?.startId === startId, "its program to end");
      assert.equal(readStartExited(home).status, 1);
      rmSync(end); rmSync(ready);
    };
    await fx.inEnv(() => creatingServer(() => startInstanceSession(home)));
    await waitUntil(() => existsSync(ready), `${how}: it runs`);
    await falls();
    const stopped = await fx.inEnv(() => stopInstanceSession(home, { graceMs: 5000 }));
    assert.deepEqual([stopped.stopped, stopped.alreadyIdle], [false, true], how);
    for (let minute = 0; minute <= 60; minute++) assert.match((await after(1)).reason, /^dev-watcher was stopped, and stays so: aweb start dev-watcher starts it$/, how);
    assert.equal(existsSync(ready), false, `${how}: nothing started it`);
    // A start by hand lifts it, and it is kept on again.
    const byHand = () => startInstanceSession(home);
    await fx.inEnv(() => (how === "its session was lost" ? creatingServer(byHand) : byHand()));
    await waitUntil(() => existsSync(ready), `${how}: started by hand`);
    await falls();
    assert.equal((await after(1)).action, "started", how);
    await waitUntil(() => existsSync(ready), `${how}: kept on again`);
    await stopSession(fx, home);
  });
}

test("an always-on agent that cannot be made is asked for less and less often", async () => {
  const fx = await scheduled({ job: false });
  const definition = { kind: "wake", cron: "* * * * *", tz: "UTC", permanentAgent: { name: "keeper", soul: "dev", team: "product" }, alwaysOn: true, message: "Count the oats." };
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition }] };
  const asked = [];
  let minute = 0;
  const io = { makePermanentHome: () => { asked.push(minute); throw Object.assign(new Error("You are signed out."), { code: "E_PERMANENT_AGENT_UNAVAILABLE" }); } };
  for (; minute < 200; minute++) await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(Date.parse("2026-09-07T03:00:00Z") + minute * 60_000), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
  assert.deepEqual(asked, [0, 1, 3, 7, 15, 31, 63, 123, 183]);
});

test("an always-on agent that runs and refuses a message has not fallen over", async (t) => {
  const fx = await scheduled({ job: false });
  t.after(leaveEnclosingInstance(fx.base));
  const permanentAgent = { name: "dev-shy", soul: "dev", team: "product" };
  const ctx = { triggers: [], schedules: [{ ...organisationsNightly.schedules[0], definition: { kind: "wake", cron: "* * * * *", tz: "UTC", permanentAgent, alwaysOn: true, message: "Count the oats." } }] };
  const { home } = startableHome(fx, "shy");
  permanent(home);
  // Its home is on a session provider: a lost session is brought back by its message, and a refusal has a code.
  let state = "stopped", told = 0;
  const io = { inspect: () => ({ present: state !== "stopped", state, session: "s-1" }), waitingHold: () => null, start: () => assert.fail("no plain start"),
    input: () => { told += 1; state = "unknown"; throw Object.assign(new Error("not now"), { code: "E_SESSION_INPUT_REFUSED" }); } };
  let minute = 0;
  const after = async (minutes) => {
    minute += minutes;
    const [c] = await fx.inEnv(() => tickWorkspace(fx.dep, { now: new Date(Date.parse("2026-09-07T03:00:00Z") + minute * 60_000), io, reg: { maxConcurrent: 5 }, wsList: [fx.dep], ctx }));
    return c;
  };
  const starts = () => readState(fx.dep).jobs[NIGHTLY_KEY].keptOn.starts;
  assert.match((await after(0)).reason, /input refused: not now/);
  assert.equal(starts(), 1);
  // It runs now, and goes on refusing: that is no start, and after ten minutes it counts as new.
  for (let i = 0; i < 12; i++) await after(1);
  assert.deepEqual([told, starts()], [13, 0]);
  state = "stopped";
  await after(1);
  assert.deepEqual([told, starts()], [14, 1], "it falls over: brought back at once");
});
