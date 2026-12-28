import "../scripts/test-file-tmpdir.mjs";
/** `oats session start --continue`: continues a stopped local tmux home's last recorded
 *  conversation without changing `--resume`'s `E_RESUME_NOT_LOST` contract. */
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, lutimesSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { CLI, v2Deployment } from "./helpers/v2-deployment.mjs";
import { briefingCore } from "./helpers/briefing-core.mjs";
import { providerDeployment } from "./helpers/session-provider-fixture.mjs";
import { readBridgeArgs } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { nativeHistoryPath } from "../packages/record/lib/native-history.mjs";
import { recordRenewal } from "../lib/renewal-record.mjs";

function makeFixture(t, { harness = "pi", launchConfigs } = {}) {
  const fx = v2Deployment({
    t,
    souls: {
      dev: {
        soul: { work: "directory", capabilities: { "oats.core": { from: "here" } } },
        agents: "# Dev\n",
      },
    },
    capabilities: briefingCore(),
    ...(launchConfigs ? { local: { "launch-configs": launchConfigs } } : {}),
  });
  return { fx, harness };
}

function recordedLocation(home) {
  const dir = nativeHistoryPath(home);
  const receipt = readdirSync(dir).find((n) => n !== "history.json" && n.endsWith(".json"));
  assert.ok(receipt, `expected native record receipt in ${dir}`);
  const row = JSON.parse(readFileSync(join(dir, receipt), "utf8"));
  assert.ok(Array.isArray(row.locations) && row.locations.length > 0, `expected locations in ${receipt}`);
  return row.locations[0];
}

function writePiTranscript(home, sessionId) {
  const root = recordedLocation(home);
  const sessionsDir = join(root, "home-dir");
  mkdirSync(sessionsDir, { recursive: true });
  writeFileSync(
    join(sessionsDir, `${sessionId}.jsonl`),
    JSON.stringify({ type: "session", version: 3, id: sessionId, timestamp: new Date().toISOString(), cwd: home }) + "\n",
  );
}

function writeClaudeTranscript(home, sessionId) {
  const root = recordedLocation(home);
  const slug = home.replace(/[^A-Za-z0-9]/g, "-");
  const projDir = join(root, slug);
  mkdirSync(projDir, { recursive: true });
  writeFileSync(
    join(projDir, `${sessionId}.jsonl`),
    JSON.stringify({ type: "user", cwd: home, sessionId, timestamp: new Date().toISOString(), message: { role: "user", content: "hi" } }) + "\n",
  );
}

test("session start --continue: continues a stopped pi home while --resume still refuses E_RESUME_NOT_LOST", async (t) => {
  const { fx } = makeFixture(t);
  const logFile = join(fx.base, "pi-args.log");
  const piBin = join(fx.env.PATH.split(":")[0], "pi");
  writeFileSync(piBin, `#!/bin/sh\necho "$*" >> "${logFile}"\ntrap "exit 0" TERM INT\nwhile true; do sleep 1; done\n`);
  chmodSync(piBin, 0o755);

  t.after(() => {
    spawnSync(process.execPath, [CLI, "stop", "seat"], { cwd: fx.dep, env: fx.env, stdio: "ignore" });
  });

  const spawned = spawnSync(process.execPath, [CLI, "spawn", "dev", "--name", "seat", "--harness", "pi", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(spawned.status, 0, spawned.stdout + spawned.stderr);
  const home = JSON.parse(spawned.stdout).result.home;
  await new Promise((r) => setTimeout(r, 400));

  // Stop the home explicitly (SESSION_END.STOPPED).
  const stopped = spawnSync(process.execPath, [CLI, "stop", "seat", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(stopped.status, 0, stopped.stderr);

  // Without a recorded conversation, --continue refuses with E_CONTINUE_UNAVAILABLE and starts nothing.
  const noConv = spawnSync(process.execPath, [CLI, "session", "start", "--continue", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.notEqual(noConv.status, 0);
  assert.equal(JSON.parse(noConv.stdout).error.code, "E_CONTINUE_UNAVAILABLE");
  assert.deepEqual(JSON.parse(noConv.stdout).error.details, { reason: "no-conversation", harness: "pi" });

  // A lookup that fails is refused too, and the message says what failed.
  const history = join(nativeHistoryPath(home), "history.json"), kept = readFileSync(history);
  writeFileSync(history, "{");
  const unread = spawnSync(process.execPath, [CLI, "session", "start", "--continue", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  writeFileSync(history, kept);
  assert.equal(JSON.parse(unread.stdout).error.details?.reason, "lookup-failed", "a conversation can be there: this is not that there is none");
  assert.match(JSON.parse(unread.stdout).error.message, /\(lookup-failed\): the last conversation of seat could not be looked up \(.+\); nothing was started$/);

  // --resume on a stopped home STILL refuses with E_RESUME_NOT_LOST (contract unchanged).
  const resumeRefused = spawnSync(process.execPath, [CLI, "session", "start", "--resume", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.notEqual(resumeRefused.status, 0);
  assert.equal(JSON.parse(resumeRefused.stdout).error.code, "E_RESUME_NOT_LOST");

  // Record a pi transcript for this incarnation, then --continue succeeds with --session <id>.
  const sid = "11111111-2222-3333-4444-555555555555";
  writePiTranscript(home, sid);

  const cont = spawnSync(process.execPath, [CLI, "session", "start", "--continue", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(cont.status, 0, cont.stdout + cont.stderr);
  const parsed = JSON.parse(cont.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.result.resume.resumed, true);
  assert.equal(parsed.result.resume.sessionId, sid);
  assert.equal(parsed.result.resume.harness, "pi");

  await new Promise((r) => setTimeout(r, 300));
  const lines = readFileSync(logFile, "utf8").trim().split("\n");
  assert.equal(lines.length, 2);
  assert.match(lines[1], new RegExp(`--session ${sid}`));
  assert.match(lines[1], /OATS continued this session/);
});

test("session start --continue: works for claude-stream wrapper launch and passes --resume <id> through", async (t) => {
  const { fx } = makeFixture(t);
  const logFile = join(fx.base, "stream-args.log");
  const wrapperBin = join(fx.env.PATH.split(":")[0], "claude-stream");
  writeFileSync(wrapperBin, `#!/bin/sh\n# aweb.messaging:claude-stream-bridge:1\necho "$*" >> "${logFile}"\ntrap "exit 0" TERM INT\nwhile true; do sleep 1; done\n`);
  chmodSync(wrapperBin, 0o755);

  // Also verify real readBridgeArgs preserves --resume <id> and continuation prompt.
  const bridgeParsed = readBridgeArgs(["--dangerously-skip-permissions", "--resume", "abc-123", "--", "OATS continued this session."]);
  assert.equal(bridgeParsed.launch, true);
  assert.ok(bridgeParsed.args.includes("--resume"));
  assert.equal(bridgeParsed.args[bridgeParsed.args.indexOf("--resume") + 1], "abc-123");
  assert.equal(bridgeParsed.prompt, "OATS continued this session.");

  // Configure a launch-config pointing executable at claude-stream.
  const cfgFile = join(fx.base, "lc.json");
  writeFileSync(cfgFile, JSON.stringify({ harness: "claude", executable: wrapperBin, yolo: true }));
  const setLc = spawnSync(process.execPath, [CLI, "launch-config", "set", "stream", "--file", cfgFile, "--dir", fx.dep, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(setLc.status, 0, setLc.stdout + setLc.stderr);

  t.after(() => {
    spawnSync(process.execPath, [CLI, "stop", "stream-seat"], { cwd: fx.dep, env: fx.env, stdio: "ignore" });
  });

  const spawned = spawnSync(process.execPath, [CLI, "spawn", "dev", "--name", "stream-seat", "--launch-config", "stream", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(spawned.status, 0, spawned.stdout + spawned.stderr);
  const home = JSON.parse(spawned.stdout).result.home;
  await new Promise((r) => setTimeout(r, 300));

  const stopped = spawnSync(process.execPath, [CLI, "stop", "stream-seat", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(stopped.status, 0, stopped.stderr);

  const sid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  writeClaudeTranscript(home, sid);

  const cont = spawnSync(process.execPath, [CLI, "start", "stream-seat", "--continue", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(cont.status, 0, cont.stdout + cont.stderr);
  const parsed = JSON.parse(cont.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.result.resume.resumed, true);
  assert.equal(parsed.result.resume.sessionId, sid);
  assert.equal(parsed.result.resume.harness, "claude");

  await new Promise((r) => setTimeout(r, 300));
  const lines = readFileSync(logFile, "utf8").trim().split("\n");
  assert.equal(lines.length, 2);
  assert.match(lines[1], new RegExp(`--resume ${sid}`));
});

test("the quiet restart: held, stopped, killed before its start, and started by the next run with its conversation and no turn", async (t) => {
  const { fx } = makeFixture(t);
  const logFile = join(fx.base, "stream-args.log"), wrapperBin = join(fx.env.PATH.split(":")[0], "claude-stream");
  // The stand-in says what the bridge says of itself: it gives notices, and does nothing for two hours.
  const runner = JSON.stringify({ api: 1, notices: true, pid: 1, turn: { running: false, since: new Date(Date.now() - 2 * 3_600_000).toISOString() }, waits: { background: 0, timers: 0, wakeAt: null } });
  writeFileSync(wrapperBin, `#!/bin/sh\n# aweb.messaging:claude-stream-bridge:1\nfor last; do :; done\necho "$* [$last]" >> "${logFile}"\nmkdir -p .oats/live\necho '${runner}' > .oats/live/runner.json\n[ -e "${join(fx.base, "die")}" ] && sleep 1 && exit 1\ntrap "exit 0" TERM INT\nwhile true; do sleep 1; done\n`);
  chmodSync(wrapperBin, 0o755);
  const oats = (...args) => {
    const r = spawnSync(process.execPath, [CLI, ...args, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    return JSON.parse(r.stdout).result;
  };
  const cfgFile = join(fx.base, "lc.json");
  writeFileSync(cfgFile, JSON.stringify({ harness: "claude", executable: wrapperBin, yolo: true }));
  oats("launch-config", "set", "stream", "--file", cfgFile, "--dir", fx.dep);
  t.after(() => { spawnSync(process.execPath, [CLI, "stop", "seat"], { cwd: fx.dep, env: fx.env, stdio: "ignore" }); });
  const { home } = oats("spawn", "dev", "--name", "seat", "--launch-config", "stream");
  const live = (name) => join(home, ".oats", "live", name);
  const launches = () => (existsSync(logFile) ? readFileSync(logFile, "utf8").trim().split("\n") : []);
  /** Waits until the nth program runs and has said what it does (a start removes what the last one said). */
  const launched = async (n) => {
    for (const end = Date.now() + 60_000; launches().length < n || !existsSync(live("runner.json"));) {
      assert.ok(Date.now() < end, `the program ${n} does not run: ${launches().join("; ")}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  };
  await launched(1);
  const sid = "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff";
  writeClaudeTranscript(home, sid);
  assert.deepEqual(oats("instance", "rest", "--running").agents, [{ agent: "seat", needs: false, due: false, reason: "needs no restart" }]);

  recordRenewal(home, { restart: ["old client"] });
  assert.deepEqual(oats("instance", "rest", "--running").agents.map((row) => [row.needs, row.due, row.reason]), [[true, false, "only its client is old, and it was started in the last 24 hours"]]);
  recordRenewal(home, { restart: ["old client", "old local.held"] });
  const status = spawnSync(process.execPath, [CLI, "status"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.match(status.stdout, /rules: needs a restart \(old client, old local\.held\)/, status.stderr);
  const [due] = oats("instance", "rest", "--running").agents;
  assert.deepEqual([due.due, due.why, due.turn, due.reasons], [true, "quiet", false, ["old client", "old local.held"]]);
  assert.equal(oats("instance", "rest", "seat", "--hold").due, true);
  oats("stop", "seat");
  assert.ok(existsSync(live("hold.json")), "the restart's own stop leaves its hold");
  assert.deepEqual(oats("instance", "rest", "--running").agents, [], "a restart that is at work is nobody else's");

  // Killed here: when the hold's time is over, the next run finds the home and only starts it.
  const late = () => writeFileSync(live("hold.json"), JSON.stringify({ api: 1, at: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:02:00.000Z" }));
  late();
  const [left] = oats("instance", "rest", "--running").agents;
  assert.deepEqual([left.due, left.why, left.stopped, left.turn], [true, "unfinished", true, false]);
  const again = oats("start", "seat", "--continue", "--no-turn");
  assert.equal(again.resume.sessionId, sid);
  await launched(2);
  assert.equal(existsSync(live("hold.json")), true, "a start does not say that the program lives");
  assert.deepEqual(oats("instance", "rest", "--running").agents.map((row) => row.why), ["quiet"]);
  assert.equal(existsSync(live("hold.json")), false, "the next run found it running: the restart is over");
  assert.match(launches().at(-1), new RegExp(`--resume ${sid} .*\\[\\]$`), "it starts with no prompt, so with no turn");
  const { text } = JSON.parse(readFileSync(live("notices/waiting.json"), "utf8"));
  assert.match(text, /^Your program was started again at .* with your conversation/);
  assert.doesNotMatch(text, /Your rules changed/);

  // Two of them in a row find the same conversation, and still make one notice.
  oats("stop", "seat");
  assert.equal(oats("start", "seat", "--continue", "--no-turn").resume.sessionId, sid);
  await launched(3);
  assert.equal(launches().length, 3);

  // The new program dies after its start: the next run finds the home, and starts it again.
  oats("stop", "seat");
  late();
  writeFileSync(join(fx.base, "die"), "");
  oats("start", "seat", "--continue", "--no-turn");
  const runs = () => JSON.parse(spawnSync(process.execPath, [CLI, "status", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" }).stdout).agents.flatMap((agent) => agent.instances)[0].running;
  for (const end = Date.now() + 60_000; runs();) assert.ok(Date.now() < end, "it did not die");
  const [dead] = oats("instance", "rest", "--running").agents;
  assert.deepEqual([dead.due, dead.why, dead.stopped], [true, "unfinished", true]);
  rmSync(join(fx.base, "die"));
  const starts = launches().length;
  assert.equal(oats("start", "seat", "--continue", "--no-turn").resume.sessionId, sid);
  await launched(starts + 1);

  // Somebody's stop is a stop: a hold that a dead restart left does not start the agent again.
  late();
  oats("stop", "seat");
  assert.equal(existsSync(live("hold.json")), false);
  assert.deepEqual(oats("instance", "rest", "--running").agents, []);

  // Somebody else's start while a restart is at work, here between its stop and its start: it waits, and the
  // agent comes back with its conversation, never with an empty one in its place.
  const holdFor = (ms) => writeFileSync(live("hold.json"), JSON.stringify({ api: 1, at: new Date().toISOString(), until: new Date(Date.now() + ms).toISOString() }));
  holdFor(120_000);
  const before = launches().length, other = spawn(process.execPath, [CLI, "start", "seat", "--json"], { cwd: fx.dep, env: fx.env });
  let said = "", answer = "";
  other.stderr.on("data", (chunk) => { said += chunk; });
  other.stdout.on("data", (chunk) => { answer += chunk; });
  const closed = new Promise((resolve) => other.once("close", resolve));
  for (const end = Date.now() + 60_000; !/this start waits for its end/.test(said) && other.exitCode === null;) { assert.ok(Date.now() < end, said); await new Promise((r) => setTimeout(r, 50)); }
  assert.equal(launches().length, before, `it started beside the restart: ${launches().at(-1)}`);
  // On a busy machine the restart's own start has the home for some time after it said that the program is
  // started: that is waited for too.
  const slow = join(fx.base, "slow-start.mjs");
  writeFileSync(slow, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
    const real = fs.renameSync;
    fs.renameSync = (from, to) => { real(from, to); if (String(to).endsWith("hold.json")) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2_000); };
    syncBuiltinESMExports();`);
  const own = spawnSync(process.execPath, ["--import", slow, CLI, "start", "seat", "--continue", "--no-turn", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(JSON.parse(own.stdout).result?.resume.sessionId, sid, own.stdout + own.stderr);
  assert.deepEqual([await closed, JSON.parse(answer).error.code], [1, "E_SESSION_RUNNING"], said);
  assert.equal(launches().length, before + 1);
  assert.match(launches().at(-1), new RegExp(`--resume ${sid} `));
  oats("stop", "seat");

  // A restart that never ends its hold (it was killed) keeps no start back after the hold's time.
  holdFor(1_500);
  // A new conversation reads its rules itself: no notice waits for it.
  oats("start", "seat");
  await launched(before + 2);
  assert.doesNotMatch(launches().at(-1), /--resume/);
  assert.equal(existsSync(live("notices/waiting.json")), false);

  // A renewal that is ended in its swap: a SIGTERM waits for the swap's end, and a killed swap is finished by
  // the next run of either command.
  const killer = join(fx.base, "kill-in-the-swap.mjs");
  writeFileSync(killer, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
    const real = fs.renameSync; let first = true;
    fs.renameSync = (from, to) => { real(from, to); if (first && /staging-[^/]+\\/new\\//.test(from)) { first = false; process.kill(process.pid, process.env.KILL_WITH); } };
    syncBuiltinESMExports();`);
  // A killed command leaves its temporary folder: here in one of the fixture's.
  const TMPDIR = join(fx.base, "tmp");
  mkdirSync(TMPDIR);
  const ended = (signal, colour) => {
    fx.commit({ "souls/dev/AGENTS.md": `# Dev\nAnswer in ${colour}.\n` });
    return spawnSync(process.execPath, ["--import", killer, CLI, "instance", "renew", "seat", "--json"], { cwd: fx.dep, env: { ...fx.env, TMPDIR, KILL_WITH: signal }, encoding: "utf8" });
  };
  const rules = () => readFileSync(join(home, "AGENTS.md"), "utf8");
  const term = ended("SIGTERM", "red");
  assert.ok([0, 143].includes(term.status), `${term.status} ${term.signal} ${term.stdout}${term.stderr}`);
  assert.deepEqual([existsSync(live("swap.json")), /Answer in red/.test(rules())], [false, true], "SIGTERM: whole and new");
  assert.deepEqual(readdirSync(TMPDIR), [], "SIGTERM: nothing is left behind");
  assert.equal(ended("SIGKILL", "blue").signal, "SIGKILL");
  assert.equal(existsSync(live("swap.json")), true);
  oats("instance", "rest", "--running");
  assert.deepEqual([existsSync(live("swap.json")), /Answer in blue/.test(rules())], [false, true], "SIGKILL: the next run ends the swap");
  // What the killed one left is one folder. A renewal removes it after an hour: only one of a process that is
  // gone, and no link, no other name.
  const renew = () => assert.equal(spawnSync(process.execPath, [CLI, "instance", "renew", "seat"], { cwd: fx.dep, env: { ...fx.env, TMPDIR }, encoding: "utf8" }).status, 0);
  const [folder, ...more] = readdirSync(TMPDIR);
  assert.match(folder, /^oats-renew-\d+-/);
  assert.deepEqual(more, []);
  renew();
  assert.deepEqual(readdirSync(TMPDIR), [folder]);
  const old = new Date(Date.now() - 2 * 3_600_000), others = [`oats-renew-${process.pid}-aaaaaa`, "oats-renew-notes", "oats-upgrade-plan-aaaaaa"], link = folder.replace(/.{6}$/, "linked"), linked = join(fx.base, "linked");
  for (const name of others) mkdirSync(join(TMPDIR, name));
  mkdirSync(linked);
  symlinkSync(linked, join(TMPDIR, link));
  for (const name of [folder, ...others]) utimesSync(join(TMPDIR, name), old, old);
  lutimesSync(join(TMPDIR, link), old, old);
  renew();
  assert.deepEqual(readdirSync(TMPDIR).sort(), [...others, link].sort(), "only a renewal's own");
  // The quiet restart upgrades the agent: an upgrade that is ended does the same with its own folder.
  for (const name of [...others, link]) rmSync(join(TMPDIR, name), { recursive: true });
  const planner = join(fx.base, "kill-in-the-plan.mjs");
  writeFileSync(planner, `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
    const real = fs.mkdtempSync;
    fs.mkdtempSync = (prefix, ...more) => { const dir = real(prefix, ...more); if (/oats-upgrade-plan-[^/]*$/.test(prefix)) process.kill(process.pid, process.env.KILL_WITH); return dir; };
    syncBuiltinESMExports();`);
  const plan = (KILL_WITH) => spawnSync(process.execPath, [...(KILL_WITH ? ["--import", planner] : []), CLI, "instance", "upgrade", "seat", "--members", "--plan", "--json"], { cwd: fx.dep, env: { ...fx.env, TMPDIR, KILL_WITH }, encoding: "utf8" });
  assert.equal(plan("SIGKILL").signal, "SIGKILL");
  const [leftPlan, ...rest] = readdirSync(TMPDIR);
  assert.match(leftPlan, /^oats-upgrade-plan-\d+-[A-Za-z0-9]{6}$/);
  assert.deepEqual(rest, []);
  assert.equal(plan().status, 0);
  assert.deepEqual(readdirSync(TMPDIR), [leftPlan], "it is not an hour old");
  utimesSync(join(TMPDIR, leftPlan), old, old);
  assert.equal(plan().status, 0);
  assert.deepEqual(readdirSync(TMPDIR), []);
  // A temporary folder that cannot be listed stops no renewal. (No folder is closed to root.)
  if (process.getuid?.() !== 0) { chmodSync(TMPDIR, 0o300); try { renew(); } finally { chmodSync(TMPDIR, 0o700); } }
});

test("session start --continue: refuses bad flag combinations without starting", async (t) => {
  const { fx } = makeFixture(t);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });

  const both = spawnSync(process.execPath, [CLI, "session", "start", "--resume", "--continue", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.notEqual(both.status, 0);
  assert.equal(JSON.parse(both.stdout).error.code, "E_BAD_ARGS");

  const withModel = spawnSync(process.execPath, [CLI, "session", "start", "--continue", "--model", "x", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.notEqual(withModel.status, 0);
  assert.equal(JSON.parse(withModel.stdout).error.code, "E_BAD_ARGS");
});

test("session start --continue: refuses the unproven harness (antigravity) with E_CONTINUE_UNAVAILABLE", async (t) => {
  for (const harness of ["antigravity"]) {
    const { fx } = makeFixture(t);
    const { home } = await fx.spawn("dev", { name: `seat-${harness}`, noLaunch: true });
    const metaPath = join(home, "instance.json");
    const meta = JSON.parse(readFileSync(metaPath, "utf8"));
    meta.harness = harness;
    if (meta.launch) meta.launch.harness = harness;
    writeFileSync(metaPath, JSON.stringify(meta, null, 2) + "\n");

    const res = spawnSync(process.execPath, [CLI, "session", "start", "--continue", "--home", home, "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
    assert.notEqual(res.status, 0, `${harness} must refuse --continue`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.error.code, "E_CONTINUE_UNAVAILABLE", `${harness}: ${res.stdout}`);
    assert.match(parsed.error.message, /resume-unproven/);
  }
});

test("session start --continue: refuses a session-provider home with E_CONTINUE_UNAVAILABLE", async (t) => {
  const fx = providerDeployment(t);
  const { home } = await fx.launch("seat-prov");
  const plan = fx.cli(["instance", "stop", "seat-prov", "--plan", "--json"]).json();
  assert.equal(plan.ok, true, JSON.stringify(plan));
  const applied = fx.cli(["instance", "stop", "seat-prov", "--apply", "--plan-revision", plan.result.planRevision, "--idempotency-key", "stop-prov", "--json"]).json();
  assert.equal(applied.ok, true, JSON.stringify(applied));

  const { error } = fx.cli(["session", "start", "--continue", "--home", home, "--json"]).json();
  assert.equal(error?.code, "E_CONTINUE_UNAVAILABLE");
  assert.match(error.message, /session provider/);
  assert.equal(error.details?.reason, "provider-unsupported");
});
