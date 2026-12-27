import "../scripts/test-file-tmpdir.mjs";
/** `oats session start --continue`: continues a stopped local tmux home's last recorded
 *  conversation without changing `--resume`'s `E_RESUME_NOT_LOST` contract. */
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { CLI, v2Deployment } from "./helpers/v2-deployment.mjs";
import { briefingCore } from "./helpers/briefing-core.mjs";
import { providerDeployment } from "./helpers/session-provider-fixture.mjs";
import { readBridgeArgs } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { nativeHistoryPath } from "../packages/record/lib/native-history.mjs";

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
  assert.equal(JSON.parse(unread.stdout).error.details?.reason, "no-conversation");
  assert.match(JSON.parse(unread.stdout).error.message, /\(no-conversation\): the last conversation of seat could not be looked up \(.+\); nothing was started$/);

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
  // The stop's text offers --continue only here, where a start takes it (aweb-aeld.144).
  const stopSaid = spawnSync(process.execPath, [CLI, "stop", "seat"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.match(stopSaid.stdout, /in a new conversation, or with --continue in its last one$/m, stopSaid.stderr);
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
