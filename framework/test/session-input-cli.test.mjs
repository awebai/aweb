import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { writeClaudeStatus } from "./helpers/claude-status.mjs";

const cli = fileURLToPath(new URL("../bin/oats.mjs", import.meta.url));
function fixture(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "oats-input-cli-")));
  t.after(() => {
    const pidFile = join(base, "probe.pid");
    if (existsSync(pidFile)) { try { process.kill(Number(readFileSync(pidFile, "utf8")), "SIGKILL"); } catch {} }
    rmSync(base, { recursive: true, force: true });
  });
  const home = join(base, "instance"), bin = join(base, "bin"), log = join(base, "commands.jsonl"), key = createHash("sha256").update(home).digest("hex");
  const baselines = join(base, ".oats-retirement", "baselines");
  for (const dir of [home, bin, baselines]) mkdirSync(dir, { recursive: true });
  const tmux = { socket: join(base, "inert.sock"), session: "fixture", window: "agent" };
  // Minimal independent endpoint receipts: the production reader still checks
  // their agreement. There is no actual tmux server, model or delivery here.
  writeFileSync(join(home, "instance.json"), JSON.stringify({ launched: true, harness: "claude", tmux }));
  const claude = join(base, ".claude"), status = join(claude, "sessions", "123.json");
  writeClaudeStatus(claude, 123);
  writeFileSync(join(baselines, `${key}.json`), JSON.stringify({ version: 2, home, runtime: { launched: true, tmux } }));
  writeFileSync(join(bin, "tmux"), `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] !== '-u' || args[1] !== '-S' || args[2] !== ${JSON.stringify(tmux.socket)}) process.exit(90);
const command = args[3];
const record = { command, args, ...(command === 'load-buffer' ? { input: fs.readFileSync(0, 'utf8') } : {}) };
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(record) + '\\n');
if (command === process.env.FAIL_COMMAND) process.exit(7);
// The harness: it takes the line at the Enter (unless IGNORED), unless it opens a prompt then: PROMPT_ON_ENTER, and is ON_PASTE from a paste.
const says = (more) => fs.writeFileSync(${JSON.stringify(status)}, JSON.stringify({ ...JSON.parse(fs.readFileSync(${JSON.stringify(status)}, 'utf8')), ...more, statusUpdatedAt: Date.now() }));
if (command === 'send-keys' && !process.env.IGNORED) says(process.env.PROMPT_ON_ENTER ? { status: 'waiting', waitingFor: 'permission prompt' } : { status: 'busy' });
if (command === 'send-keys' && process.env.TURN_FILE) fs.writeFileSync(process.env.TURN_FILE, JSON.stringify({ event: 'turn-start', at: new Date().toISOString() }));
if (command === 'paste-buffer' && process.env.ON_PASTE) says({ status: process.env.ON_PASTE, waitingFor: 'permission prompt' });
if (command === 'list-panes') process.stdout.write(process.env.PANE_ROW || '%12\\t0\\tcodex\\t123\\n');
if (args.includes('capture-pane')) {
  if (process.env.LOOK === 'timeout') {
    process.on('SIGTERM', () => {});
    fs.writeFileSync(${JSON.stringify(join(base, "probe.pid"))}, String(process.pid));
    setInterval(() => {}, 1000);
  } else if (process.env.LOOK === 'unreadable') process.exit(8);
  else {
    const entered = fs.readFileSync(${JSON.stringify(log)}, 'utf8').includes('"command":"send-keys"');
    process.stdout.write('80x24\\n' + (entered && process.env.LOOK === 'dialog' ? 'unrelated dialog' : 'same display') + '\\n80x24\\n');
  }
}
`);
  chmodSync(join(bin, "tmux"), 0o755);
  const env = { PATH: bin, HOME: base, OATS_HOME_DIR: join(base, "oats-home") };
  return { home, base, claude, calls: () => existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map(JSON.parse) : [],
    run(input, extra = {}, fromFile = false) {
      const args = [cli, "session", "input", "--home", home, "--json"];
      if (fromFile) { const file = join(base, "input.txt"); writeFileSync(file, input); args.push("--text-file", file); }
      return spawnSync(process.execPath, args, { cwd: base, env: { ...env, ...extra }, input: fromFile ? undefined : input, encoding: "utf8", timeout: 15000, killSignal: "SIGKILL" });
    } };
}

for (const look of ["unchanged", "dialog", "unreadable", "timeout"]) test(`session input full v1 envelope with inert ${look} display preserves single terminal operations`, (t) => {
  const fx = fixture(t), text = "literal $(touch NEVER)\n`also literal`";
  const result = fx.run(text, { LOOK: look });
  assert.equal(result.status, 0, `${result.stderr}\n${result.error || ""}`);
  assert.deepEqual(JSON.parse(result.stdout), { schemaVersion: 1, ok: true, result: { home: fx.home, backend: "tmux", present: true, state: "unknown", paneId: "%12", submitted: true, verified: true } });
  const calls = fx.calls();
  for (const command of ["load-buffer", "paste-buffer", "send-keys"]) assert.equal(calls.filter(r => r.command === command).length, 1);
  assert.equal(calls.find(r => r.command === "load-buffer").input, text);
  assert.deepEqual(calls.find(r => r.command === "send-keys").args.slice(3), ["send-keys", "-t", "%12", "Enter"]);
  assert.equal(existsSync(join(fx.base, "NEVER")), false);
  if (look === "timeout") {
    const pid = Number(readFileSync(join(fx.base, "probe.pid"), "utf8"));
    assert.throws(() => process.kill(pid, 0), e => e.code === "ESRCH", "timed-out read-only probe is gone despite ignoring TERM");
    rmSync(join(fx.base, "probe.pid"));
  }
});

test("session input CLI keeps input/authority/target refusals before any paste", (t) => {
  const fx = fixture(t);
  for (const text of ["", "bad\0input", "x".repeat(256 * 1024 + 1)]) {
    const result = fx.run(text, {}, true);
    assert.equal(JSON.parse(result.stdout).error.code, "E_BAD_ARGS");
    assert.equal(fx.calls().length, 0);
  }
  const result = fx.run("wake", { PANE_ROW: "%12\t1\tcodex\t123\n" });
  assert.equal(JSON.parse(result.stdout).error.code, "E_SESSION_INPUT_FAILED");
  assert.equal(fx.calls().some(r => r.command === "paste-buffer"), false);
  writeFileSync(join(fx.home, "instance.json"), JSON.stringify({ launched: true, tmux: { socket: "/wrong/socket", session: "fixture", window: "agent" } }));
  const before = fx.calls().length;
  assert.equal(JSON.parse(fx.run("wake").stdout).error.code, "E_RUNTIME_AUTHORITY_MISMATCH");
  assert.equal(fx.calls().length, before);
});

for (const command of ["load-buffer", "paste-buffer", "send-keys"]) test(`session input ${command} failure remains a command error, not an observation`, (t) => {
  const fx = fixture(t), result = fx.run("literal", { FAIL_COMMAND: command });
  assert.equal(result.status, 1, result.stderr);
  const envelope = JSON.parse(result.stdout);
  assert.equal(envelope.schemaVersion, 1);
  assert.equal(envelope.ok, false);
  assert.equal(envelope.error.code, "E_SESSION_INPUT_FAILED");
  assert.equal(fx.calls().filter(r => r.command === command).length, 1);
  assert.ok(fx.calls().filter(r => r.command === "send-keys").length <= 1);
});

// Whatever types into the pane comes through here: an Enter over the harness's own prompt answers it.
const PROMPT = "E_SESSION_PROMPT_OPEN", FAILED = "E_SESSION_INPUT_FAILED";
for (const [what, said, code] of [
  ["a permission prompt", { status: "waiting", waitingFor: "permission prompt" }, PROMPT],
  ["a question", { status: "waiting", waitingFor: "input needed" }, PROMPT],
  ["a menu a person opened", { status: "waiting", waitingFor: "dialog open" }, PROMPT],
  ["a turn under way", { status: "busy" }, FAILED],
  ["a status not known", { status: "new-in-some-version" }, FAILED],
]) test(`session input types nothing over ${what}`, (t) => {
  const fx = fixture(t);
  writeClaudeStatus(fx.claude, 123, said);
  const result = fx.run("y");
  assert.equal(JSON.parse(result.stdout).error.code, code, result.stdout);
  assert.deepEqual(fx.calls().map((r) => r.command), ["list-panes"]);
});

test("session input types nothing where it cannot tell whether a prompt is open", (t) => {
  const fx = fixture(t);
  const refused = () => {
    const result = fx.run("y");
    assert.equal(JSON.parse(result.stdout).error?.code, FAILED, result.stdout);
    assert.equal(fx.calls().some((r) => r.command !== "list-panes"), false);
  };
  rmSync(join(fx.claude, "sessions"), { recursive: true });
  refused();
  writeClaudeStatus(fx.claude, 123, { since: null });
  refused();
  writeClaudeStatus(fx.claude, 123);
});

// Codex and pi say when a turn starts and ends (lib/turn-activity.mjs; Codex's own record of it is
// status-activity.test.mjs's): between two turns since the current start they wait for a message.
const recorded = (fx, more) => writeFileSync(join(fx.home, "instance.json"), JSON.stringify({ ...JSON.parse(readFileSync(join(fx.home, "instance.json"), "utf8")), ...more }));
const turn = (fx, event, at) => { mkdirSync(join(fx.home, ".oats"), { recursive: true }); writeFileSync(join(fx.home, ".oats", "turn.json"), JSON.stringify({ event, at })); };
test("session input reaches pi between its turns, and nothing is typed during one, before the first or after a restart that has had none", (t) => {
  const fx = fixture(t), at = "2026-12-27T08:00:00.000Z", types = () => {
    const before = fx.calls().filter((r) => r.command !== "list-panes").length, { result, error } = JSON.parse(fx.run("wake", { TURN_FILE: join(fx.home, ".oats", "turn.json") }).stdout);
    if (error) assert.deepEqual([error.code, fx.calls().filter((r) => r.command !== "list-panes").length], [FAILED, before], error.message);
    return result?.verified === true;
  };
  recorded(fx, { harness: "pi", createdAt: at });
  assert.equal(types(), false, "no turn yet");
  turn(fx, "turn-start", "2026-12-27T08:01:00.000Z");
  assert.equal(types(), false, "a turn is open");
  turn(fx, "turn-end", "2026-12-27T08:02:00.000Z");
  assert.equal(types(), true, "it waits for a message");
  assert.equal(types(), false, "that one started a turn");
  turn(fx, "turn-end", "2026-12-27T08:03:00.000Z");
  recorded(fx, { restarts: [{ startedAt: "2026-12-27T09:00:00.000Z" }] });
  assert.equal(types(), false, "the turn before the restart says nothing of this session");
});

// A home that names no harness is refused before tmux is asked anything, and is told why and what to do.
test("session input types nothing into an agent on no named harness", (t) => {
  const fx = fixture(t);
  recorded(fx, { harness: undefined });
  const { error } = JSON.parse(fx.run("y").stdout);
  assert.equal(error?.code, FAILED);
  assert.match(error.message, /its harness does not say when it waits for a message, and an Enter would answer any prompt it shows\. Type in its terminal yourself \(oats session attach --home .+\); nothing was sent$/);
  assert.deepEqual(fx.calls(), []);
});

for (const [status, code] of [["waiting", PROMPT], ["busy", FAILED], ["new-in-some-version", FAILED]]) test(`session input sends no Enter when the harness is ${status} after its paste`, (t) => {
  const fx = fixture(t), result = fx.run("y", { ON_PASTE: status });
  assert.equal(JSON.parse(result.stdout).error?.code, code, result.stdout);
  assert.equal(fx.calls().some((r) => r.command === "send-keys"), false);
});

for (const [what, how] of [["nothing", "IGNORED"], ["a prompt", "PROMPT_ON_ENTER"]]) test(`session input is a failure when its Enter led to ${what}`, (t) => {
  const fx = fixture(t), result = fx.run("wake", { [how]: "1", LOOK: "dialog" });
  assert.equal(JSON.parse(result.stdout).error?.code, FAILED, result.stdout);
  assert.equal(fx.calls().filter((r) => r.command === "send-keys").length, 1);
});
