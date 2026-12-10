import "../../../scripts/test-file-tmpdir.mjs";
// A dialog an extension opens raises the home's waiting claim, reason `question`,
// and closing it clears the claim. The events are those of pi 1.5.2
// (core/extensions/runner.js withUIPrompt): `ui_prompt_start` with the dialog's
// kind and, when it has one, its title, then `ui_prompt_end`; nested dialogs are
// one span. The claim is the bridge's one claim, shared with a failed turn's. The
// last tests run the real kernel CLI through the home's shim, and the bridge
// itself (extension/index.ts) in and outside an instance home.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { liveWaiting, setWaiting, validWaitingMessage, waitingHold } from "../../../lib/instance-events.mjs";

import { reportFailedTurn } from "../extension/failed-turn.mjs";
import { reportUiPrompt } from "../extension/ui-prompt.mjs";
import { claimMessage, markPath, processStart, waitingClaim } from "../extension/waiting-claim.mjs";

const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const RUNNER = fileURLToPath(new URL("./run-ui-prompt.mjs", import.meta.url));

const failed = (errorMessage) => ({ messages: [{ role: "assistant", stopReason: "error", errorMessage }] });
const opened = (kind, title) => ({ type: "ui_prompt_start", reason: "ui_prompt", kind, ...(title ? { title } : {}) });

/** The bridge's reports in a home, as index.ts wires them, with pi's events driven by hand:
 *  every handler of an event, in registration order, awaited as pi awaits them. `settled()` on
 *  what it returns resolves once the bridge has taken every step those events asked for, each
 *  kernel call answered (waiting-claim.mjs settled): the wait of a test that then reads the
 *  claim. It has no bound of its own, where a poll's would be a guess at how long a kernel
 *  process takes on a busy host. */
function session(home) {
  const handlers = new Map();
  const pi = { on: (event, handler) => handlers.set(event, [...(handlers.get(event) ?? []), handler]) };
  const claim = waitingClaim(pi, home);
  reportFailedTurn(pi, claim);
  reportUiPrompt(pi, claim);
  const fire = async (event, payload = {}) => { for (const handler of handlers.get(event) ?? []) await handler(payload); };
  fire.settled = () => claim.settled();
  return fire;
}

/** Wait by looking, under a bound: for another process (a second pi's claim, a child's exit), where
 *  no handle of this process's bridge reaches, and for a recording shim's calls. */
const settle = async (done) => { const end = Date.now() + 15000; while (!done()) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => setTimeout(r, 10)); } };
const quiet = () => new Promise((r) => setTimeout(r, 100));

/** A home whose kernel shim records each call's argv, one JSON line each. Only what a
 *  newline ends is a call (failed-turn.test.mjs pins that read). */
function recordingHome(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "oats-pi-prompt-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  writeFileSync(join(home, "instance.json"), "{}\n");
  mkdirSync(join(home, ".oats", "bin"), { recursive: true });
  const shim = join(home, ".oats", "bin", "oats"), log = join(home, "calls");
  writeFileSync(shim, `#!${process.execPath}\nrequire("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`);
  chmodSync(shim, 0o755);
  const calls = () => existsSync(log) ? readFileSync(log, "utf8").split("\n").slice(0, -1).map((line) => JSON.parse(line)) : [];
  return { home, shim, log, calls };
}

/** A home the real kernel CLI writes to, through the shim a launch leaves. */
function kernelHome(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "oats-pi-prompt-real-")));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const home = join(base, "agents", "dev", "instances", "dev-1");
  mkdirSync(join(home, ".oats", "bin"), { recursive: true });
  writeFileSync(join(home, "instance.json"), JSON.stringify({ agent: "dev", instance: "dev-1", createdAt: "2026-01-01T00:00:00.000Z" }));
  symlinkSync(join(REPO_ROOT, "bin", "oats.mjs"), join(home, ".oats", "bin", "oats"));
  return home;
}

const tail = (home) => ["--producer", "oats.pi", "--home", home, "--json"];
const questionArgv = (home, message) => ["instance", "waiting", "set", "--reason", "question", ...(message === undefined ? [] : [`--message=${message}`]), ...tail(home)];
const attentionArgv = (home, message) => ["instance", "waiting", "set", "--reason", "attention", `--message=${message}`, ...tail(home)];
const clearArgv = (home) => ["instance", "waiting", "clear", ...tail(home)];

test("a dialog sets a question claim with its title, and closing it clears the claim", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which option should I take?"));
  await settle(() => calls().length === 1);
  assert.deepEqual(calls()[0], questionArgv(home, "Which option should I take?"));
  await quiet();
  assert.equal(calls().length, 1, "the claim stands while the dialog is open");
  await fire("ui_prompt_end", { type: "ui_prompt_end", reason: "ui_prompt", kind: "select", title: "Which option should I take?" });
  await settle(() => calls().length === 2);
  assert.deepEqual(calls()[1], clearArgv(home));
});

test("a dialog with no title (a custom screen) sets the claim with no text", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  for (const [n, event] of [opened("custom"), { ...opened("input"), title: "  \n " }, {}, undefined].entries()) {
    await fire("ui_prompt_start", event);
    await settle(() => calls().length === 2 * n + 1);
    await fire("ui_prompt_end");
    await settle(() => calls().length === 2 * n + 2);
  }
  assert.deepEqual(calls(), Array.from({ length: 4 }, () => [questionArgv(home), clearArgv(home)]).flat());
});

test("the claim's text is one the kernel accepts, whatever the title, bounded as a failed turn's is", () => {
  assert.equal(claimMessage("Which option?"), "Which option?");
  assert.equal(claimMessage("  Deploy\n\tto   production? "), "Deploy to production?");
  assert.equal(claimMessage(undefined), "");
  assert.equal(claimMessage(42), "");
  for (const title of ["a\n\tb\u2028c", "\u001b[2Jx\u202ey\u200b", "é".repeat(500), "😀".repeat(300)]) {
    assert.ok(validWaitingMessage(claimMessage(title)), JSON.stringify(claimMessage(title)));
  }
  assert.equal([...claimMessage("😀".repeat(300))].length, 200);
  assert.ok(claimMessage("😀".repeat(300)).endsWith("…"));
});

test("a dialog answered before the bridge heard it open leaves no claim: pi does not await a start's handlers before the end", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("ui_prompt_end");
  await fire("ui_prompt_start", opened("confirm", "Continue?"));
  await quiet();
  assert.deepEqual(calls(), [], "no set, and no clear either: nothing of its own, and no run yet");
  await fire("ui_prompt_start", opened("confirm", "And now?"));
  await settle(() => calls().length === 1);
  assert.deepEqual(calls()[0], questionArgv(home, "And now?"), "the next dialog is reported");
});

test("the claim stands until the last of two overlapping spans closes", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "First?"));
  await fire("ui_prompt_start", opened("select", "Second?"));
  await fire("ui_prompt_end");
  await settle(() => calls().length === 2);
  await quiet();
  assert.deepEqual(calls(), [questionArgv(home, "First?"), questionArgv(home, "Second?")], "still open");
  await fire("ui_prompt_end");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls()[2], clearArgv(home));
});

test("a run that starts while a dialog is open leaves the question's claim", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await fire("agent_start");
  await fire("agent_end", { messages: [{ role: "assistant", stopReason: "stop" }] });
  await fire("agent_settled", { aborted: false });
  await settle(() => calls().length === 1);
  await quiet();
  assert.deepEqual(calls(), [questionArgv(home, "Which one?")]);
});

test("a dialog is shown over a failed turn, and the failed turn again once it closes", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("agent_start");
  await fire("agent_end", failed("422: refused"));
  await fire("agent_settled", { aborted: false });
  await settle(() => calls().length === 2);
  await fire("ui_prompt_start", opened("confirm", "Retry?"));
  await settle(() => calls().length === 3);
  await fire("ui_prompt_end");
  await settle(() => calls().length === 4);
  assert.deepEqual(calls(), [clearArgv(home), attentionArgv(home, "Turn failed: 422: refused"), questionArgv(home, "Retry?"), attentionArgv(home, "Turn failed: 422: refused")]);
  await fire("agent_start");
  await settle(() => calls().length === 5);
  assert.deepEqual(calls()[4], clearArgv(home), "the next run clears it");
});

test("a turn that fails while a dialog is open waits for it: the question stands, then the failed turn", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("agent_start");
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await fire("agent_end", failed("503: overloaded"));
  await fire("agent_settled", { aborted: false });
  await settle(() => calls().length === 2);
  await quiet();
  assert.deepEqual(calls(), [clearArgv(home), questionArgv(home, "Which one?")]);
  await fire("ui_prompt_end");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls()[2], attentionArgv(home, "Turn failed: 503: overloaded"));
});

test("a session that ends with a dialog open clears the claim, and waits for the clear", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  const fire = session(home);
  writeFileSync(shim, `#!/bin/sh\nsleep 0.3\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(`${shim}.record`)} "$@"\n`);
  writeFileSync(`${shim}.record`, `require("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  assert.deepEqual(calls(), [], "the set is still under way");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.deepEqual(calls(), [questionArgv(home, "Which one?"), clearArgv(home)], "both landed before the session let go");
});

test("a session that ends after its dialog closed waits for that clear, and adds none", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await settle(() => calls().length === 1);
  writeFileSync(shim, `#!/bin/sh\nsleep 0.3\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(`${shim}.record`)} "$@"\n`);
  writeFileSync(`${shim}.record`, `require("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`);
  await fire("ui_prompt_end");
  assert.equal(calls().length, 1, "the clear is still under way");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.deepEqual(calls(), [questionArgv(home, "Which one?"), clearArgv(home)]);
});

test("a home with no shim, or a kernel that fails, never reaches the session", async (t) => {
  for (const shim of [null, `#!/bin/sh\necho boom >&2\nexit 3\n`]) {
    const { home } = recordingHome(t);
    rmSync(join(home, ".oats", "bin", "oats"));
    if (shim) { writeFileSync(join(home, ".oats", "bin", "oats"), shim); chmodSync(join(home, ".oats", "bin", "oats"), 0o755); }
    const fire = session(home);
    await fire("ui_prompt_start", opened("select", "Which one?"));
    await fire("ui_prompt_end");
    await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  }
});

test("real kernel: the question reads back on the instance and holds a scheduled wake, and neither is left once it is answered", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  assert.equal(waitingHold(home), null, "no claim, no hold");
  await fire("ui_prompt_start", opened("select", "Which option should I take?"));
  await fire.settled();
  assert.notEqual(liveWaiting(home), null);
  const { since, ...shown } = liveWaiting(home);
  assert.deepEqual(shown, { producer: "oats.pi", reason: "question", message: "Which option should I take?" });
  assert.ok(!Number.isNaN(Date.parse(since)));
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" }, "the schedule's read: a wake's Enter would answer the dialog");
  await fire("ui_prompt_end");
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(waitingHold(home), null, "answered: the wake goes");
});

test("real kernel: a dialog with no title is a question with no text, and it holds too", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("custom"));
  await fire.settled();
  assert.notEqual(liveWaiting(home), null);
  assert.equal(liveWaiting(home).reason, "question");
  assert.equal(liveWaiting(home).message, null);
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" });
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.equal(liveWaiting(home), null, "the session's end cleared it before it returned");
});

/** The bridge itself, loaded as pi loads it, in one process: which events it listens to, and
 *  the kernel calls a dialog and the session's end made. */
const RUNNER_ARGV = ["--experimental-strip-types", "--no-warnings", RUNNER];
function runnerEnv(env) {
  const run = { ...process.env, OATS_PKG_ROOT: REPO_ROOT, ...env };
  delete run.NODE_TEST_CONTEXT;
  if (!("OATS_INSTANCE_HOME" in env)) delete run.OATS_INSTANCE_HOME;
  return run;
}
function bridge({ home, env = {}, mode = "dialog-then-quit" }) {
  const r = spawnSync(process.execPath, [...RUNNER_ARGV, mode], { cwd: home, env: runnerEnv(env), encoding: "utf8", timeout: 60000 });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test("the bridge in an instance home reports a dialog and clears it when the session ends", async (t) => {
  const { home, calls } = recordingHome(t);
  const { listens } = bridge({ home, env: { OATS_INSTANCE_HOME: home } });
  assert.ok(listens.includes("ui_prompt_start") && listens.includes("ui_prompt_end"));
  assert.deepEqual(calls(), [questionArgv(home, "Which option should I take?"), clearArgv(home)]);
});

test("no claim outside an OATS home: no instance, or a directory that is not one, listens to no dialog and calls nothing", async (t) => {
  const { home, calls } = recordingHome(t);
  rmSync(join(home, "instance.json"));
  for (const env of [{}, { OATS_INSTANCE_HOME: home }]) {
    const { listens } = bridge({ home, env });
    assert.deepEqual(listens, ["resources_discover"]);
  }
  assert.deepEqual(calls(), []);
  assert.ok(!existsSync(markPath(home)), "and no mark");
});

// ---- the mark: whose claim it is ----

const markOf = (home) => existsSync(markPath(home)) ? JSON.parse(readFileSync(markPath(home), "utf8")) : null;
/** A mark another pi process left, with the claim it stands for, through the kernel. */
function leftBy(home, holder, reason, message) {
  mkdirSync(join(home, ".pi"), { recursive: true });
  writeFileSync(markPath(home), `${JSON.stringify({ token: "another-bridge", reason, ...holder })}\n`);
  setWaiting(home, { producer: "oats.pi", waiting: true, reason, message });
}
/** A process that has ended: its pid, and when it started. */
function gone() {
  const child = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" });
  return { pid: Number(child.stdout), start: "0" };
}

test("the mark names the bridge that set the claim, and is there only while the claim stands", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  assert.equal(markOf(home), null);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await settle(() => calls().length === 1);
  const { token, ...mark } = markOf(home);
  assert.deepEqual(mark, { pid: process.pid, start: processStart(process.pid), reason: "question" });
  assert.match(token, /^[0-9a-f-]{36}$/);
  assert.equal(typeof mark.start, "string", "this host can say when a process started");
  await fire("ui_prompt_end");
  await settle(() => calls().length === 2);
  await settle(() => markOf(home) === null);
  await fire("agent_start");
  await fire("agent_end", failed("422: refused"));
  await fire("agent_settled", { aborted: false });
  await settle(() => calls().length === 3);
  assert.deepEqual({ ...markOf(home), token: undefined }, { ...mark, reason: "attention", token: undefined }, "a failed turn's claim is marked too");
  assert.equal(markOf(home).token, token, "by the same bridge");
});

test("a second pi's run in the home leaves the main pi's open dialog: no clear at its first run, and its failed turn does not replace the question", async (t) => {
  const { home, calls } = recordingHome(t);
  const main = session(home), nested = session(home);
  await main("ui_prompt_start", opened("select", "Which one?"));
  await settle(() => calls().length === 1);
  const mark = markOf(home);
  await nested("session_start", { type: "session_start", reason: "startup" });
  await nested("agent_start");
  await nested("agent_end", failed("422: refused"));
  await nested("agent_settled", { aborted: false });
  await nested("agent_start");
  await nested("session_shutdown", { type: "session_shutdown", reason: "quit" });
  await quiet();
  assert.deepEqual(calls(), [questionArgv(home, "Which one?")], "the nested pi wrote nothing");
  assert.deepEqual(markOf(home), mark, "and the mark is still the main pi's");
  await main("ui_prompt_end");
  await settle(() => calls().length === 2);
  assert.deepEqual(calls()[1], clearArgv(home), "the main pi clears its own");
});

test("real kernel: a second pi process that starts, fails a turn and quits in the home leaves the main pi's question and its hold", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which option should I take?"));
  await fire.settled();
  assert.notEqual(liveWaiting(home), null);
  const before = liveWaiting(home), mark = markOf(home);
  const { listens } = bridge({ home, env: { OATS_INSTANCE_HOME: home }, mode: "failed-run" });
  assert.ok(listens.includes("agent_settled"), "the second pi ran the bridge");
  assert.deepEqual(liveWaiting(home), before, "the same claim, never rewritten");
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" });
  assert.deepEqual(markOf(home), mark);
  await fire("ui_prompt_end");
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(markOf(home), null);
});

test("a second pi's open dialog is claimed once the first pi's has closed: a blocked bridge looks again", async (t) => {
  const { home, calls } = recordingHome(t);
  const first = session(home), second = session(home);
  await first("ui_prompt_start", opened("select", "First?"));
  await settle(() => calls().length === 1);
  await second("ui_prompt_start", opened("select", "Second?"));
  await quiet();
  assert.deepEqual(calls(), [questionArgv(home, "First?")], "the first pi's question stays");
  await first("ui_prompt_end");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls().slice(1), [clearArgv(home), questionArgv(home, "Second?")]);
  assert.equal(markOf(home).reason, "question");
  await second("ui_prompt_end");
  await settle(() => calls().length === 4);
  assert.deepEqual(calls()[3], clearArgv(home));
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(calls().length, 4, "and it stops looking");
});

test("a second pi's failed turn, held back by the first pi's dialog, is shown once that dialog has closed", async (t) => {
  const { home, calls } = recordingHome(t);
  const first = session(home), second = session(home);
  await first("ui_prompt_start", opened("select", "First?"));
  await settle(() => calls().length === 1);
  await second("agent_start");
  await second("agent_end", failed("422: refused"));
  await second("agent_settled", { aborted: false });
  await first("ui_prompt_end");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls().slice(1), [clearArgv(home), attentionArgv(home, "Turn failed: 422: refused")]);
});

test("a blocked bridge whose session ends stops looking", async (t) => {
  const { home, calls } = recordingHome(t);
  const first = session(home), second = session(home);
  await first("ui_prompt_start", opened("select", "First?"));
  await settle(() => calls().length === 1);
  await second("agent_start");
  await second("agent_end", failed("422: refused"));
  await second("agent_settled", { aborted: false });
  await second("session_shutdown", { type: "session_shutdown", reason: "quit" });
  await first("ui_prompt_end");
  await settle(() => calls().length === 2);
  await new Promise((r) => setTimeout(r, 1200));
  assert.deepEqual(calls(), [questionArgv(home, "First?"), clearArgv(home)]);
});

test("a pi that starts and ends with no run clears no leftover, marked or not, and starts no process", async (t) => {
  const { home, calls } = recordingHome(t);
  for (const mark of [null, { token: "another-bridge", reason: "attention", ...gone() }]) {
    if (mark) { mkdirSync(join(home, ".pi"), { recursive: true }); writeFileSync(markPath(home), `${JSON.stringify(mark)}\n`); }
    const fire = session(home);
    await fire("session_start", { type: "session_start", reason: "reload" });
    await fire("session_shutdown", { type: "session_shutdown", reason: "reload" });
    assert.deepEqual(calls(), []);
    assert.deepEqual(markOf(home), mark);
  }
});

test("a question replaces another live pi's failed turn, which that pi then leaves alone", async (t) => {
  const { home, calls } = recordingHome(t);
  const other = session(home), main = session(home);
  await other("agent_start");
  await other("agent_end", failed("422: refused"));
  await other("agent_settled", { aborted: false });
  await settle(() => calls().length === 2);
  await main("ui_prompt_start", opened("select", "Which one?"));
  await settle(() => calls().length === 3);
  assert.deepEqual(calls()[2], questionArgv(home, "Which one?"));
  await other("agent_start");
  await quiet();
  assert.equal(calls().length, 3, "the other pi's next run does not clear the question");
  await main("ui_prompt_end");
  await settle(() => calls().length === 4);
  assert.deepEqual(calls()[3], clearArgv(home));
  await settle(() => markOf(home) === null);
});

test("real kernel: a pi killed with its dialog open leaves its claim, and the home's next pi clears it as it starts", async (t) => {
  const home = kernelHome(t);
  const pi = spawn(process.execPath, [...RUNNER_ARGV, "dialog-then-hang"], { cwd: home, env: runnerEnv({ OATS_INSTANCE_HOME: home }), stdio: ["ignore", "pipe", "inherit"] });
  const exited = new Promise((resolve) => pi.on("exit", resolve));
  t.after(() => { pi.kill("SIGKILL"); });
  // Another process's bridge: its claim is read here once the kernel has it.
  await settle(() => liveWaiting(home) !== null);
  assert.equal(markOf(home).pid, pi.pid);
  pi.kill("SIGKILL");
  await exited;
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" }, "left behind: it would hold every wake");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(waitingHold(home), null);
  assert.equal(markOf(home), null);
});

test("real kernel: a pid that now belongs to another process is not the holder: the mark's start time tells", async (t) => {
  const home = kernelHome(t);
  leftBy(home, { pid: process.pid, start: "not when this process started" }, "question", "Which one?");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(markOf(home), null);
});

test("real kernel: a live holder's question is left at a start and at a first run; a holder whose start cannot be read counts as alive", async (t) => {
  for (const start of [processStart(process.ppid), null]) {
    const home = kernelHome(t);
    leftBy(home, { pid: process.ppid, start }, "question", "Which one?");
    const mark = markOf(home);
    const fire = session(home);
    await fire("session_start", { type: "session_start", reason: "startup" });
    await fire("agent_start");
    await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
    assert.equal(liveWaiting(home)?.message, "Which one?");
    assert.deepEqual(markOf(home), mark);
  }
});

test("real kernel: a failed turn left by a pi that is gone waits for the next run, not the next start", async (t) => {
  const home = kernelHome(t);
  leftBy(home, gone(), "attention", "Turn failed: 422: refused");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire("session_shutdown", { type: "session_shutdown", reason: "reload" });
  await fire.settled();
  assert.equal(liveWaiting(home)?.message, "Turn failed: 422: refused", "still shown: nothing has run since");
  await fire("session_start", { type: "session_start", reason: "reload" });
  await fire("agent_start");
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(markOf(home), null);
});

test("a session that ends on a failed turn leaves the claim and gives up its mark, so the next bridge's first run clears it", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("agent_start");
  await fire("agent_end", failed("422: refused"));
  await fire("agent_settled", { aborted: false });
  await fire("session_shutdown", { type: "session_shutdown", reason: "reload" });
  assert.deepEqual(calls(), [clearArgv(home), attentionArgv(home, "Turn failed: 422: refused")], "no clear: the failed turn still stands");
  assert.equal(markOf(home), null);
  const reloaded = session(home);
  await reloaded("session_start", { type: "session_start", reason: "reload" });
  await quiet();
  assert.equal(calls().length, 2, "not at the start");
  await reloaded("agent_start");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls()[2], clearArgv(home));
});

test("a home where the mark cannot be written still gets its claim set and cleared", async (t) => {
  const { home, calls } = recordingHome(t);
  writeFileSync(join(home, ".pi"), "not a directory\n");
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await settle(() => calls().length === 1);
  await fire("ui_prompt_end");
  await settle(() => calls().length === 2);
  assert.deepEqual(calls(), [questionArgv(home, "Which one?"), clearArgv(home)]);
});

test("a dialog that opens and closes while an earlier write is under way starts no process: a step shows what stands when it runs", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  const fire = session(home);
  writeFileSync(shim, `#!/bin/sh\nsleep 0.3\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(`${shim}.record`)} "$@"\n`);
  writeFileSync(`${shim}.record`, `require("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`);
  await fire("agent_start");
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await fire("ui_prompt_end");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.deepEqual(calls(), [clearArgv(home)], "the first run's clear, and nothing for a dialog already closed");
  assert.equal(markOf(home), null);
});

test("a clear the kernel did not take keeps the mark and is tried again: at the next run, or when the session ends", async (t) => {
  for (const next of ["agent_start", "session_shutdown"]) {
    const { home, shim, log, calls } = recordingHome(t);
    // The first clear is recorded and fails; every other call is recorded and succeeds.
    writeFileSync(shim, `#!${process.execPath}\nconst fs = require("node:fs"), argv = process.argv.slice(2), failed = ${JSON.stringify(join(home, "failed-once"))};\nfs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + "\\n");\nif (argv[2] === "clear" && !fs.existsSync(failed)) { fs.writeFileSync(failed, ""); process.exit(1); }\n`);
    const fire = session(home);
    await fire("ui_prompt_start", opened("select", "Pick one"));
    await settle(() => calls().length === 1);
    await fire("ui_prompt_end");
    await settle(() => calls().length === 2);
    await quiet();
    assert.equal(markOf(home)?.reason, "question", "the claim may still stand, so its mark does");
    await fire(next, { type: next, reason: "quit" });
    await settle(() => calls().length === 3);
    assert.deepEqual(calls(), [questionArgv(home, "Pick one"), clearArgv(home), clearArgv(home)]);
    await settle(() => markOf(home) === null);
  }
});

test("a question's clear the kernel did not take is tried again by itself: a quiet session has no next event to bring it", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  writeFileSync(shim, `#!${process.execPath}\nconst fs = require("node:fs"), argv = process.argv.slice(2), failed = ${JSON.stringify(join(home, "failed-once"))};\nfs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + "\\n");\nif (argv[2] === "clear" && !fs.existsSync(failed)) { fs.writeFileSync(failed, ""); process.exit(1); }\n`);
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Pick one"));
  await settle(() => calls().length === 1);
  await fire("ui_prompt_end");
  await settle(() => calls().length === 3);
  assert.deepEqual(calls(), [questionArgv(home, "Pick one"), clearArgv(home), clearArgv(home)], "no event since the dialog closed");
  await settle(() => markOf(home) === null);
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(calls().length, 3, "once it lands, no more");
});

test("a reload after a question's clear the kernel did not take: the process's next bridge clears it as it starts, and claims its own dialogs", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  const recording = readFileSync(shim, "utf8");
  const before = session(home);
  await before("ui_prompt_start", opened("select", "Q1"));
  await settle(() => calls().length === 1);
  writeFileSync(shim, `#!/bin/sh\nexit 1\n`);
  await before("session_shutdown", { type: "session_shutdown", reason: "reload" });
  assert.deepEqual({ pid: markOf(home)?.pid, reason: markOf(home)?.reason }, { pid: process.pid, reason: "question" }, "left by a bridge of this very process");
  writeFileSync(shim, recording);
  const after = session(home);
  await after("session_start", { type: "session_start", reason: "reload" });
  await settle(() => calls().length === 2);
  assert.deepEqual(calls()[1], clearArgv(home));
  await settle(() => markOf(home) === null);
  await after("ui_prompt_start", opened("select", "Q2"));
  await settle(() => calls().length === 3);
  assert.deepEqual(calls()[2], questionArgv(home, "Q2"));
  await after("ui_prompt_end");
  await settle(() => calls().length === 4);
  assert.deepEqual(calls()[3], clearArgv(home));
});

test("a pi that exits with its question's clear never taken leaves the mark, and the home's next pi clears the claim as it starts", async (t) => {
  const { home, shim, log, calls } = recordingHome(t);
  const recording = readFileSync(shim, "utf8");
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Pick one"));
  await settle(() => calls().length === 1);
  writeFileSync(shim, `#!/bin/sh\necho "$@" >> ${JSON.stringify(`${log}.refused`)}\nexit 1\n`);
  await fire("ui_prompt_end");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.equal(readFileSync(`${log}.refused`, "utf8").split("\n").filter(Boolean).length, 2, "tried at the dialog's close and at the session's end");
  const mark = markOf(home);
  assert.equal(mark?.reason, "question");
  // The pi is gone: its mark now names no live process.
  writeFileSync(markPath(home), `${JSON.stringify({ ...mark, ...gone() })}\n`);
  writeFileSync(shim, recording);
  const nextPi = session(home);
  await nextPi("session_start", { type: "session_start", reason: "startup" });
  await settle(() => calls().length === 2);
  assert.deepEqual(calls()[1], clearArgv(home));
  await settle(() => markOf(home) === null);
});

test("real kernel: a holder that has exited and is not yet reaped is gone", { skip: process.platform === "linux" ? false : "needs /proc" }, async (t) => {
  const home = kernelHome(t);
  // A shell that starts a short child, says its pid and becomes a process that never reaps it.
  const parent = spawn("sh", ["-c", "sleep 0.1 & echo $!; exec sleep 30"], { stdio: ["ignore", "pipe", "inherit"] });
  t.after(() => { parent.kill("SIGKILL"); });
  const pid = Number(await new Promise((resolve) => parent.stdout.once("data", (d) => resolve(String(d).trim()))));
  const state = () => readFileSync(`/proc/${pid}/stat`, "utf8").split(") ").at(-1)[0];
  // The child's own exit, which no bridge reports.
  await settle(() => state() === "Z");
  leftBy(home, { pid, start: processStart(pid) }, "question", "Which one?");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(markOf(home), null);
});

test("real kernel: a second pi that dies with its dialog open is cleared by the pi that lives on, at its next run", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  const run = async () => { await fire("agent_start"); await fire("agent_end", { messages: [{ role: "assistant", stopReason: "stop" }] }); await fire("agent_settled", { aborted: false }); };
  await fire("session_start", { type: "session_start", reason: "startup" });
  await run();
  await fire.settled();
  leftBy(home, gone(), "question", "Nested?");
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" }, "left behind by the second pi");
  await run();
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(waitingHold(home), null);
  assert.equal(markOf(home), null);
});

test("real kernel: a second pi that dies inside the live pi's run, with its dialog open, is cleared when that run ends", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire("agent_start");
  // The start's own clear has landed: the nested pi's question comes after it, and no step of
  // this bridge is under way. One that comes while that clear is under way is the next test's.
  await fire.settled();
  // A nested pi, started by this run and killed in it, leaves its question after the run's start.
  leftBy(home, gone(), "question", "Nested?");
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.pi" });
  await fire("agent_end", { messages: [{ role: "assistant", stopReason: "stop" }] });
  await fire("agent_settled", { aborted: false });
  await fire.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(waitingHold(home), null, "the idle pi gets its wakes");
  assert.equal(markOf(home), null);
});

/** Make the home's first clear the moment a second pi comes and goes: the real kernel takes the
 *  clear, and before the bridge that asked for it hears so, a pi that is gone has left its mark
 *  and its claim. Returns whether that has happened. With `refuseNext`, the clear after that one
 *  fails once, and the kernel never hears of it. */
function leftDuringTheFirstClear(home, holder, reason, message, { refuseNext = false } = {}) {
  const shim = join(home, ".oats", "bin", "oats"), once = join(home, "left-during-the-clear"), refuse = join(home, "refuse-a-clear");
  const mark = `${JSON.stringify({ token: "another-bridge", reason, ...holder })}\n`;
  rmSync(shim);
  writeFileSync(shim, `#!${process.execPath}
const fs = require("node:fs"), argv = process.argv.slice(2);
if (argv[2] === "clear" && fs.existsSync(${JSON.stringify(refuse)})) { fs.rmSync(${JSON.stringify(refuse)}); process.exit(1); }
const { status } = require("node:child_process").spawnSync(process.execPath, [${JSON.stringify(join(REPO_ROOT, "bin", "oats.mjs"))}, ...argv], { stdio: "inherit" });
if (argv[2] !== "clear" || status !== 0 || fs.existsSync(${JSON.stringify(once)})) process.exit(status ?? 1);
import(${JSON.stringify(new URL("../../../lib/instance-events.mjs", import.meta.url).href)}).then(({ setWaiting }) => {
  fs.mkdirSync(${JSON.stringify(join(home, ".pi"))}, { recursive: true });
  fs.writeFileSync(${JSON.stringify(markPath(home))}, ${JSON.stringify(mark)});
  setWaiting(${JSON.stringify(home)}, ${JSON.stringify({ producer: "oats.pi", waiting: true, reason, message })});
  if (${refuseNext}) fs.writeFileSync(${JSON.stringify(refuse)}, "");
  fs.writeFileSync(${JSON.stringify(once)}, "");
});
`);
  chmodSync(shim, 0o755);
  return () => existsSync(once);
}

test("real kernel: a second pi that leaves its question and dies while the live pi's clear is under way is cleared by that step, with no later event", async (t) => {
  const home = kernelHome(t);
  const left = leftDuringTheFirstClear(home, gone(), "question", "Nested?");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire("agent_start");
  await fire.settled();
  assert.ok(left(), "the nested pi's question came after the kernel took the run's clear, and before the bridge read the mark again");
  assert.equal(liveWaiting(home), null, "not left standing with its mark removed, where no later step would find it");
  assert.equal(waitingHold(home), null, "the idle pi gets its wakes");
  assert.equal(markOf(home), null);
});

test("real kernel: a clear that took the bridge's own claim and then failed on a second pi's question left meanwhile: the own claim is gone, so the same failure is shown again", async (t) => {
  const home = kernelHome(t);
  const fire = session(home);
  const fail = async () => { await fire("agent_end", failed("422: refused")); await fire("agent_settled", { aborted: false }); await fire.settled(); };
  await fail();
  assert.equal(liveWaiting(home)?.message, "Turn failed: 422: refused");
  const left = leftDuringTheFirstClear(home, gone(), "question", "Nested?", { refuseNext: true });
  await fire("agent_start");
  await fire.settled();
  assert.ok(left());
  assert.ok(!existsSync(join(home, "refuse-a-clear")), "the nested question's clear was tried, and not taken");
  assert.equal(liveWaiting(home)?.message, "Nested?", "the failed turn's claim is cleared, and the question left in its place stands");
  assert.equal(markOf(home)?.token, "another-bridge", "with its mark");
  await fail();
  assert.equal(liveWaiting(home)?.message, "Turn failed: 422: refused", "this run's failure is shown: the bridge did not take its cleared claim for one still standing");
  assert.equal(markOf(home)?.pid, process.pid);
});

test("real kernel: a second pi's failed turn left while the live pi's clear is under way keeps its mark, and the home's next pi clears it at its first run", async (t) => {
  const home = kernelHome(t);
  const left = leftDuringTheFirstClear(home, gone(), "attention", "Turn failed: 422: refused");
  const fire = session(home);
  await fire("session_start", { type: "session_start", reason: "startup" });
  await fire("agent_start");
  await fire.settled();
  assert.ok(left());
  assert.equal(liveWaiting(home)?.message, "Turn failed: 422: refused", "a failed turn waits for a first run, as one left at any other moment does");
  assert.equal(markOf(home)?.token, "another-bridge", "with its mark, which says whose it is");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  const nextPi = session(home);
  await nextPi("session_start", { type: "session_start", reason: "startup" });
  await nextPi("agent_start");
  await nextPi.settled();
  assert.equal(liveWaiting(home), null);
  assert.equal(markOf(home), null);
});

test("a run that ends with nothing to clear starts no process: its end only reads the mark", async (t) => {
  const { home, calls } = recordingHome(t);
  const fire = session(home);
  await fire("agent_start");
  await settle(() => calls().length === 1);
  for (const aborted of [false, true]) {
    await fire("agent_end", { messages: [{ role: "assistant", stopReason: aborted ? "aborted" : "stop" }] });
    await fire("agent_settled", { aborted });
    await fire("agent_start");
  }
  await quiet();
  assert.deepEqual(calls(), [clearArgv(home)], "the first run's clear, and nothing since");
});

test("real kernel: the bridge clears its own claim and no other producer's", async (t) => {
  const home = kernelHome(t);
  setWaiting(home, { producer: "agent", waiting: true, reason: "attention", message: "my own question" });
  setWaiting(home, { producer: "oats.core", waiting: true, reason: "question", message: "another producer's question" });
  await new Promise((r) => setTimeout(r, 2));
  const fire = session(home);
  await fire("ui_prompt_start", opened("select", "Which one?"));
  await fire.settled();
  assert.equal(liveWaiting(home)?.producer, "oats.pi");
  await fire("ui_prompt_end");
  await fire("session_shutdown", { type: "session_shutdown", reason: "quit" });
  assert.deepEqual(waitingHold(home), { claimReason: "question", producer: "oats.core" }, "a question of another producer still holds");
  setWaiting(home, { producer: "oats.core", waiting: false });
  assert.equal(liveWaiting(home).message, "my own question", "and the agent's own claim stands");
});
