import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { LAUNCH_PANE_FORMAT, launchPaneTarget, launchPromptTransport } from "../lib/launch-prompt-transport.mjs";
import { antigravityTrustScreens, createLaunchPromptController } from "../lib/launch-prompts.mjs";

const target = { socket: "/private/isolated.sock", windowId: "@12", paneId: "%34", pid: "567" };
const fields = ["@12", "%34", "567", "110", "3", "1"];
const header = fields.join("\t");
const output = (first = header, last = first, lines = ["first line", "  selected", ""]) => `${first}\n${lines.join("\n")}\n${last}\n`;
function stub(value = output()) {
  const calls = [];
  const transport = launchPromptTransport({ exec: (...args) => { calls.push(args); return typeof value === "function" ? value(...args) : value; } });
  return { transport, calls };
}

test("launch target comes only from one complete direct response and absolute socket", () => {
  assert.deepEqual(launchPaneTarget(target.socket, "@12\t%34\t567\n"), target);
  for (const response of ["", "@12", "@12\t%34", "@12\t%34\t", "@12\t%34\t0", "@12\t%34\t-1", "@12\t%34\t5x", "name\t%34\t567", "@12\tname\t567", "@12\t%34\t567\textra", "@12\t%34\t567\n@13\t%35\t568"]) {
    assert.throws(() => launchPaneTarget(target.socket, response), /invalid launch pane identity/);
  }
  for (const socket of [undefined, "", "relative.sock"]) assert.throws(() => launchPaneTarget(socket, "@12\t%34\t567"), /invalid launch pane identity/);
});

test("snapshot uses explicit socket and visible unjoined capture, preserving spaces and blank rows", () => {
  const { transport, calls } = stub();
  assert.deepEqual(transport.snapshot(target, 999.9), { ...target, width: 110, height: 3, text: "first line\n  selected\n\n" });
  assert.equal(calls.length, 1);
  const [command, args, options] = calls[0];
  assert.equal(command, "tmux");
  assert.deepEqual(args, ["-u", "-S", target.socket, "display-message", "-p", "-t", target.paneId, `${LAUNCH_PANE_FORMAT}\t#{pane_width}\t#{pane_height}\t#{window_panes}`, ";", "capture-pane", "-p", "-t", target.paneId, ";", "display-message", "-p", "-t", target.paneId, `${LAUNCH_PANE_FORMAT}\t#{pane_width}\t#{pane_height}\t#{window_panes}`]);
  assert.ok(!args.includes("-J"));
  assert.deepEqual(args.slice(args.indexOf("capture-pane"), args.lastIndexOf(";")), ["capture-pane", "-p", "-t", "%34"]);
  assert.deepEqual(options, { encoding: "utf8", timeout: 999, killSignal: "SIGKILL", maxBuffer: 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
});

test("printed trailing spaces alone do not make an unchanged Antigravity prompt fresh on respawn", t => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "oats-lpt-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const screens = antigravityTrustScreens({ workspace: home });
  const prior = ["Accessing workspace:", "", home, "", "Do you trust the contents of this project?",
    "Antigravity CLI requires permission to read, edit, and execute files here.",
    "> Yes, I trust this folder", "  No, exit", "  ↑/↓ Navigate · enter Confirm"];
  const current = prior.with(-1, prior.at(-1) + " ");
  assert.ok(screens.match(current.join("\n"), 110));
  const oldTarget = { ...target, pid: "566" };
  const keys = [];
  let clock = 0, replaced = false;
  const transport = launchPromptTransport({ exec(_command, args) {
    if (args.includes("send-keys")) {
      keys.push(args.at(-1));
      return "";
    }
    const rows = replaced ? current : prior;
    const pid = replaced ? target.pid : oldTarget.pid;
    const line = [target.windowId, target.paneId, pid, "110", rows.length, "1"].join("\t");
    return output(line, line, rows);
  } }, { preserveTrailingSpaces: true });
  const controller = createLaunchPromptController({ home, startId: "spacing-control", screens, transport,
    audit: () => ({ ok: true }), now: () => clock, sleep: ms => { clock += ms; } });
  const token = controller.captureBeforeRespawn(oldTarget);
  assert.equal(token.ok, true);
  replaced = true;
  const result = controller.observeRespawn(target, token);
  assert.equal(result.reason, "blocked: observation timeout");
  assert.deepEqual(result.answers, []);
  assert.deepEqual(keys, []);
});

test("every identity and geometry change during capture is rejected", () => {
  for (const [index, replacement] of [[0, "@13"], [1, "%35"], [2, "568"], [3, "109"], [4, "2"], [5, "2"]]) {
    const changed = [...fields]; changed[index] = replacement;
    assert.throws(() => stub(output(header, changed.join("\t"))).transport.snapshot(target, 100), /identity or geometry changed/);
  }
});

test("stable but foreign identity, split pane, and malformed geometry never pass", () => {
  for (const [index, replacement] of [[0, "@13"], [1, "%35"], [2, "568"], [5, "2"], [5, "0"], [5, "01"], [3, "0"], [3, "wide"], [4, "0"], [4, "3.0"]]) {
    const changed = [...fields]; changed[index] = replacement;
    assert.throws(() => stub(output(changed.join("\t"))).transport.snapshot(target, 100));
  }
  for (const line of ["", "@12\t%34\t567", `${header}\textra`]) assert.throws(() => stub(output(line)).transport.snapshot(target, 100));
});

test("truncated captures, extra rows and partial command failures cannot produce a snapshot", () => {
  for (const value of ["", `${header}\n`, `${header}\nfirst line\n`, output(header, header, []), output(header, header, ["one", "two"]), output(header, header, ["one", "two", "three", "four"])]) {
    assert.throws(() => stub(value).transport.snapshot(target, 100));
  }
  const failure = Object.assign(new Error("capture failed"), { stdout: output(), status: 1 });
  assert.throws(() => stub(() => { throw failure; }).transport.snapshot(target, 100), error => error === failure);
});

test("identity and fixed key submission always use the exact pane and bounded client options", () => {
  const identity = stub("@12\t%34\t567\n");
  assert.deepEqual(identity.transport.identity(target.socket, target.paneId), target);
  assert.deepEqual(identity.calls[0][1], ["-u", "-S", target.socket, "display-message", "-p", "-t", target.paneId, LAUNCH_PANE_FORMAT]);
  assert.equal(identity.calls[0][2].timeout, 1000);
  assert.equal(identity.calls[0][2].killSignal, "SIGKILL");
  const { transport, calls } = stub("");
  for (const key of ["Enter"]) {
    assert.deepEqual(transport.send(target, key, 0.5), { status: "submitted" });
    assert.deepEqual(calls.at(-1)[1], ["-u", "-S", target.socket, "send-keys", "-t", target.paneId, key]);
    assert.equal(calls.at(-1)[2].timeout, 1);
    assert.equal(calls.at(-1)[2].killSignal, "SIGKILL");
  }
  const count = calls.length;
  for (const key of ["Up", "Down", "Tab", "y", "C-m", "Enter Down", ""]) assert.throws(() => transport.send(target, key, 100), /invalid launch action/);
  assert.equal(calls.length, count);
  for (const timeout of [0, -1, NaN, Infinity]) assert.throws(() => transport.snapshot(target, timeout), /invalid launch target/);
  for (const invalid of [{ ...target, socket: "relative" }, { ...target, paneId: "name" }]) assert.throws(() => transport.snapshot(invalid, 100), /invalid launch target/);
  assert.equal(calls.length, count);
  const failure = Object.assign(new Error("timed out"), { code: "ETIMEDOUT", signal: "SIGKILL" });
  assert.throws(() => stub(() => { throw failure; }).transport.send(target, "Enter", 100), error => error === failure);
});

let hasTmux = false;
try { execFileSync("tmux", ["-V"], { stdio: "ignore", timeout: 1000 }); hasTmux = true; } catch {}
test("private tmux: new-window and respawn direct identities bind changed PID and fresh visible bytes", { skip: !hasTmux }, async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "oats-lpt-")));
  const socket = join(dir, "test.sock");
  const run = (...args) => execFileSync("tmux", ["-u", "-S", socket, ...args], { encoding: "utf8", timeout: 3000, killSignal: "SIGKILL", stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => { try { run("kill-server"); } catch {} rmSync(dir, { recursive: true, force: true }); });
  run("-f", "/dev/null", "new-session", "-d", "-s", "isolated", "-x", "110", "-y", "35", "/bin/sh", "-c", "exec sleep 60");
  const transport = launchPromptTransport();
  const created = launchPaneTarget(socket, run("new-window", "-d", "-P", "-F", LAUNCH_PANE_FORMAT, "-t", "=isolated:", "-n", "stub", "/bin/sh", "-c", "printf 'BEFORE-STUB\\n'; exec sleep 60"));
  async function screenWith(identity, marker) {
    for (let attempt = 0; attempt < 100; attempt++) {
      const screen = transport.snapshot(identity, 1000);
      if (screen.text.includes(marker)) return screen;
      await delay(20);
    }
    assert.fail(`isolated stub did not render ${marker}`);
  }
  const before = await screenWith(created, "BEFORE-STUB");
  assert.equal(before.height, 35);
  assert.equal(before.width, 110);
  assert.deepEqual(transport.identity(socket, created.paneId), created);
  const respawned = launchPaneTarget(socket, run("respawn-pane", "-k", "-t", created.paneId, "/bin/sh", "-c", "printf 'AFTER-STUB \\n'; exec sleep 60", ";", "display-message", "-p", "-t", created.paneId, LAUNCH_PANE_FORMAT));
  assert.equal(respawned.windowId, created.windowId);
  assert.equal(respawned.paneId, created.paneId);
  assert.notEqual(respawned.pid, created.pid);
  assert.throws(() => transport.snapshot(created, 1000), /launch pane replaced/);
  const after = await screenWith(respawned, "AFTER-STUB");
  assert.notEqual(after.text, before.text);
  assert.ok(!after.text.includes("BEFORE-STUB"));
  assert.equal(after.text.split("\n")[0], "AFTER-STUB");
  const exactTransport = launchPromptTransport(undefined, { preserveTrailingSpaces: true });
  const exactAfter = exactTransport.snapshot(respawned, 1000);
  assert.equal(exactAfter.text.split("\n")[0], "AFTER-STUB ");
  assert.equal(exactAfter.respawnText, after.text);

  const softWrapped = launchPaneTarget(socket, run("respawn-pane", "-k", "-t", created.paneId, "/bin/sh", "-c", "printf '%0110dOVERFLOW\\n' 0; exec sleep 60", ";", "display-message", "-p", "-t", created.paneId, LAUNCH_PANE_FORMAT));
  const wrapped = await screenWith(softWrapped, "OVERFLOW");
  assert.deepEqual(exactTransport.snapshot(softWrapped, 1000, { beforeRespawn: true }), wrapped);
  assert.throws(() => exactTransport.snapshot(softWrapped, 1000), /incomplete visible capture/);

  run("split-window", "-d", "-t", softWrapped.paneId, "/bin/sh", "-c", "exec sleep 60");
  assert.throws(() => transport.snapshot(softWrapped, 1000), /not exclusively owned/);
});
