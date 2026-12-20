import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync, renameSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createLaunchPromptController, neverSettled } from "../lib/launch-prompts.mjs";
import { DEV_CHANNEL_ENTRIES, FLAG_IGNORED_ENTRIES, STANDING_PLUGIN } from "../lib/launch-prompt-fixtures.mjs";
import { raw296, linux296, standing334, standing346, trustPrompts, sessions, flagIgnored, flagIgnoredHidden, standingFlagIgnored, logoAnimating, rendererFallback, edit } from "./helpers/dev-channel-screens.mjs";

// The prompt screens are real captures; the post-answer session screen is
// SYNTHETIC (any non-blank screen without a question marker completes).
const PLUGIN = "plugin:aweb-channel@awebai-marketplace";
const ENTRY = DEV_CHANNEL_ENTRIES[0].id;
const target = { socket: "/private/test.sock", windowId: "@4", paneId: "%7", pid: "42" };
const session = "SYNTHETIC session ready\n> \n";
const trust = trustPrompts["frame-02-trust-selected.txt"];
const version = { claudeVersion: "2.1.296", claudeVersionSource: "executable-path" };

function setup(t, options = {}) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "oats-launch-prompt-")));
  const home = join(base, "home");
  mkdirSync(home);
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const io = { time: 0, text: raw296, sends: [], audits: [], retained: [], captures: 0, snapshotHook: null, sendHook: null, auditHook: null,
    snapshot(tgt, timeout) {
      assert.ok(timeout > 0 && timeout <= 30000);
      this.captures++;
      const screen = { ...tgt, width: 194, height: 50, text: this.text };
      return this.snapshotHook?.(screen) ?? screen;
    },
    send(tgt, key, timeout) {
      assert.deepEqual(tgt, target);
      assert.ok(timeout > 0 && timeout <= 30000);
      this.sends.push(key);
      if (this.sendHook) return this.sendHook(key);
      this.text = session;
      return { status: "submitted" };
    },
    audit(data) {
      this.audits.push(data);
      return this.auditHook?.(data) ?? { ok: true, row: { at: "2026-10-10T00:00:00.000Z", kind: "launch-prompt", incarnation: "test-incarnation", data: { ...data } }, results: [{ path: join(home, "events.jsonl"), ok: true }, { path: "/unavailable/log", ok: false }] };
    },
  };
  const args = { home, startId: "start-test", channel: PLUGIN, ...version, transport: io, audit: data => io.audit(data),
    retainFrame: input => { io.retained.push({ outcome: input.outcome, recognition: input.recognition, text: input.screen.text }); return { ok: true }; },
    now: () => io.time, sleep: ms => { io.time += ms; } };
  options.configure?.({ args, io, home, base });
  const controller = createLaunchPromptController(args);
  return { controller, io, args, home, base };
}
const terminalRow = io => io.audits.at(-1);

test("the exact prompt gets one audited Enter and completes on a stable session screen", t => {
  const { controller, io, home } = setup(t);
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  assert.equal(result.reason, "recognized launch boundary");
  assert.deepEqual(io.sends, ["Enter"]);
  assert.deepEqual(result.answers, [{ class: "awebDevelopmentChannel", signatureId: ENTRY, status: "submitted" }]);
  assert.deepEqual(io.audits.map(a => a.status), ["attempted", "submitted", "completed"]);
  for (const row of io.audits) {
    assert.equal(row.claudeVersion, "2.1.296");
    assert.equal(row.claudeVersionSource, "executable-path");
    assert.ok(!Object.hasOwn(row, "consentSource"));
    assert.ok(!JSON.stringify(row).includes("SYNTHETIC") && !JSON.stringify(row).includes("WARNING"));
  }
  assert.equal(io.audits[0].signatureId, ENTRY);
  assert.equal(io.audits[0].key, "Enter");
  assert.match(io.audits[0].signatureDigest, /^[a-f0-9]{64}$/);
  assert.equal(result.receipt[0].results[0].path, join(home, "events.jsonl"));
  assert.equal(result.receipt[0].results[1].ok, false);
  assert.deepEqual(io.retained.map(r => [r.outcome, r.recognition]), [["completed", "stable-screen"]]);
  assert.equal(controller.observeNew(target), result);
  assert.equal(io.sends.length, 1);
});

for (const [label, text] of [["2.1.296 linux 80 columns", linux296["80x35"]], ["2.1.296 linux 60 columns", linux296["60x35"]]]) {
  test(`width-independent match answers ${label}`, t => {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    assert.equal(controller.observeNew(target).status, "completed");
    assert.deepEqual(io.sends, ["Enter"]);
  });
}

for (const [i, width] of [110, 80].entries()) {
  const marketplace = linux296[`${width}x35`];
  const standing = standing346[i];
  const cases = [
    ["marketplace argv / marketplace prompt", PLUGIN, marketplace, ENTRY],
    ["standing argv / legacy standing prompt", STANDING_PLUGIN, standing334[i], "aweb-standing-dev-channel-confirmation-1"],
    ["standing argv / updated standing prompt", STANDING_PLUGIN, standing, "aweb-standing-dev-channel-confirmation-2"],
    ["marketplace argv / standing prompt", PLUGIN, standing],
    ["standing argv / marketplace prompt", STANDING_PLUGIN, marketplace],
    ["standing argv / unknown plugin", STANDING_PLUGIN, edit(standing, STANDING_PLUGIN, "plugin:other@inline")],
    ["standing argv / mixed-case footer", STANDING_PLUGIN, edit(standing, "esc to cancel", "Esc to cancel")],
    ["standing argv / stacked question", STANDING_PLUGIN, standing + "\nDo you want to proceed?\n"],
  ];
  for (const phase of ["start", "restart"]) {
    for (const [label, channel, text, signatureId] of cases) {
      test(`channel binding: ${phase} ${width}x35 ${label}`, t => {
        const { controller, io } = setup(t, { configure({ args, io }) {
          args.channel = channel;
          io.snapshotHook = screen => ({ ...screen, width, height: 35 });
        } });
        let result;
        if (phase === "restart") {
          io.text = "SYNTHETIC prior process";
          const token = controller.captureBeforeRespawn({ ...target, pid: "41" });
          assert.equal(token.ok, true);
          io.text = text;
          result = controller.observeRespawn(target, token);
        } else {
          io.text = text;
          result = controller.observeNew(target);
        }
        assert.deepEqual(io.sends, signatureId ? ["Enter"] : [], "only the requested channel may receive input");
        assert.equal(result.status, signatureId ? "completed" : "blocked");
        assert.deepEqual(result.answers, signatureId ? [{ class: "awebDevelopmentChannel", signatureId, status: "submitted" }] : []);
        if (!signatureId) {
          assert.equal(result.reason, "blocked: unexpected prompt");
          assert.deepEqual(io.audits.map(row => row.status), ["blocked"]);
        }
      });
    }
  }
}

test("after Enter a confirmation for the other Claude channel never counts as completion", t => {
  for (const [channel, requested, other] of [
    [PLUGIN, linux296["80x35"], standing346[1]],
    [STANDING_PLUGIN, standing346[1], linux296["80x35"]],
  ]) {
    const { controller, io } = setup(t, { configure({ args, io }) {
      args.channel = channel;
      io.text = requested;
      io.sendHook = () => {
        io.text = other;
        return { status: "submitted" };
      };
    } });
    const result = controller.observeNew(target);
    assert.deepEqual(io.sends, ["Enter"]);
    assert.equal(result.status, "blocked");
    assert.equal(result.reason, "blocked: repeated or unsupported prompt");
  }
});

const nearMisses = [
  ["another plugin", edit(raw296, PLUGIN, "plugin:other-channel@elsewhere")],
  ["two plugins", edit(raw296, `Channels: ${PLUGIN}`, `Channels: ${PLUGIN}, plugin:other@elsewhere`)],
  ["the options in the other order", edit(raw296, "  ❯ 1. I am using this for local development\n    2. Exit", "  ❯ 1. Exit\n    2. I am using this for local development")],
  ["the selection on 2. Exit", edit(raw296, "  ❯ 1. I am using this for local development\n    2. Exit", "    1. I am using this for local development\n  ❯ 2. Exit")],
  ["a trust prompt stacked above", trust + raw296],
  ["one extra line", edit(raw296, "  Enter to confirm", "  Press 1 to continue\n\n  Enter to confirm")],
  ["a missing line", edit(raw296, "  Please use --channels to run a list of approved channels.\n", "")],
  ["a pane too narrow to wrap at word boundaries (real 40 columns)", linux296["40x35"]],
];
for (const [label, text] of nearMisses) {
  test(`near miss: ${label} blocks loudly with no keystroke`, t => {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    const result = controller.observeNew(target);
    assert.equal(result.status, "blocked");
    assert.equal(result.reason, "blocked: unexpected prompt");
    assert.deepEqual(io.sends, []);
    const row = terminalRow(io);
    assert.equal(row.differed.nearest, ENTRY);
    assert.ok(Number.isInteger(row.differed.firstDifference.index));
    assert.ok(row.differed.firstDifference.expected.length <= 40 && row.differed.firstDifference.found.length <= 40);
    assert.ok(io.time >= 2000 && io.time < 2500, "a stable miss blocks once it has held for the 2 s settle window");
    assert.deepEqual(io.retained.map(r => [r.outcome, r.recognition, r.text]), [["blocked", "unmatched", text]], "private evidence holds the full screen");
  });
}

for (const [name, text] of Object.entries(trustPrompts)) {
  test(`real folder-trust prompt ${name} is never answered`, t => {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    assert.equal(controller.observeNew(target).reason, "blocked: unexpected prompt");
    assert.deepEqual(io.sends, []);
  });
}

for (const [name, text] of Object.entries(sessions)) {
  test(`real post-answer session ${name} completes`, t => {
    const { controller, io } = setup(t, { configure({ io }) { io.sendHook = () => { io.text = text; return { status: "submitted" }; }; } });
    assert.equal(controller.observeNew(target).status, "completed");
    assert.deepEqual(io.sends, ["Enter"]);
  });
}

test("a prompt painted in two steps is answered once", t => {
  const partial = raw296.slice(0, raw296.indexOf("  Channels:"));
  const { controller, io } = setup(t, { configure({ io }) {
    io.text = partial;
    io.snapshotHook = s => { if (io.captures === 2) io.text = raw296; return { ...s, text: io.text }; };
  } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  assert.deepEqual(io.sends, ["Enter"]);
});

test("a screen that never settles is an observation timeout at the bound, never a prompt: no key, what differed, the last screen kept", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.snapshotHook = s => ({ ...s, text: `SYNTHETIC spinner ${io.captures}\n` }); } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: observation timeout");
  assert.equal(result.differed.nearest, ENTRY);
  assert.equal(io.time, 30000);
  assert.deepEqual(io.sends, []);
  assert.deepEqual(io.retained.map(r => [r.outcome, r.recognition]), [["blocked", "unmatched"]]);
  assert.match(io.retained[0].text, /^SYNTHETIC spinner \d+\n$/);
});

test("a blank screen is bounded at 30 seconds and 100 ms", t => {
  for (const text of ["", " \n"]) {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    assert.equal(controller.observeNew(target).reason, "blocked: observation timeout");
    assert.equal(io.time, 30000);
    assert.equal(io.captures, 300);
    assert.deepEqual(io.sends, []);
  }
});

test("after the Enter, a question marker blocks with no second key", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.sendHook = () => { io.text = trust; return { status: "submitted" }; }; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: unexpected prompt");
  assert.equal(result.answers[0].status, "submitted");
  assert.deepEqual(io.sends, ["Enter"]);
  assert.deepEqual(io.retained.map(r => [r.outcome, r.recognition]), [["blocked", "unmatched"]]);
});

test("the prompt still showing within 2 s of the Enter is waited out; returning after 2 s blocks", t => {
  const quick = setup(t, { configure({ io }) {
    io.sendHook = () => ({ status: "submitted" });
    io.snapshotHook = s => { if (io.sends.length && io.time >= 1500) io.text = session; return { ...s, text: io.text }; };
  } });
  assert.equal(quick.controller.observeNew(target).status, "completed");
  assert.deepEqual(quick.io.sends, ["Enter"]);

  const stuck = setup(t, { configure({ io }) { io.sendHook = () => ({ status: "submitted" }); } });
  const result = stuck.controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: repeated or unsupported prompt");
  assert.ok(stuck.io.time >= 2000 && stuck.io.time < 3000);
  assert.deepEqual(stuck.io.sends, ["Enter"]);
});

// After the Enter, completion needs SETTLE (2 s) of consecutive clean captures: non-blank, no question
// marker, no entry; the screen may change (a working session repaints). A blank capture restarts
// the window; a marker or the confirmation coming back blocks.
const afterEnter = (paint) => ({ configure({ io }) {
  io.sendHook = () => { io.sentAt = io.time; return { status: "submitted" }; };
  io.snapshotHook = s => (io.sentAt === undefined ? s : { ...s, text: paint(io.time - io.sentAt, io.captures) });
} });

test("completion: a session repainting clean for 2 s completes, at or after 2 s", t => {
  const { controller, io } = setup(t, afterEnter((ms, n) => `SYNTHETIC session ✻ working ${n}\n> \n`));
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  assert.ok(io.time - io.sentAt >= 2000, `completed ${io.time - io.sentAt} ms after the Enter`);
  assert.deepEqual(io.sends, ["Enter"]);
});

test("completion: frames changing every 100 to 300 ms for longer than the window complete at about 2 s, not at the bound", t => {
  // Repaints at 100, 300, 200, 100, 300… ms intervals for 5 s: never the same frame twice in a row.
  const steps = [100, 300, 200];
  const frameAt = ms => { let at = 0, i = 0; while (at + steps[i % 3] <= ms) at += steps[i++ % 3]; return `SYNTHETIC session ✻ working, repaint ${i}\n> \n`; };
  const { controller, io } = setup(t, afterEnter(ms => (ms < 5000 ? frameAt(ms) : session)));
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  const at = io.time - io.sentAt;
  assert.ok(at >= 2000 && at <= 2200, `completed ${at} ms after the Enter`);
  assert.deepEqual(io.sends, ["Enter"]);
});

test("completion: a transient frame, then a question painted at 500 ms, blocks with no second key", t => {
  const { controller, io } = setup(t, afterEnter(ms => (ms < 500 ? rendererFallback : trust)));
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: unexpected prompt");
  assert.deepEqual(io.sends, ["Enter"]);
});

test("completion: the confirmation reappearing at 1.5 s blocks", t => {
  const { controller, io } = setup(t, afterEnter(ms => (ms < 1500 ? session : raw296)));
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: repeated or unsupported prompt");
  assert.ok(io.time - io.sentAt < 2000, "blocked when it came back, not after a window");
  assert.deepEqual(io.sends, ["Enter"]);
});

test("completion: a blank capture restarts the window and never blocks", t => {
  const { controller, io } = setup(t, afterEnter(ms => (ms >= 1000 && ms < 1100 ? "" : session)));
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  assert.ok(io.time - io.sentAt >= 3100, `the blank at 1 s restarted the window: completed ${io.time - io.sentAt} ms after the Enter`);
});

test("completion: blank throughout after the Enter is an observation timeout that says the Enter was sent, never a second key", t => {
  const { controller, io } = setup(t, afterEnter(() => ""));
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: observation timeout");
  assert.equal(result.answers[0].status, "submitted");
  assert.equal(io.time, 30000);
  assert.deepEqual(io.sends, ["Enter"]);
});

test("completion: markers coming and going until the bound never complete", t => {
  const { controller, io } = setup(t, afterEnter((ms, n) => (n % 15 === 0 ? trust : session)));
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked", "a marker inside the window blocks");
  assert.deepEqual(io.sends, ["Enter"]);
});

test("foreign or replaced target and capture failures never send", t => {
  for (const field of ["socket", "windowId", "paneId", "pid", "throw"]) {
    const { controller, io } = setup(t);
    io.snapshotHook = s => {
      if (field === "throw") throw new Error("secret output");
      return { ...s, [field]: "foreign" };
    };
    const result = controller.observeNew(target);
    assert.equal(result.status, "blocked");
    assert.deepEqual(io.sends, []);
    assert.ok(!JSON.stringify(result).includes("secret"));
  }
});

test("home inode substitution after intent prevents input", t => {
  const { controller, io, home } = setup(t);
  io.auditHook = data => {
    if (data.status === "attempted") { renameSync(home, home + "-old"); mkdirSync(home); }
    return { ok: true, results: [{ path: "/actual", ok: true }] };
  };
  assert.equal(controller.observeNew(target).status, "incomplete");
  assert.deepEqual(io.sends, []);
});

test("screen mutation while durable intent is written prevents input", t => {
  const { controller, io } = setup(t);
  io.auditHook = data => { if (data.status === "attempted") io.text = raw296 + "  changed\n"; return { ok: true }; };
  assert.equal(controller.observeNew(target).status, "blocked");
  assert.deepEqual(io.sends, []);
});

test("audit intent failure sends nothing and post-send failure is incomplete without retry", t => {
  for (const status of ["attempted", "submitted"]) {
    const { controller, io } = setup(t);
    io.auditHook = data => ({ ok: data.status !== status, results: [{ path: "/log", ok: data.status !== status }] });
    const result = controller.observeNew(target);
    assert.equal(result.status, "incomplete");
    assert.deepEqual(io.sends, status === "attempted" ? [] : ["Enter"]);
    controller.observeNew(target);
    assert.equal(result.answers.length, 0);
  }
});

test("failed, thrown, and ambiguous key outcomes are never retried or answered", t => {
  for (const result of [{ status: "failed" }, { status: "uncertain" }, undefined, "throw"]) {
    const { controller, io } = setup(t);
    io.sendHook = () => { if (result === "throw") throw new Error("possibly sent"); return result; };
    const observed = controller.observeNew(target);
    assert.equal(observed.status, "incomplete");
    assert.deepEqual(io.sends, ["Enter"]);
    assert.deepEqual(observed.answers, []);
    controller.observeNew(target);
    assert.deepEqual(io.sends, ["Enter"]);
  }
});

test("a second observation is refused and a later valid frame cannot reopen authority", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.sendHook = () => { io.text = trust; return { status: "submitted" }; }; } });
  const result = controller.observeNew(target);
  io.text = raw296;
  assert.equal(controller.observeNew(target), result);
  assert.equal(controller.observeRespawn(target, controller.captureBeforeRespawn({ ...target, pid: "41" })), result);
  assert.deepEqual(io.sends, ["Enter"]);
});

test("respawn requires private old capture, changed PID, exact target and fresh bytes", t => {
  for (const mode of ["valid", "same-pid", "stale", "foreign", "missing", "forged"]) {
    const { controller, io } = setup(t);
    io.text = mode === "stale" ? raw296 : "old process screen";
    const old = { ...target, pid: mode === "same-pid" ? target.pid : "41" };
    const token = mode === "missing" ? undefined : mode === "forged" ? { ok: true } : controller.captureBeforeRespawn(old);
    io.text = raw296;
    const result = controller.observeRespawn(mode === "foreign" ? { ...target, paneId: "%9" } : target, token);
    assert.equal(result.status, mode === "valid" ? "completed" : "blocked", mode);
    if (mode !== "valid") assert.deepEqual(io.sends, []);
  }
});

test("respawn waits for visible bytes to change even after PID changes", t => {
  const { controller, io } = setup(t);
  const token = controller.captureBeforeRespawn({ ...target, pid: "41" });
  io.snapshotHook = s => {
    if (io.captures === 3) io.text = "";
    if (io.captures === 4) io.text = raw296;
    return { ...s, text: io.text };
  };
  assert.equal(controller.observeRespawn(target, token).status, "completed");
  assert.ok(io.time >= 200);
});

test("a respawn resize before the fresh screen blocks: the old prompt cannot be reflowed into a match", t => {
  const { controller, io } = setup(t);
  const token = controller.captureBeforeRespawn({ ...target, pid: "41" });
  io.snapshotHook = s => ({ ...s, width: 120, text: io.text + " " });
  assert.equal(controller.observeRespawn(target, token).reason, "blocked: respawn geometry changed before fresh screen");
  assert.deepEqual(io.sends, []);
});

test("creation-time home identity cannot be replaced before controller construction", t => {
  const { controller, io } = setup(t, { configure({ args }) { args.expectedHomeIdentity = { dev: -1, ino: -1 }; } });
  assert.notEqual(controller.observeNew(target).status, "completed");
  assert.deepEqual(io.sends, []);
});

test("pre-respawn capture and dispatch share the original 30-second deadline", t => {
  const { controller, io } = setup(t);
  io.text = "old screen";
  io.snapshotHook = screen => { io.time += 19000; return screen; };
  const before = controller.captureBeforeRespawn({ ...target, pid: "41" });
  assert.equal(before.ok, true);
  io.time += 1000; // Time spent dispatching belongs to this same authority.
  io.snapshotHook = screen => screen;
  io.text = "";
  const result = controller.observeRespawn(target, before);
  assert.equal(result.reason, "blocked: observation timeout");
  assert.equal(io.time, 30000);
  assert.equal(io.captures, 101);
  assert.deepEqual(io.sends, []);
});

test("constructor deadline can expire before any dispatch observation", t => {
  const { controller, io } = setup(t);
  io.time = 30000;
  assert.equal(controller.observeNew(target).reason, "blocked: observation timeout");
  assert.equal(io.captures, 0);
  assert.deepEqual(io.sends, []);
});

test("an unknown Claude version is audited as unknown and never gates", t => {
  const { controller, io } = setup(t, { configure({ args }) { args.claudeVersion = "unknown"; args.claudeVersionSource = "unknown"; } });
  assert.equal(controller.observeNew(target).status, "completed");
  assert.ok(io.audits.every(a => a.claudeVersion === "unknown" && a.claudeVersionSource === "unknown"));
});

test("a private evidence failure on completion is incomplete; on a block it is noted in the reason", t => {
  const done = setup(t, { configure({ args }) { args.retainFrame = () => ({ ok: false }); } });
  assert.equal(done.controller.observeNew(target).reason, "private launch evidence retention failed");
  const miss = setup(t, { configure({ args, io }) { io.text = nearMisses[0][1]; args.retainFrame = () => { throw new Error("raw os text"); }; } });
  const result = miss.controller.observeNew(target);
  assert.equal(result.reason, "blocked: unexpected prompt; private launch evidence retention failed");
  assert.ok(!JSON.stringify(result).includes("raw os text"));
});

test("every question marker blocks after the Enter, and none suppresses the initial confirmation", async t => {
  const { CLAUDE_QUESTION_MARKERS } = await import("../lib/launch-prompt-completion.mjs");
  assert.ok(CLAUDE_QUESTION_MARKERS.filter(m => raw296.includes(m)).length >= 3, "the confirmation itself carries markers");
  for (const marker of CLAUDE_QUESTION_MARKERS) {
    const { controller, io } = setup(t, { configure({ io }) { io.sendHook = () => { io.text = `SYNTHETIC session\n  ${marker}\n`; return { status: "submitted" }; }; } });
    const result = controller.observeNew(target);
    assert.equal(result.reason, "blocked: unexpected prompt", marker);
    assert.deepEqual(io.sends, ["Enter"], marker);
  }
});

test("Claude ignoring the flag (its notice block visible) is flag-ignored: no key, audited, evidence kept", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.snapshotHook = s => ({ ...s, text: io.text.replace(/Retrying in \d+s/, `Retrying in ${io.captures}s`) }); io.text = flagIgnored; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "flag-ignored");
  assert.equal(result.reason, "channels-unavailable");
  assert.equal(result.signatureId, FLAG_IGNORED_ENTRIES[0].id);
  assert.deepEqual(result.answers, []);
  assert.deepEqual(io.sends, []);
  assert.deepEqual(io.audits.map(a => [a.status, a.reason, a.signatureId]), [["flag-ignored", "channels-unavailable", FLAG_IGNORED_ENTRIES[0].id]]);
  assert.ok(!Object.hasOwn(io.audits[0], "differed") && !Object.hasOwn(result, "differed"));
  assert.deepEqual(io.retained.map(r => [r.outcome, r.recognition]), [["flag-ignored", "notice-block"]]);
  assert.ok(!JSON.stringify(io.audits).includes("Channels are not"));
});

test("a flag-ignored notice for the other channel blocks with zero input", t => {
  for (const [channel, text] of [[PLUGIN, standingFlagIgnored[1]], [STANDING_PLUGIN, flagIgnored]]) {
    const { controller, io } = setup(t, { configure({ args, io }) { args.channel = channel; io.text = text; } });
    const result = controller.observeNew(target);
    assert.equal(result.status, "blocked");
    assert.equal(result.reason, "blocked: unexpected prompt");
    assert.deepEqual(io.sends, []);
    assert.deepEqual(io.audits.map(row => row.status), ["blocked"]);
  }
});

test("the flag-ignored notice beside a question Claude asks is a loud miss, never a successful start", t => {
  const question = edit(flagIgnored, "❯ @TASK.md\n", "Do you want to proceed?\n❯ 1. Yes\n  2. No\nEnter to confirm · Esc to cancel\n");
  const { controller, io } = setup(t, { configure({ io }) { io.text = question; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: unexpected prompt");
  assert.deepEqual(io.sends, []);
  assert.ok(!io.audits.some(a => a.status === "flag-ignored"));
});

test("a respawn that shows the flag-ignored notice is flag-ignored, after ownership is proven", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.text = sessions["seq-06-session-after-channel.txt"]; } });
  const token = controller.captureBeforeRespawn(target);
  io.text = flagIgnored;
  const result = controller.observeRespawn({ ...target, pid: "43" }, token);
  assert.equal(result.status, "flag-ignored");
  assert.deepEqual(io.sends, []);
});

test("a running Claude session with the notice hidden blocks with no key and says Claude's session UI was shown", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.text = flagIgnoredHidden; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.reason, "blocked: unexpected prompt");
  assert.equal(result.claudeSessionShown, true);
  assert.equal(io.audits.at(-1).claudeSessionShown, true);
  assert.deepEqual(io.sends, []);
});

test("a running session caught with its logo mid-animation also says Claude's session UI was shown", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.text = logoAnimating; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.equal(result.claudeSessionShown, true);
  assert.deepEqual(io.sends, []);
});

test("a foreign prompt or a near-miss never says Claude's session UI was shown", t => {
  const banner = flagIgnoredHidden;
  for (const text of [trust, edit(raw296, PLUGIN, "plugin:other@x"), "SYNTHETIC question?\n",
    edit(banner, " ▐▛███▛█   Claude Code v2.1.296", " ▐▛███▛█   Claude Code 2.1.296"),
    edit(banner, " ▐▛███▛█   Claude Code v2.1.296", " ▐▛███▛█   Claude Code v2.1"),
    edit(banner, " ▐▛███▛█   Claude Code v2.1.296", " ▐▛███▛█   Claude Codex v2.1.296"),
    "Accessing workspace\n" + banner,
    edit(logoAnimating, "█▟         Claude Code v2.1.296", "█▟  x      Claude Code v2.1.296"),
    edit(logoAnimating, "█▟         Claude Code v2.1.296", "█▟         Claude Code v2.1")]) {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    const result = controller.observeNew(target);
    assert.equal(result.status, "blocked");
    assert.ok(!Object.hasOwn(result, "claudeSessionShown"), text.slice(0, 40));
    assert.ok(!Object.hasOwn(io.audits.at(-1), "claudeSessionShown"));
    assert.deepEqual(io.sends, []);
  }
});

test("after the Enter, a session screen with a question never says the flag was ignored", t => {
  const { controller, io } = setup(t, { configure({ io }) { io.sendHook = () => { io.text = flagIgnoredHidden + "Do you want to proceed?\n❯ 1. Yes\n"; return { status: "submitted" }; }; } });
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.ok(!Object.hasOwn(result, "claudeSessionShown"));
});

// A3b's settle window: a frame that is neither an entry nor a recognised session is no verdict
// while it keeps changing or until it has held for SETTLE (2 s). Claude prints transient frames
// while it starts (here its renderer fallback notice, held about 1 s under load on Linux).
const after = (ms, first, next) => ({ configure({ io }) { let switched = false; io.text = first;
  io.snapshotHook = s => { if (!switched && io.time >= ms) { switched = true; io.text = next; } return { ...s, text: io.text }; }; } });

test("a transient starting frame held for 1 s, then the flag-ignored notice, is flag-ignored", t => {
  const { controller, io } = setup(t, after(1000, rendererFallback, flagIgnored));
  const result = controller.observeNew(target);
  assert.equal(result.status, "flag-ignored");
  assert.deepEqual(io.sends, []);
  assert.ok(io.time >= 1000);
});

test("a transient starting frame held for 1 s, then the confirmation, gets exactly one Enter and completes", t => {
  const { controller, io } = setup(t, after(1000, rendererFallback, raw296));
  const result = controller.observeNew(target);
  assert.equal(result.status, "completed");
  assert.deepEqual(io.sends, ["Enter"]);
  assert.deepEqual(io.audits.map(a => a.status), ["attempted", "submitted", "completed"]);
});

test("an unknown frame blocks only once it has held for the settle window, never before", t => {
  for (const text of [rendererFallback, trust]) {
    const { controller, io } = setup(t, { configure({ io }) { io.text = text; } });
    const result = controller.observeNew(target);
    assert.equal(result.status, "blocked");
    assert.equal(result.reason, "blocked: unexpected prompt");
    assert.ok(io.time >= 2000, `blocked at ${io.time} ms`);
    assert.ok(io.time <= 2200, `blocked at ${io.time} ms`);
    assert.deepEqual(io.sends, []);
  }
});

test("an unknown frame that changes before the settle window restarts it", t => {
  const { controller, io } = setup(t, after(1500, rendererFallback, trust));
  const result = controller.observeNew(target);
  assert.equal(result.status, "blocked");
  assert.ok(io.time >= 3500, `the second frame held its own 2 s: blocked at ${io.time} ms`);
  assert.deepEqual(io.sends, []);
});

test("a reason says the screen never settled with or without the evidence-failure suffix, and never for a prompt", () => {
  assert.equal(neverSettled("blocked: observation timeout"), true);
  assert.equal(neverSettled("blocked: observation timeout; private launch evidence retention failed"), true);
  for (const reason of ["blocked: unexpected prompt", "blocked: unexpected prompt; private launch evidence retention failed", "launch prompt completion not observed", undefined, null]) assert.equal(neverSettled(reason), false, String(reason));
});

test("a never-settled screen whose evidence write fails is still an observation timeout", t => {
  const { controller, io } = setup(t, { configure({ args, io }) { args.retainFrame = () => ({ ok: false }); io.snapshotHook = s => ({ ...s, text: `SYNTHETIC spinner ${io.captures}\n` }); } });
  const result = controller.observeNew(target);
  assert.equal(result.reason, "blocked: observation timeout; private launch evidence retention failed");
  assert.equal(neverSettled(result.reason), true);
  assert.deepEqual(io.sends, []);
});
