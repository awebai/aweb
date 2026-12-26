import "../../../scripts/test-file-tmpdir.mjs";
// The local viewer attaches with tmux's `sync` client feature where tmux has client
// features (3.2 and later), so tmux wraps each redraw in synchronized output (#1193).
// No real tmux: execFileSync and spawnPty are recorders.
import { test } from "node:test";
import assert from "node:assert/strict";
import { localTmuxIo, tmuxHasClientFeatures, tmuxForwardsBoundKey, tmuxReadsPasteMarks } from "../local-tmux-io.mjs";

test("tmuxHasClientFeatures: tmux 3.2 and later, by release number; anything unparsed has none", () => {
  for (const version of ["tmux 3.2", "tmux 3.2a", "tmux 3.3a\n", "tmux 3.5", "tmux 3.7c", "tmux 3.10", "tmux 4.0", "tmux 10.1-rc"]) {
    assert.equal(tmuxHasClientFeatures(version), true, version);
  }
  for (const version of ["tmux 3.0", "tmux 3.0a", "tmux 3.1", "tmux 3.1c", "tmux 2.9a", "tmux 1.8",
    "tmux next-3.6", "tmux master", "tmux openbsd-7.4", "not tmux 3.4", "tmux", "3.4", "", "  ", undefined, null, 3.4]) {
    assert.equal(tmuxHasClientFeatures(version), false, String(version));
  }
});

test("tmuxForwardsBoundKey (#1502): tmux 3.3 and later, and a next-X.Y build as X.Y; anything unparsed does not", () => {
  for (const version of ["tmux 3.3", "tmux 3.3a", "tmux 3.4\n", "tmux 3.8", "tmux 3.10", "tmux 4.0", "tmux next-3.3", "tmux next-3.6"]) {
    assert.equal(tmuxForwardsBoundKey(version), true, version);
  }
  for (const version of ["tmux 3.2a", "tmux 3.2", "tmux 3.0", "tmux 2.9a", "tmux next-3.2", "tmux 10.1-rc", "tmux master",
    "tmux openbsd-7.4", "not tmux 3.4", "tmux", "3.4", "", undefined, null]) {
    assert.equal(tmuxForwardsBoundKey(version), false, String(version));
  }
});

test("tmuxReadsPasteMarks: tmux 3.4 and later, and a next-X.Y build as X.Y; anything unparsed does not", () => {
  for (const version of ["tmux 3.4", "tmux 3.5a\n", "tmux 3.10", "tmux 4.0", "tmux next-3.6"]) assert.equal(tmuxReadsPasteMarks(version), true, version);
  for (const version of ["tmux 3.3", "tmux 3.3a", "tmux 3.2a", "tmux 2.9a", "tmux next-3.3", "tmux master", "not tmux 3.4", "3.4", "", undefined, null]) assert.equal(tmuxReadsPasteMarks(version), false, String(version));
});

test("forwardsBoundKey and readsPasteMarks: the io's tmux, from the same one `tmux -V` as the attach; a failed probe says no", () => {
  for (const [version, forwards, marks] of [["tmux 3.4\n", true, true], ["tmux 3.3a\n", true, false], ["tmux 3.2a\n", false, false], ["", false, false], [() => { throw new Error("ENOENT"); }, false, false]]) {
    const { io, sync, ptys } = recorded(version);
    assert.equal(io.forwardsBoundKey(), forwards, String(version));
    assert.equal(io.readsPasteMarks(), marks, String(version));
    io.spawnPty("=agents:=dev", 80, 24);
    assert.equal(sync.filter(call => call.args.includes("-V")).length, 1, "asked once for all");
    assert.equal(ptys[0].args.includes("sync"), typeof version === "string" && tmuxHasClientFeatures(version), "the attach reads the same answer");
  }
});

/** A localTmuxIo whose `tmux -V` answers `version` (a function to throw). */
function recorded(version, socket = "/memory/tmux.sock") {
  const sync = [], ptys = [];
  const io = localTmuxIo(socket, {
    env: { HOME: "/home/fixture", PATH: "/usr/bin", TMUX: "/tmp/tmux-1000/default,1,0" },
    execFileSync: (bin, args, options) => {
      sync.push({ bin, args, options });
      if (args.at(-1) !== "-V") return "";
      if (typeof version === "function") return version();
      return version;
    },
    spawnPty: (bin, args, options) => { ptys.push({ bin, args, options }); return {}; },
  });
  return { io, sync, ptys };
}

test("spawnPty: tmux 3.2+ attaches with -T sync, before attach-session", () => {
  const { io, ptys } = recorded("tmux 3.4\n");
  io.spawnPty("=agents:=dev", 80, 24);
  assert.deepEqual(ptys[0].args, ["-u", "-S", "/memory/tmux.sock", "-T", "sync", "attach-session", "-t", "=agents:=dev"]);
  assert.equal(ptys[0].bin, "tmux");
});

test("spawnPty: tmux 3.0/3.1, an unparsed version or a failed probe attach exactly as before", () => {
  for (const version of ["tmux 3.0a\n", "tmux 3.1c\n", "tmux next-3.6\n", "", () => { throw new Error("ENOENT"); }]) {
    const { io, ptys } = recorded(version);
    io.spawnPty("=agents:=dev", 80, 24);
    assert.deepEqual(ptys[0].args, ["-u", "-S", "/memory/tmux.sock", "attach-session", "-t", "=agents:=dev"], String(version));
  }
});

test("spawnPty without a saved socket: -u -T sync attach-session", () => {
  const { io, ptys, sync } = recorded("tmux 3.3a", null);
  io.spawnPty("=agents:=dev", 80, 24);
  assert.deepEqual(ptys[0].args, ["-u", "-T", "sync", "attach-session", "-t", "=agents:=dev"]);
  assert.deepEqual(sync[0].args, ["-u", "-V"]);
});

test("the version is asked once per io, with run's own socket and environment, and only to build or attach a viewer", () => {
  const { io, sync, ptys } = recorded("tmux 3.4");
  io.preflight("=agents:=dev"); io.tmux(["set-option", "-t", "=v", "status", "off"]);
  assert.ok(!sync.some(call => call.args.includes("-V")), "nothing asked before an attach");
  io.spawnPty("=agents:=dev", 80, 24); io.spawnPty("=agents:=dev", 100, 30);
  const probes = sync.filter(call => call.args.includes("-V"));
  assert.equal(probes.length, 1, "asked once");
  assert.deepEqual(probes[0].args, ["-u", "-S", "/memory/tmux.sock", "-V"]);
  assert.deepEqual(probes[0].options.env, sync[0].options.env, "the environment every tmux call gets");
  assert.equal(probes[0].options.timeout, 4000);
  assert.ok(ptys.every(pty => pty.args.includes("sync")));
});

test("a failed probe is not asked again: the io attaches without -T for its life", () => {
  let calls = 0;
  const { io, ptys } = recorded(() => { calls++; throw new Error("timed out"); });
  io.spawnPty("=agents:=dev", 80, 24); io.spawnPty("=agents:=dev", 80, 24);
  assert.equal(calls, 1);
  assert.ok(ptys.every(pty => !pty.args.includes("-T")));
});
