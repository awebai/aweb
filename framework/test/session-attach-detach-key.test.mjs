import "../scripts/test-file-tmpdir.mjs";
// `oats session attach` in a real terminal: the viewer's lifetime there, from the session it makes
// to its removal. `--detach-key <key>` (awebai/oats#856) is one key that leaves the viewer; a
// hang-up, termination or interrupt, early or late, still removes it (awebai/oats#1243).
//
// Real tmux throughout, never the operator's (the conventions of test/tmux-own-server.test.mjs): the
// fixture owns a private TMUX_TMPDIR and every server here is a socket inside the fixture. AGENTS is
// the server the homes record. A viewer needs a terminal, so each one is the real CLI in a pane of
// TERM, a second private server: keys are sent to that pane as a terminal would send them, and the
// pane's shell records the command's exit status. docs/execution-targets.md owns the rules.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { SESSION_DETACHED_EXIT, isDetachKey, prepareSessionViewer, tmuxForwardsBoundKey, tmuxReadsPasteMarks } from "../lib/session-viewer.mjs";
import { fixtureBase, isolateSessionEnvironment, systemExecutable, waitUntil } from "./helpers/host-fixture.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

const CLI = resolve(new URL("../bin/oats.mjs", import.meta.url).pathname);
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

const REAL_TMUX = systemExecutable("tmux");
const base = fixtureBase("oats-dk-"); // short: two socket paths live in it
const restoreEnvironment = isolateSessionEnvironment(base);
const WRAPPER = join(base, "system-bin", "tmux");
const AGENTS = join(base, "agents.sock");
const TERM = join(base, "term.sock");
const SESSION = "team";
const fx = v2Deployment();

const tmuxOn = (socket, ...args) => execFileSync("tmux", ["-u", "-S", socket, ...args], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "pipe"] }).trim();
const lines = (text) => text.split("\n").filter(Boolean);
const sessionsOf = (socket) => { try { return lines(tmuxOn(socket, "list-sessions", "-F", "#{session_name}")); } catch { return []; } };
const viewerSessions = () => sessionsOf(AGENTS).filter((s) => s.startsWith("oatsview-"));
/** The sessions that have a client attached, one entry per client. */
const attached = () => lines(tmuxOn(AGENTS, "list-clients", "-F", "#{session_name}"));
/** Every key table of a server and the keys it binds, from the UNFILTERED list: `list-keys -T
 *  <table>` prints nothing for a table that holds exactly one binding. tmux prints a key escaped
 *  for its own parser (`C-\` as `C-\\`); the keys here are as they are typed. */
function keyTables(socket = AGENTS) {
  const tables = {};
  for (const line of lines(tmuxOn(socket, "list-keys"))) {
    const bound = /^bind-key\s+(?:-r\s+)?-T\s+(\S+)\s+(\S+)/.exec(line);
    if (bound) (tables[bound[1]] ||= []).push(bound[2].replace(/\\(.)/g, "$1"));
  }
  for (const keys of Object.values(tables)) keys.sort();
  return tables;
}
/** The keys every viewer's table holds: the two mouse bindings and the scrollback key, which tmux
 *  lists as `S-PPage` (bound as `S-PageUp`). */
const VIEWER_KEYS = ["MouseDrag1Pane", "S-PPage", "WheelUpPane"];
/** The keys a viewer's table holds: the viewer's own, and its detach key when it has one. */
const bindings = (...keys) => [...VIEWER_KEYS, ...keys].sort();
/** An earlier kernel's server-wide tables of viewers without a key: no viewer makes them now, and
 *  nothing removes them (the sweep leaves what is not a viewer's). */
const LOCKED = "oatsview-locked";
const LOCKED_PREFIX = "oatsview-locked-prefix";
/** Every viewer has tables of its own, named as its session; a viewer without a key has a C-b
 *  table beside it, `<session>-prefix`, on a tmux that forwards a key after C-b (#1502 part D). */
const FORWARDS = tmuxForwardsBoundKey(execFileSync(REAL_TMUX, ["-V"], { encoding: "utf8", timeout: 10000 }));
/** Whether this tmux reads the marks that a terminal puts around a paste. */
const PASTE_MARKS = tmuxReadsPasteMarks(execFileSync(REAL_TMUX, ["-V"], { encoding: "utf8", timeout: 10000 }));
/** The keys a viewer without a key holds in its own table: every viewer's, and the C-b that enters
 *  its C-b table. */
const lockedBindings = () => (FORWARDS ? bindings("C-b") : bindings());
/** The keys its C-b table holds: `[`, the viewer's own three after a C-b, and Any. */
const PREFIX_KEYS = ["Any", "MouseDrag1Pane", "S-PPage", "WheelUpPane", "["].sort();
/** The tables of a viewer without a key, as keyTables() lists them. */
const plainTables = (session) => (FORWARDS ? [session, `${session}-prefix`] : [session]);
/** After a test, whatever it left: a failed test must not fail the ones after it. Killing a viewer
 *  session ends its client, and so its command. */
function sweep() {
  for (const session of viewerSessions()) { try { tmuxOn(AGENTS, "kill-session", "-t", `=${session}`); } catch { /* gone */ } }
  for (const table of viewerTables()) { try { tmuxOn(AGENTS, "unbind-key", "-a", "-q", "-T", table); } catch { /* gone */ } }
}
/** The key tables viewers made for themselves: every `oatsview-` table but the locked one. */
const viewerTables = () => Object.keys(keyTables()).filter((name) => name.startsWith("oatsview-") && name !== LOCKED && name !== LOCKED_PREFIX);
function nothingLeft(what) {
  assert.deepEqual(viewerSessions(), [], `${what}: no viewer session is left`);
  assert.deepEqual(viewerTables(), [], `${what}: no viewer key table is left`);
}

// What runs in an agent's pane: it fills some history (a wheel-up has somewhere to scroll), puts
// the terminal in raw mode and shows every byte it reads, control bytes in caret notation (C-\ is
// `^\`, C-b is `^B`, Escape is `^[`). A key that reaches the agent is on its screen.
const paneProgram = join(base, "agent-pane.mjs");
writeFileSync(paneProgram, `for (let i = 0; i < 200; i++) console.log("history " + i);
process.stdin.setRawMode(true);
process.stdin.on("data", (data) => process.stdout.write([...data].map((b) => (b < 32 ? "^" + String.fromCharCode(b + 64) : b === 127 ? "^?" : String.fromCharCode(b))).join("")));
process.stdout.write("pane-ready:");
`);
// The same agent once it has grabbed the mouse, as Claude Code's fullscreen renderer does: it asks
// for mouse reports (button events, SGR encoding), so a wheel turn is its own to read.
const grabbingProgram = join(base, "agent-pane-mouse.mjs");
writeFileSync(grabbingProgram, readFileSync(paneProgram, "utf8").replace('process.stdout.write("pane-ready:");', 'process.stdout.write("\\u001b[?1000h\\u001b[?1006hpane-ready:");'));
// The same agent when it asks its terminal to mark a paste, as Claude Code does.
const pastedProgram = join(base, "agent-pane-paste.mjs");
writeFileSync(pastedProgram, readFileSync(paneProgram, "utf8").replace('process.stdout.write("pane-ready:");', 'process.stdout.write("\\u001b[?2004hpane-ready:");'));
tmuxOn(AGENTS, "new-session", "-d", "-s", SESSION, "-n", "hq", "-x", "120", "-y", "40", "-c", base, "cat");
// press() sends a whole key sequence at once, as keys arrive that a slow line held back. Before 3.7, tmux
// takes keys it handles less than `assume-paste-time` (1 ms) apart for a paste and, from the third key,
// gives them to the pane without reading any key table (#1735, tmux/tmux#5031). From 3.4 on the viewer
// turns that guess off for its own session, so nothing here does it for the server. An older tmux needs
// the guess, because it does not read a paste's marks: there it is off for this server only, so that every
// key pressed goes through the viewer's tables on every tmux.
if (!PASTE_MARKS) tmuxOn(AGENTS, "set-option", "-g", "assume-paste-time", "0");
// The terminals. A pane stays after its command so that a failure can show what it printed.
tmuxOn(TERM, "new-session", "-d", "-s", "term", "-n", "hold", "-x", "120", "-y", "40", "-c", base, "cat");
tmuxOn(TERM, "set-option", "-g", "remain-on-exit", "on");
tmuxOn(TERM, "set-option", "-g", "default-terminal", "screen");

const withPath = async (path, fn) => { const saved = process.env.PATH; process.env.PATH = path; try { return await fn(); } finally { process.env.PATH = saved; } };
const baselineOf = (home) => join(dirname(home), ".oats-retirement", "baselines", `${createHash("sha256").update(home).digest("hex")}.json`);
const homes = new Map();
/** An agent: a real workspace-model home recorded as launched in the window `name` of AGENTS, and
 *  that window, new each time (its screen starts with the history and nothing else). */
async function agent(name, { program = paneProgram } = {}) {
  if (!homes.has(name)) {
    const { home } = await withPath(fx.env.PATH, () => fx.spawn("dev", { name, harness: "claude" }));
    const { launch: _recipe, ...spawned } = readJson(join(home, "instance.json"));
    const tmux = { session: SESSION, window: name, socket: AGENTS };
    writeFileSync(join(home, "instance.json"), JSON.stringify({ ...spawned, tmux, command: "true", launched: true }, null, 2) + "\n");
    writeFileSync(baselineOf(home), JSON.stringify({ ...readJson(baselineOf(home)), runtime: { launched: true, tmux } }, null, 2) + "\n", { mode: 0o600 });
    homes.set(name, home);
  }
  try { tmuxOn(AGENTS, "kill-window", "-t", `=${SESSION}:=${name}`); } catch { /* not there yet */ }
  tmuxOn(AGENTS, "new-window", "-d", "-t", `=${SESSION}:`, "-n", name, "-c", base, `${shq(process.execPath)} ${shq(program)}`);
  const a = { name, home: homes.get(name), target: `=${SESSION}:=${name}` };
  await waitUntil(() => typed(a) !== null, `${name}'s pane reads its terminal`);
  return a;
}
/** What an agent's pane has read since it started, as it shows it; null before it reads. */
function typed(a) {
  const screen = tmuxOn(AGENTS, "capture-pane", "-p", "-J", "-t", a.target).replace(/\n/g, "");
  const at = screen.lastIndexOf("pane-ready:");
  return at < 0 ? null : screen.slice(at + "pane-ready:".length).trimEnd();
}
const inMode = (a) => tmuxOn(AGENTS, "display-message", "-p", "-t", a.target, "#{pane_in_mode}");
/** Remove the locked table, which a plain viewer of an earlier test left on the server: what a
 *  test then finds there, its own viewers made. */
const dropLockedTable = () => { for (const table of [LOCKED, LOCKED_PREFIX]) tmuxOn(AGENTS, "unbind-key", "-a", "-q", "-T", table); };

/** A tmux in front of the fixture's: `body` decides a call before the real one runs. */
function tmuxInFront(name, body) {
  const dir = join(base, name);
  mkdirSync(dir);
  writeFileSync(join(dir, "tmux"), `#!/bin/sh\n${body}\nexec ${shq(WRAPPER)} "$@"\n`);
  chmodSync(join(dir, "tmux"), 0o755);
  return dir;
}

let opened = 0;
/** `oats session attach --home <home> [--detach-key <key>]`, the real CLI, in a new pane of TERM.
 *  Resolves once its client is attached to its viewer session (`attach: false`: at once). `front`
 *  is a directory put first on the command's PATH. `group`: the command runs as a process group of
 *  its own (the shell's job control), the terminal's foreground one, so that a signal to that group
 *  leaves the pane's shell to record the status; and the shell catches INT (its children do not
 *  inherit a handler), or bash would end itself with a job that INT ended, before recording it. */
async function view(a, { key, front, attach = true, group = false, extra = [] } = {}) {
  const id = `v${++opened}`;
  const statusFile = join(base, `${id}.status`);
  const before = new Set(viewerSessions());
  const argv = [process.execPath, CLI, "session", "attach", "--home", a.home, ...(key === undefined ? [] : ["--detach-key", key]), ...extra];
  const script = `${group ? "trap : INT; set -m; " : ""}${front ? `PATH=${shq(`${front}:${process.env.PATH}`)}; export PATH; ` : ""}${argv.map(shq).join(" ")}; echo $? > ${shq(statusFile)}`;
  const pane = tmuxOn(TERM, "new-window", "-d", "-P", "-F", "#{pane_id}", "-t", "=term:", "-n", id, "-c", base, script);
  const viewer = {
    id, pane, agent: a, session: null,
    /** The command's exit status as the pane's shell recorded it; null while it runs. */
    status() { const text = existsSync(statusFile) ? readFileSync(statusFile, "utf8") : ""; return /^\d+\n$/.test(text) ? Number(text) : null; },
    /** What the terminal shows: the command's own messages, for a failure. */
    shows() { try { return tmuxOn(TERM, "capture-pane", "-p", "-t", pane).trim(); } catch (e) { return `(no pane: ${e.message})`; } },
    /** Keys, as tmux names them, typed at the terminal. */
    press(...keys) { tmuxOn(TERM, "send-keys", "-t", pane, ...keys); },
    /** Bytes as a terminal sends them (a mouse report). */
    send(bytes) { tmuxOn(TERM, "send-keys", "-l", "-t", pane, bytes); },
    isAttached() { return viewer.session !== null && attached().includes(viewer.session); },
    /** The `oats` process: the viewer session is named for it. */
    pid() { return Number(viewer.session.split("-")[1]); },
    /** The process group of the `oats` process, for a viewer opened with `group`: its own, not the
     *  pane shell's. */
    group() {
      const of = (pid) => Number(execFileSync("ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", timeout: 10000 }).trim());
      const own = of(viewer.pid());
      assert.equal(own, viewer.pid(), `${id}: oats leads its own process group`);
      assert.notEqual(own, of(Number(tmuxOn(TERM, "display-message", "-p", "-t", pane, "#{pane_pid}"))), `${id}: not the pane shell's group`);
      return own;
    },
    /** The pid of its tmux client. */
    clientPid() { return Number(lines(tmuxOn(AGENTS, "list-clients", "-t", `=${viewer.session}`, "-F", "#{client_pid}"))[0]); },
    async ended() { await waitUntil(() => viewer.status() !== null, `${id} has ended; its terminal shows: ${viewer.shows()}`); return viewer.status(); },
  };
  if (attach) {
    await waitUntil(() => {
      assert.equal(viewer.status(), null, `${id} ended before it attached; its terminal shows: ${viewer.shows()}`);
      viewer.session = viewerSessions().find((s) => !before.has(s)) ?? null;
      return viewer.isAttached();
    }, `${id} is attached`);
  }
  return viewer;
}
/** SIGKILL a viewer's `oats` and its client together, as oomd or a stop timeout does. `oats` is stopped
 *  first, so that neither sees the other go: with `oats` gone its shell ends and the terminal hangs up on
 *  the client, which then leaves with a word to tmux, and tmux runs no client-detached hook for it (the
 *  next attach's sweep removes that viewer); with the client gone, `oats` cleans up itself. */
function killTogether(viewer) {
  const oats = viewer.pid(), client = viewer.clientPid();
  process.kill(oats, "SIGSTOP");
  process.kill(client, "SIGKILL");
  process.kill(oats, "SIGKILL");
}
/** An SGR report of the wheel turned up over column 10, row 5: what a terminal sends tmux. */
const WHEEL_UP = "\u001b[<64;10;5M";

test.after(() => {
  for (const socket of [TERM, AGENTS]) { try { execFileSync(REAL_TMUX, ["-S", socket, "kill-server"], { stdio: "ignore", timeout: 10000 }); } catch { /* not running */ } }
  restoreEnvironment();
  rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  fx.cleanup();
});

const TMUX_VERSION = execFileSync(REAL_TMUX, ["-V"], { encoding: "utf8", timeout: 10000 }).trim();
test(`the tmux these tests run against: ${TMUX_VERSION}`, (t) => {
  t.diagnostic(`tmux -V: ${TMUX_VERSION}`);
  assert.match(TMUX_VERSION, /^tmux /);
});

/** Every key of the grammar, built from its three productions and not from the kernel's expression. */
const GRAMMAR = [
  ..."abcdefgjklnopqrstuvwxyz".split("").map((c) => `C-${c}`), "C-\\", "C-]", "C-^", "C-_",
  ..."abcdefghijklmnopqrstuvwxyz0123456789".split("").map((c) => `M-${c}`),
  ...["", "C-", "M-", "S-"].flatMap((modifier) => Array.from({ length: 12 }, (_, i) => `${modifier}F${i + 1}`)),
];

test("every key the grammar accepts is a key to this tmux: bound with the viewer's own command, each is listed back as one binding, and no two are the same key", () => {
  assert.equal(GRAMMAR.length, 111);
  for (const key of GRAMMAR) assert.equal(isDetachKey(key), true, key);
  const table = "grammar-scratch";
  try {
    // One table for all of them: two names for one key would leave fewer bindings than names.
    for (const key of GRAMMAR) tmuxOn(AGENTS, "bind-key", "-T", table, key, "set-option @oats-detached 1 ; detach-client");
    const listed = keyTables()[table];
    assert.deepEqual(listed, [...GRAMMAR].sort());
  } finally { tmuxOn(AGENTS, "unbind-key", "-a", "-q", "-T", table); }
  assert.equal(table in keyTables(), false, "tmux drops a table with its last binding");
});

test("the kernel's own viewer, prepared with a key: its table holds the two mouse bindings and the key, the key runs the marker and the detach as one command, and cleanup leaves neither the session nor the table", async (t) => {
  t.after(sweep);
  const a = await agent("prepared");
  dropLockedTable();
  for (const key of ["C-\\", "F12", "M-0", "C-]", "S-F1"]) {
    const viewer = prepareSessionViewer({ backend: "tmux", socket: AGENTS, session: SESSION, window: a.name }, { detachKey: key });
    try {
      const [session] = viewerSessions();
      assert.equal(viewer.session, session);
      assert.deepEqual(keyTables()[session], bindings(key), key);
      assert.equal(tmuxOn(AGENTS, "show-options", "-v", "-t", session, "key-table"), session);
      const binding = lines(tmuxOn(AGENTS, "list-keys")).find((line) => line.includes(`-T ${session} `) && !VIEWER_KEYS.some((k) => line.includes(k)));
      assert.match(binding, /\sset-option @oats-detached 1 \\; set-hook -u client-detached \\; detach-client$/, "one binding of three commands");
      assert.equal(viewer.detached(), false, "prepared, never left");
      assert.equal(LOCKED in keyTables() || LOCKED_PREFIX in keyTables(), false, "a keyed viewer makes no locked table and no C-b table");
    } finally { viewer.cleanup(); }
    nothingLeft(key);
  }
});

for (const order of ["keyed, then plain", "plain, then keyed"]) {
  test(`two viewers on one server, ${order}: the key detaches the keyed viewer only, with status ${SESSION_DETACHED_EXIT}; the same key in the plain viewer is text for its agent; the tmux prefix in the keyed viewer is text for its agent; each table holds exactly its own bindings`, async (t) => {
    t.after(sweep);
    const tag = order.startsWith("keyed") ? "kp" : "pk";
    const keyedAgent = await agent(`keyed-${tag}`), plainAgent = await agent(`plain-${tag}`);
    let keyed, plain;
    if (tag === "kp") { keyed = await view(keyedAgent, { key: "C-\\" }); plain = await view(plainAgent); }
    else { plain = await view(plainAgent); keyed = await view(keyedAgent, { key: "C-\\" }); }
    // Each viewer's tables are its own, whichever opened first.
    const tables = () => { const all = keyTables(); return { plain: all[plain.session], prefix: all[`${plain.session}-prefix`], keyed: all[keyed.session] }; };
    assert.deepEqual(tables(), { plain: lockedBindings(), prefix: FORWARDS ? PREFIX_KEYS : undefined, keyed: bindings("C-\\") });
    assert.deepEqual(viewerTables(), [keyed.session, ...plainTables(plain.session)].sort(), "each viewer's own, and no server-wide table");

    // The prefix is no prefix in a viewer: both keys go to the agent.
    keyed.press("C-b", "d");
    await waitUntil(() => typed(keyedAgent) === "^Bd", `the keyed viewer's agent read C-b d (it read ${JSON.stringify(typed(keyedAgent))})`);
    assert.equal(keyed.isAttached(), true);

    // The key in the plain viewer: text for its agent, and the client stays.
    plain.press("C-\\", "x");
    await waitUntil(() => typed(plainAgent) === "^\\x", `the plain viewer's agent read C-\\ (it read ${JSON.stringify(typed(plainAgent))})`);
    assert.equal(plain.isAttached(), true);
    assert.equal(plain.status(), null);

    // The key in the keyed viewer: that client leaves, its agent never reads the key, also when the key
    // comes in one piece with the keys before it.
    keyed.press("y", "z", "C-\\");
    assert.equal(await keyed.ended(), SESSION_DETACHED_EXIT, keyed.shows());
    await waitUntil(() => typed(keyedAgent) === "^Bdyz", `the key is taken from the agent's input (it read ${JSON.stringify(typed(keyedAgent))})`);
    assert.equal(plain.isAttached(), true, "the other viewer is untouched");
    assert.equal(plain.status(), null);
    assert.deepEqual(viewerSessions(), [plain.session]);
    assert.deepEqual(viewerTables(), plainTables(plain.session), "the keyed viewer's table went with it");
    assert.deepEqual(keyTables()[plain.session], lockedBindings(), "the other viewer's tables are untouched");
    assert.equal(inMode(keyedAgent), "0");

    // A plain viewer ends when its agent's window does, as before: status 0.
    tmuxOn(AGENTS, "kill-window", "-t", plainAgent.target);
    assert.equal(await plain.ended(), 0, plain.shows());
    nothingLeft(order);
    assert.equal(LOCKED in keyTables() || LOCKED_PREFIX in keyTables(), false, "and no server-wide table is made");
  });
}

test("two keyed viewers on one server, with the same key and with different keys: each has its own table, each key leaves its own viewer only, and the other viewer's key is text", async (t) => {
  t.after(sweep);
  const one = await agent("pair-one"), two = await agent("pair-two"), three = await agent("pair-three");
  dropLockedTable();
  const first = await view(one, { key: "C-\\" }), second = await view(two, { key: "C-\\" }), third = await view(three, { key: "F12" });
  const all = keyTables();
  assert.deepEqual([all[first.session], all[second.session], all[third.session]], [bindings("C-\\"), bindings("C-\\"), bindings("F12")]);
  assert.equal(LOCKED in all || LOCKED_PREFIX in all, false, "none of them made the locked table or its C-b table");

  third.press("C-\\", "x"); // another viewer's key
  await waitUntil(() => typed(three) === "^\\x", `the F12 viewer's agent read C-\\ (it read ${JSON.stringify(typed(three))})`);
  first.press("C-\\");
  assert.equal(await first.ended(), SESSION_DETACHED_EXIT, first.shows());
  assert.equal(second.isAttached() && third.isAttached(), true);
  assert.deepEqual(viewerTables().sort(), [second.session, third.session].sort());
  assert.deepEqual(keyTables()[second.session], bindings("C-\\"), "the same key, still bound for the viewer that stays");

  second.press("F12", "x");
  await waitUntil(() => typed(two).endsWith("x"), "the second viewer's agent read F12");
  assert.match(typed(two), /^\^\[\[24~x$/, "F12 arrives as the terminal's sequence, not as a detach");
  second.press("C-\\");
  assert.equal(await second.ended(), SESSION_DETACHED_EXIT, second.shows());
  third.press("F12");
  assert.equal(await third.ended(), SESSION_DETACHED_EXIT, third.shows());
  assert.equal(typed(one), "", "the first agent read nothing");
  assert.equal(typed(three), "^\\x");
  nothingLeft("three keyed viewers");
  assert.equal(LOCKED in keyTables(), false);
});

test("the lock still holds for a keyed viewer: beside a sibling window in the agents' session, window keys are text for the agent, the viewer session has one window, and when the agent's window ends the viewer ends with status 0 and the sibling read nothing", async (t) => {
  t.after(sweep);
  const sibling = await agent("lock-sibling"), a = await agent("lock-viewed");
  const viewer = await view(a, { key: "C-\\" });
  const windows = () => lines(tmuxOn(AGENTS, "list-windows", "-t", `=${viewer.session}`, "-F", "#{window_name}"));
  assert.deepEqual(windows(), [a.name]);
  viewer.press("C-b", "n", "C-b", "p", "C-b", "w", "C-b", "c", "C-b", "0");
  await waitUntil(() => typed(a) === "^Bn^Bp^Bw^Bc^B0", `the agent read the window keys (it read ${JSON.stringify(typed(a))})`);
  assert.deepEqual(windows(), [a.name], "no key selected, made or linked another window");
  assert.equal(viewer.isAttached(), true);

  tmuxOn(AGENTS, "kill-window", "-t", a.target);
  // A viewer that had fallen through to the sibling would still be attached.
  assert.equal(await viewer.ended(), 0, `the window ended, the key was not used: ${viewer.shows()}`);
  assert.equal(typed(sibling), "", "the sibling's pane read nothing");
  nothingLeft("the agent's window ended");
});

test("a viewer without a detach key scrolls back with the wheel: its session has the mouse on, a wheel turn enters copy mode and scrolls, q leaves it with nothing read by the agent; an agent that grabbed the mouse reads the wheel itself; the lock holds throughout", async (t) => {
  t.after(sweep);
  const sibling = await agent("wheel-sibling"), a = await agent("wheel-plain");
  const viewer = await view(a);
  assert.equal(tmuxOn(AGENTS, "show-options", "-v", "-t", viewer.session, "mouse"), "on", "the mouse is the viewer session's, on");
  assert.equal(tmuxOn(AGENTS, "show-options", "-v", "-t", viewer.session, "key-table"), viewer.session, "a table of its own, named as its session");
  const scrolled = () => Number(tmuxOn(AGENTS, "display-message", "-p", "-t", a.target, "#{scroll_position}"));
  assert.equal(inMode(a), "0");
  viewer.send(WHEEL_UP);
  await waitUntil(() => inMode(a) === "1", `the wheel put the pane in copy mode; the terminal shows: ${viewer.shows()}`);
  viewer.send(WHEEL_UP);
  await waitUntil(() => scrolled() > 1, `the wheel scrolled the pane back (it is at ${scrolled()})`);
  viewer.press("q");
  await waitUntil(() => inMode(a) === "0", "q left copy mode");
  assert.equal(typed(a), "", "the agent read neither the wheel nor q");
  assert.equal(viewer.isAttached(), true);
  // The lock: the prefix and the window keys are text for the agent, and the viewer keeps one window.
  viewer.press("C-b", "n", "C-b", "c");
  await waitUntil(() => typed(a) === "^Bn^Bc", `the agent read the window keys (it read ${JSON.stringify(typed(a))})`);
  assert.deepEqual(lines(tmuxOn(AGENTS, "list-windows", "-t", `=${viewer.session}`, "-F", "#{window_name}")), [a.name]);
  tmuxOn(AGENTS, "kill-window", "-t", a.target);
  assert.equal(await viewer.ended(), 0, viewer.shows());
  assert.equal(typed(sibling), "", "the sibling's pane read nothing");
  nothingLeft("the plain viewer's agent window ended");

  // An agent that asked for mouse reports gets the wheel, in its own encoding; tmux stays out of copy mode.
  const grabbing = await agent("wheel-grabbing", { program: grabbingProgram });
  const second = await view(grabbing);
  second.send(WHEEL_UP);
  await waitUntil(() => /^\^\[\[<64;\d+;\d+M$/.test(typed(grabbing)), `the agent read the wheel (it read ${JSON.stringify(typed(grabbing))})`);
  assert.equal(inMode(grabbing), "0", "no copy mode: the wheel was the agent's");
  tmuxOn(AGENTS, "kill-window", "-t", grabbing.target);
  assert.equal(await second.ended(), 0, second.shows());
  nothingLeft("the grabbing agent's window ended");
});

test("a viewer without a detach key: its status line names its scroll keys; C-b [ enters copy mode and the agent reads nothing; C-b with any other key reaches the agent as both keys, C-b C-b and a mouse report after C-b included; the lock holds; --no-status-line leaves the keys and drops the line (#1502 part D)", async (t) => {
  t.after(sweep);
  const sibling = await agent("prefix-sibling"), a = await agent("prefix-plain");
  // A server-wide C-b table an earlier kernel left, with keys a tmux.conf or another program bound
  // there: the viewer's C-b table is its own, so none of them is ever run.
  tmuxOn(AGENTS, "bind-key", "-T", LOCKED_PREFIX, "n", "next-window");
  tmuxOn(AGENTS, "bind-key", "-T", LOCKED_PREFIX, "c", "new-window");
  const viewer = await view(a);
  await waitUntil(() => viewer.shows().includes("Shift+PgUp or C-b [ to scroll back"), `the status line shows the scroll keys; the terminal shows: ${viewer.shows()}`);
  assert.equal(tmuxOn(AGENTS, "show-options", "-v", "-t", viewer.session, "status"), "on");
  assert.deepEqual(keyTables()[viewer.session], lockedBindings(), "its own table");
  assert.deepEqual(keyTables()[`${viewer.session}-prefix`], PREFIX_KEYS, "its own C-b table");
  // C-b [ : copy mode, and q leaves it; the agent reads neither.
  viewer.press("C-b", "[");
  await waitUntil(() => inMode(a) === "1", `C-b [ put the pane in copy mode; the terminal shows: ${viewer.shows()}`);
  viewer.press("q");
  await waitUntil(() => inMode(a) === "0", "q left copy mode");
  assert.equal(typed(a), "", "the agent read nothing of C-b [ or q");
  // Every other key after C-b: both keys, in order, nothing lost and no timeout. The key before the first
  // C-b makes the key after it the third of one piece, which tmux took for a paste (the C-b was lost).
  viewer.press("x", "C-b", "n", "C-b", "c", "C-b", "C-b", "C-b", "Up", "z");
  await waitUntil(() => typed(a) === "x^Bn^Bc^B^B^B^[[Az", `the agent read every key (it read ${JSON.stringify(typed(a))})`);
  // C-b then the wheel: the C-b reaches the agent, and the wheel scrolls as it does alone.
  viewer.press("C-b"); viewer.send(WHEEL_UP);
  await waitUntil(() => inMode(a) === "1", `the wheel after C-b put the pane in copy mode; the terminal shows: ${viewer.shows()}`);
  viewer.press("q");
  await waitUntil(() => inMode(a) === "0", "q left copy mode");
  assert.equal(typed(a), "x^Bn^Bc^B^B^B^[[Az^B");
  // The lock: the viewer keeps one window, and its agent's window ending ends it.
  assert.deepEqual(lines(tmuxOn(AGENTS, "list-windows", "-t", `=${viewer.session}`, "-F", "#{window_name}")), [a.name]);
  assert.equal(viewer.isAttached(), true);
  tmuxOn(AGENTS, "kill-window", "-t", a.target);
  assert.equal(await viewer.ended(), 0, viewer.shows());
  assert.equal(typed(sibling), "", "the sibling's pane read nothing");
  nothingLeft("the plain viewer's agent window ended: its tables went with it");
  assert.deepEqual(keyTables()[LOCKED_PREFIX], ["c", "n"], "the earlier kernel's table, which no viewer read, is left as it was");
  tmuxOn(AGENTS, "unbind-key", "-a", "-q", "-T", LOCKED_PREFIX);

  // An agent that grabbed the mouse: after C-b it still reads the wheel, after the C-b.
  const grabbing = await agent("prefix-grabbing", { program: grabbingProgram });
  const second = await view(grabbing);
  second.press("C-b"); second.send(WHEEL_UP);
  await waitUntil(() => /^\^B\^\[\[<64;\d+;\d+M$/.test(typed(grabbing)), `the agent read C-b and the wheel (it read ${JSON.stringify(typed(grabbing))})`);
  assert.equal(inMode(grabbing), "0");
  tmuxOn(AGENTS, "kill-window", "-t", grabbing.target);
  assert.equal(await second.ended(), 0, second.shows());

  // --no-status-line: no line and no hint; the keys are the same.
  const quiet = await agent("prefix-quiet");
  const third = await view(quiet, { extra: ["--no-status-line"] });
  assert.equal(tmuxOn(AGENTS, "show-options", "-v", "-t", third.session, "status"), "off");
  third.press("C-b", "[");
  await waitUntil(() => inMode(quiet) === "1", `C-b [ put the pane in copy mode; the terminal shows: ${third.shows()}`);
  assert.equal(third.shows().includes("to scroll back"), false, "no hint is drawn");
  tmuxOn(AGENTS, "send-keys", "-X", "-t", quiet.target, "cancel");
  tmuxOn(AGENTS, "kill-window", "-t", quiet.target);
  assert.equal(await third.ended(), 0, third.shows());
  nothingLeft("the quiet viewer's agent window ended");
});

test("a paste is text for the agent, with its marks, whatever is in it: C-b [ enters no copy mode, and the detach key leaves no viewer; and a paste while the pane is scrolled back leaves it there, with nothing typed at the agent", { skip: !PASTE_MARKS && "before 3.4 tmux does not read a paste's marks: only its guess by speed keeps one out of the key tables" }, async (t) => {
  t.after(sweep);
  const paste = (text) => `\u001b[200~${text}\u001b[201~`;
  for (const [name, key, text, shown] of [["paste-plain", undefined, "abc\u0002[def", "abc^B[def"], ["paste-keyed", "C-\\", "abc\u001cdef", "abc^\\def"]]) {
    const a = await agent(name, { program: pastedProgram }), viewer = await view(a, { key });
    viewer.send(paste(text));
    await waitUntil(() => typed(a) === `^[[200~${shown}^[[201~`, `${name}: the agent read the paste (it read ${JSON.stringify(typed(a))})`);
    assert.equal(inMode(a), "0", name);
    assert.equal(viewer.isAttached(), true, name);
    // Scrolled back: the q in the paste is no key of copy mode. The key after the paste says that tmux read all of it.
    const before = typed(a);
    viewer.send(WHEEL_UP);
    await waitUntil(() => inMode(a) === "1", `${name}: the wheel put the pane in copy mode`);
    viewer.send(paste("abc quit now"));
    viewer.press("q");
    await waitUntil(() => inMode(a) === "0", `${name}: q left copy mode`);
    viewer.press("z");
    await waitUntil(() => typed(a).endsWith("z"), `${name}: the agent read z (it read ${JSON.stringify(typed(a))})`);
    assert.equal(typed(a), `${before}z`, `${name}: nothing of the paste was typed at the agent`);
    tmuxOn(AGENTS, "kill-window", "-t", a.target);
    assert.equal(await viewer.ended(), 0, viewer.shows());
  }
  nothingLeft("two viewers that were pasted into");
});

test("KNOWN tmux LIMITATION, pinned so nobody \"fixes\" it by accident: a C-b pending in one viewer when another viewer opens is dropped (setting any session's key-table returns every client to its default table, tmux options.c), so the key after it reaches the agent alone; with no viewer opening, C-b and the next key arrive together; no viewer's opening touches another's tables (#1502 part D)", { skip: !FORWARDS && "no C-b table before tmux 3.3" }, async (t) => {
  t.after(sweep);
  const a = await agent("pending-a"), b = await agent("pending-b");
  const viewer = await view(a);
  const reading = () => tmuxOn(AGENTS, "list-clients", "-t", `=${viewer.session}`, "-F", "#{client_key_table}");
  viewer.press("C-b");
  await waitUntil(() => reading() === `${viewer.session}-prefix`, "A's client reads its own C-b table");
  const other = await view(b); // B sets its own session's key-table: tmux resets every client
  await waitUntil(() => reading() === viewer.session, `A's client is back in its own table (it reads ${reading()})`);
  viewer.press("n");
  await waitUntil(() => typed(a) === "n", `A's agent read n alone, its C-b dropped (it read ${JSON.stringify(typed(a))})`);
  assert.deepEqual(keyTables()[viewer.session], lockedBindings(), "A's tables are as A bound them");
  assert.deepEqual(keyTables()[`${viewer.session}-prefix`], PREFIX_KEYS);
  // With no viewer opening between them, the C-b and the next key arrive together.
  viewer.press("C-b", "n");
  await waitUntil(() => typed(a) === "n^Bn", `A's agent read C-b n (it read ${JSON.stringify(typed(a))})`);
  assert.equal(typed(b), "", "B's agent read nothing");
  for (const [v, x] of [[viewer, a], [other, b]]) { tmuxOn(AGENTS, "kill-window", "-t", x.target); assert.equal(await v.ended(), 0, v.shows()); }
  nothingLeft("two plain viewers");
});

for (const mode of ["emacs", "vi"]) {
  test(`scrolled back through the viewer's own wheel binding, mode-keys ${mode}: C-\\ and F12, which copy mode does not bind, detach from copy mode with status ${SESSION_DETACHED_EXIT}; C-e, which it binds, acts there and detaches once the mode is left`, async (t) => {
    t.after(sweep);
    const a = await agent(`scrolled-${mode}`);
    tmuxOn(AGENTS, "set-option", "-w", "-t", a.target, "mode-keys", mode);
    const scrolled = () => Number(tmuxOn(AGENTS, "display-message", "-p", "-t", a.target, "#{scroll_position}"));
    // The first turn of the wheel enters copy mode, the second scrolls: far enough from the bottom
    // that a key which scrolls down a line (vi's C-e) does not leave the mode by itself.
    const scrollBack = async (viewer) => {
      assert.equal(inMode(a), "0");
      viewer.send(WHEEL_UP);
      await waitUntil(() => inMode(a) === "1", `the wheel put the pane in copy mode; the terminal shows: ${viewer.shows()}`);
      viewer.send(WHEEL_UP);
      await waitUntil(() => scrolled() > 1, `the wheel scrolled the pane back (it is at ${scrolled()})`);
    };
    for (const key of ["C-\\", "F12"]) {
      const viewer = await view(a, { key });
      await scrollBack(viewer);
      viewer.press(key);
      assert.equal(await viewer.ended(), SESSION_DETACHED_EXIT, `${key}: ${viewer.shows()}`);
      // As when a viewer is closed while scrolled back: the pane stays in copy mode for the next one.
      assert.equal(inMode(a), "1");
      tmuxOn(AGENTS, "send-keys", "-X", "-t", a.target, "cancel");
      nothingLeft(`${key} in copy mode`);
    }
    const viewer = await view(a, { key: "C-e" });
    await scrollBack(viewer);
    viewer.press("C-e", "q"); // copy mode's own C-e, then leave the mode
    await waitUntil(() => inMode(a) === "0", "q left copy mode");
    assert.equal(viewer.status(), null, `C-e in copy mode did not detach: ${viewer.shows()}`);
    assert.equal(viewer.isAttached(), true);
    viewer.press("C-e");
    assert.equal(await viewer.ended(), SESSION_DETACHED_EXIT, viewer.shows());
    assert.equal(typed(a), "", "none of the keys reached the agent");
    nothingLeft("C-e after copy mode");
  });
}

test(`SIGQUIT under a keyed viewer, whose key may be the terminal's QUIT character: after a leave by the key it changes nothing (status ${SESSION_DETACHED_EXIT}, nothing left), whether it lands on the marker read, on the cleanup, or before the client is seen to exit; without the key's binding it stops the attach with status 1, nothing left`, async (t) => {
  t.after(sweep);
  const a = await agent("quit");
  // A `tmux` in front sends QUIT to its parent, the `oats` process, at a chosen call. With no
  // listener Node would end there with status 131 and leave the viewer session and its table.
  const fronts = {
    "on the marker read": tmuxInFront("quit-at-marker", `case " $* " in *" show-options "*"@oats-detached"*) kill -QUIT $PPID ;; esac`),
    "on the cleanup": tmuxInFront("quit-at-cleanup", `case " $* " in *" kill-session "*|*" unbind-key -a -q -T oatsview-"[0-9]*) [ -e ${shq(join(base, "quit-armed"))} ] && kill -QUIT $PPID ;; esac`),
    // The client has left by the key and given the terminal back, but `oats` has not seen it exit
    // yet: the key pressed twice. The real client runs, then QUIT, then the wait.
    "before the client is seen to exit": tmuxInFront("quit-after-client", `case " $* " in *" attach-session "*) ${shq(WRAPPER)} "$@"; status=$?; kill -QUIT $PPID; sleep 1; exit $status ;; esac`),
  };
  for (const [when, front] of Object.entries(fronts)) {
    rmSync(join(base, "quit-armed"), { force: true });
    const viewer = await view(a, { key: "C-\\", front });
    writeFileSync(join(base, "quit-armed"), ""); // the cleanup calls that follow the detach, not the preparation's unbind
    viewer.press("C-\\");
    assert.equal(await viewer.ended(), SESSION_DETACHED_EXIT, `${when}: ${viewer.shows()}`);
    nothingLeft(`QUIT ${when}`);
  }

  // QUIT to the process while its client is attached: the key's binding did not run.
  const stopped = await view(a, { key: "C-\\" });
  process.kill(stopped.pid(), "SIGQUIT");
  assert.equal(await stopped.ended(), 1, stopped.shows());
  nothingLeft("QUIT while attached");

  // QUIT while the viewer is being prepared, before the client has the terminal.
  const early = await view(a, { key: "C-\\", front: tmuxInFront("quit-at-prepare", `case " $* " in *" link-window "*) kill -QUIT $PPID ;; esac`), attach: false });
  assert.equal(await early.ended(), 1, early.shows());
  nothingLeft("QUIT during preparation");
  assert.equal(typed(a), "", "the agent read none of it");
});

test("SIGTERM to a keyed viewer's process ends it as it ends a plain one, and its table is unbound with its session", async (t) => {
  t.after(sweep);
  const a = await agent("term");
  const viewer = await view(a, { key: "F12" });
  assert.deepEqual(viewerTables(), [viewer.session]);
  process.kill(viewer.pid(), "SIGTERM");
  assert.notEqual(await viewer.ended(), SESSION_DETACHED_EXIT, viewer.shows());
  nothingLeft("SIGTERM");
});

test("a keyed attach that cannot go on leaves nothing: a refused key makes no tmux call, and a failure after the key was bound, or a client with no terminal, removes the session and the table", async (t) => {
  t.after(sweep);
  const a = await agent("refused");
  const log = join(base, "calls.log");
  const logging = tmuxInFront("logging", `printf '%s\\n' "$*" >> ${shq(log)}`);
  const cli = (args, front = logging) => { writeFileSync(log, ""); return spawnSync(process.execPath, [CLI, "session", "attach", "--home", a.home, ...args], { encoding: "utf8", env: { ...process.env, PATH: `${front}:${process.env.PATH}` } }); };
  const calls = () => lines(readFileSync(log, "utf8"));

  for (const bad of ["C-h", "C-i", "C-m", "C-[", "M-[", "Any", "WheelUpPane", "a", "C-A", "C-b d", "C-]; kill-server", "F13", "true"]) {
    const r = cli(["--detach-key", bad]);
    assert.equal(r.status, 1, bad);
    assert.equal(r.stderr, `oats: --detach-key must be one key: C-<a letter except h, i and m, or one of \\ ] ^ _>, M-<a lowercase letter or digit>, or F1 to F12 with at most one of C-, M-, S- (got ${JSON.stringify(bad)})\n`);
    assert.deepEqual(calls(), [], `${bad}: refused before any tmux call`);
  }
  for (const args of [["--detach-key"], ["--detach-key", "--verbose"], ["--detach-key="]]) {
    const r = cli(args);
    assert.equal(r.status, 1, args.join(" "));
    assert.match(r.stderr, /^oats: --detach-key=? needs a value\n$/);
    assert.deepEqual(calls(), []);
  }
  const json = cli(["--detach-key", "C-\\", "--json"]);
  assert.equal(json.status, 1);
  assert.equal(JSON.parse(json.stdout).error.message, "session attach is interactive; omit --json", "--json with a local attach stays refused");
  assert.deepEqual(calls(), []);
  nothingLeft("refusals");

  // No terminal here: the client itself fails, after the viewer and its table were made.
  const noTerminal = cli(["--detach-key=C-\\"]);
  assert.notEqual(noTerminal.status, 0);
  assert.notEqual(noTerminal.status, SESSION_DETACHED_EXIT);
  assert.ok(calls().some((c) => / bind-key -T oatsview-\d+-[0-9a-f]{8} C-\\ /.test(c)) && calls().some((c) => c.includes(" attach-session ")), calls().join(" | "));
  nothingLeft("a client with no terminal");

  // tmux refuses the last option of the preparation: the key is already bound.
  const refusing = tmuxInFront("no-mouse", `printf '%s\\n' "$*" >> ${shq(log)}\ncase " $* " in *" mouse on "*) echo 'refused' >&2; exit 1 ;; esac`);
  const failed = cli(["--detach-key", "F12"], refusing);
  assert.equal(failed.status, 1);
  assert.ok(calls().some((c) => / bind-key -T oatsview-\d+-[0-9a-f]{8} F12 /.test(c)), calls().join(" | "));
  assert.equal(calls().some((c) => c.includes(" attach-session ")), false);
  nothingLeft("a failed preparation");
  assert.equal(typed(a), "");
});

// ---- a hang-up, termination or interrupt, early or late (awebai/oats#1243) ----------------------
// Under a wrapping shell or a terminal profile, a hang-up reaches the tmux client at once and the
// attach only later, when the wrapper has died, as a signal to the attach's whole process group; a
// C-c is one to that group too. Wherever it lands after the viewer session exists, the session
// (and a keyed viewer's table) is removed. Each viewer here runs as its own group (`group`), and a
// `tmux` in front times the signal against a call of the viewer's.

/** What a `tmux` in front runs to send HUP to the group of its parent, the `oats` process. */
const HUP_TO_GROUP = `pg=$(ps -o pgid= -p $PPID); kill -HUP -$((pg))`;
/** The cleanup's kill-session, matched on the call's command and its first two arguments ("$4 $5
 *  $6", after `-u -S <socket>`), and only it: the preparation kills a window, not a session, and
 *  the client's attach names a kill-session only inside its hook's text. */
const AT_KILL_SESSION = `"kill-session -t =oatsview-"*`;

test("a hang-up, termination or interrupt that reaches the attach's process group after its client has exited, while the cleanup's kill-session runs, finds the attach still listening and the kill-session out of its group: nothing is left and the client's status stands", async (t) => {
  t.after(sweep);
  const a = await agent("late");
  // The client goes first: a hang-up reaches it alone, as a pty's does, or it is detached.
  const cases = [["SIGHUP", "hung up"], ["SIGTERM", "detached"], ["SIGINT", "detached"]];
  for (const [sig, how] of cases) {
    // The cleanup's kill-session waits until the signal has been sent (5 s at most), then runs.
    const held = join(base, `late-${sig}.held`), go = join(base, `late-${sig}.go`);
    const front = tmuxInFront(`late-${sig}`, `case "$4 $5 $6" in ${AT_KILL_SESSION}) : > ${shq(held)}; i=0; while [ ! -e ${shq(go)} ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done ;; esac`);
    const viewer = await view(a, { front, group: true });
    const group = viewer.group();
    if (how === "hung up") process.kill(viewer.clientPid(), "SIGHUP");
    else tmuxOn(AGENTS, "detach-client", "-s", `=${viewer.session}`);
    await waitUntil(() => existsSync(held), `${sig}: the client has exited and the cleanup's kill-session has started; the terminal shows: ${viewer.shows()}`);
    process.kill(-group, sig);
    writeFileSync(go, "");
    assert.equal(await viewer.ended(), how === "hung up" ? 1 : 0, `${sig}, client ${how}: ${viewer.shows()}`);
    nothingLeft(`${sig} after the client ${how}`);
  }
});

test("a hang-up to the attach's process group as the cleanup's kill-session starts does not kill that call: nothing is left, and a keyed viewer's table goes too, with the status the client produced (a leave by the key stays 20)", async (t) => {
  t.after(sweep);
  const a = await agent("at-cleanup");
  for (const key of [undefined, "C-\\"]) {
    const what = key === undefined ? "plain" : "keyed";
    const front = tmuxInFront(`hup-at-cleanup-${what}`, `case "$4 $5 $6" in ${AT_KILL_SESSION}) ${HUP_TO_GROUP} ;; esac`);
    const viewer = await view(a, { key, front, group: true });
    viewer.group();
    if (key === undefined) tmuxOn(AGENTS, "detach-client", "-s", `=${viewer.session}`);
    else viewer.press(key);
    assert.equal(await viewer.ended(), key === undefined ? 0 : SESSION_DETACHED_EXIT, `${what}: ${viewer.shows()}`);
    nothingLeft(`HUP at the ${what} viewer's kill-session`);
  }
  assert.equal(typed(a), "", "the agent read nothing");
});

test("a hang-up to the attach's process group while the viewer is being prepared stops the attach before its client starts, with status 0, keyed or not: nothing is left and no client ever attached", async (t) => {
  t.after(sweep);
  const a = await agent("at-prepare");
  for (const key of [undefined, "F12"]) {
    const what = key === undefined ? "plain" : "keyed";
    const log = join(base, `hup-at-prepare-${what}.log`);
    const front = tmuxInFront(`hup-at-prepare-${what}`, `printf '%s\\n' "$*" >> ${shq(log)}\ncase " $* " in *" link-window "*) ${HUP_TO_GROUP} ;; esac`);
    const viewer = await view(a, { key, front, group: true, attach: false });
    // No client to set the marker: a keyed viewer stopped here ended without its key too.
    assert.equal(await viewer.ended(), 0, `${what}: ${viewer.shows()}`);
    const calls = lines(readFileSync(log, "utf8"));
    assert.ok(calls.some((c) => c.includes(" link-window ")) && calls.some((c) => c.includes(" kill-session ")), `${what}: ${calls.join(" | ")}`);
    assert.equal(calls.some((c) => c.includes(" attach-session ")), false, `${what}: the client was never started`);
    nothingLeft(`HUP while the ${what} viewer is prepared`);
  }
  assert.equal(typed(a), "", "the agent read nothing");
});

// ---- an attach that dies without detaching (awebai/oats#1332) -----------------------------------
// A cgroup-wide `systemctl kill`, a stop timeout, oomd or a killed ssh SIGKILLs the attach and its
// client together: no cleanup of the attach's own runs. The tmux server removes the viewer itself,
// and the next attach sweeps what an attach left before its client attached.

/** A pid no process has: a child that has already exited. */
function deadPid() {
  const child = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8", timeout: 10000 });
  return Number(child.stdout);
}

test("a viewer whose attach and client are SIGKILLed together leaves no session and no key table, keyed or not", async (t) => {
  t.after(sweep);
  const a = await agent("killed");
  for (const key of [undefined, "F12"]) {
    const what = key === undefined ? "plain" : "keyed";
    const viewer = await view(a, { key });
    killTogether(viewer);
    await waitUntil(() => viewerSessions().length === 0 && viewerTables().length === 0, `${what}: the killed viewer's session and table are gone; sessions ${viewerSessions()}, tables ${viewerTables()}`);
    nothingLeft(`a SIGKILLed ${what} viewer`);
    assert.ok(sessionsOf(AGENTS).includes(SESSION), `${what}: the agents' server is running`);
  }
  assert.equal(typed(a), "", "the agent read nothing");
});

test("a viewer detached by another client, whose own client has not yet answered the detach while other clients come and go, leaves the agents' server running and nothing behind, keyed or not (awebai/oats#1336)", async (t) => {
  t.after(sweep);
  const a = await agent("detached");
  for (const key of [undefined, "F12"]) {
    const what = key === undefined ? "plain" : "keyed";
    const viewer = await view(a, { key });
    // A stopped client cannot answer: the window between the detach and its answer stays open.
    // tmux 3.4 is the release this kills: there a detached client keeps its session until it
    // answers, but no longer counts as attached, so `destroy-unattached on` on the viewer would
    // destroy the session under it when any other client goes, and the server's next loop
    // dereferences the session's NULL current window (SIGSEGV). 3.2a, 3.3a, 3.5a and 3.8 survive.
    const client = viewer.clientPid();
    process.kill(client, "SIGSTOP");
    t.after(() => { try { process.kill(client, "SIGCONT"); } catch { /* gone */ } });
    tmuxOn(AGENTS, "detach-client", "-s", `=${viewer.session}`);
    // Every call is a client that comes and goes.
    for (let i = 0; i < 3; i++) assert.ok(sessionsOf(AGENTS).includes(SESSION), `${what}: the agents' server is running after the detach`);
    process.kill(client, "SIGCONT");
    assert.equal(await viewer.ended(), 0, `${what}: ${viewer.shows()}`);
    await waitUntil(() => viewerSessions().length === 0 && viewerTables().length === 0, `${what}: the detached viewer's session and table are gone; sessions ${viewerSessions()}, tables ${viewerTables()}`);
    nothingLeft(`a ${what} viewer detached by another client`);
  }
  assert.equal(typed(a), "", "the agent read nothing");
});

test("an attach sweeps what a dead attach left: a viewer session with no client and the key tables whose session is gone; the agents' own sessions and the shared locked table are untouched", async (t) => {
  t.after(sweep);
  const a = await agent("sweep");
  const dead = deadPid();
  const orphan = `oatsview-${dead}-0badc0de`;
  const tableOnly = `oatsview-${dead}-feedf00d`;
  tmuxOn(AGENTS, "new-session", "-d", "-s", orphan);
  for (const table of [orphan, tableOnly]) tmuxOn(AGENTS, "bind-key", "-T", table, "F12", "detach-client");
  tmuxOn(AGENTS, "bind-key", "-T", LOCKED, "WheelUpPane", "send-keys -M");
  assert.deepEqual(viewerSessions(), [orphan]);
  assert.deepEqual(viewerTables().sort(), [orphan, tableOnly].sort());

  const viewer = await view(a, { key: "C-\\" });
  assert.deepEqual(viewerSessions(), [viewer.session], "only the new viewer's session is left");
  assert.deepEqual(viewerTables(), [viewer.session], "only the new viewer's table is left");
  assert.ok(LOCKED in keyTables(), "the locked table is shared by plain viewers and stays");
  assert.ok(sessionsOf(AGENTS).includes(SESSION), "the agents' session stays");
  viewer.press("C-\\");
  assert.equal(await viewer.ended(), SESSION_DETACHED_EXIT, viewer.shows());
  nothingLeft("after the sweeping attach left by its key");
});

test("the sweep never removes an attached viewer: a second attach leaves the first attached, its table bound and its key working", async (t) => {
  t.after(sweep);
  const a = await agent("both");
  const first = await view(a, { key: "F12" });
  const second = await view(a, { key: "F12" });
  assert.ok(first.isAttached(), "the first viewer is still attached");
  assert.deepEqual(viewerTables().sort(), [first.session, second.session].sort());
  first.press("F12");
  assert.equal(await first.ended(), SESSION_DETACHED_EXIT, first.shows());
  assert.ok(second.isAttached());
  second.press("F12");
  assert.equal(await second.ended(), SESSION_DETACHED_EXIT, second.shows());
  nothingLeft("both viewers left by their key");
  assert.equal(typed(a), "", "the agent read nothing");
});

test("the preparation answers what it swept, and never a viewer whose attach is alive: a concurrent attach's session (its pid alive, no client yet) and its table stay", async (t) => {
  t.after(sweep);
  const a = await agent("counted");
  const target = { backend: "tmux", socket: AGENTS, session: SESSION, window: a.name };
  const dead = deadPid();
  const orphan = `oatsview-${dead}-0badc0de`;
  const tableOnly = `oatsview-${dead}-feedf00d`;
  const preparing = `oatsview-${process.pid}-5ca1ab1e`;
  for (const session of [orphan, preparing]) tmuxOn(AGENTS, "new-session", "-d", "-s", session);
  for (const table of [orphan, tableOnly, preparing]) tmuxOn(AGENTS, "bind-key", "-T", table, "F12", "detach-client");

  const viewer = prepareSessionViewer(target, { detachKey: "F12" });
  try {
    assert.deepEqual(viewer.swept, { sessions: 1, tables: 2 });
    const own = viewer.session;
    assert.deepEqual(viewerSessions().sort(), [own, preparing].sort(), "the dead attach's session went; the live one's stayed");
    assert.deepEqual(viewerTables().sort(), [own, preparing].sort());
  } finally { viewer.cleanup(); }

  const again = prepareSessionViewer(target);
  try { assert.deepEqual(again.swept, { sessions: 0, tables: 0 }, "nothing left to sweep"); }
  finally { again.cleanup(); }
  assert.deepEqual(viewerSessions(), [preparing]);
  assert.deepEqual(viewerTables(), [preparing]);
});

/** The global session-closed entries of the agents' server, as tmux lists them. */
const closedHooks = () => lines(tmuxOn(AGENTS, "show-hooks", "-g", "session-closed"));

test("the one global hook entry the kernel owns, session-closed[900], is set once however many keyed viewers set it, and a viewer's close leaves an operator's own session-closed[0] and a table that is not a viewer's alone", async (t) => {
  t.after(() => { sweep(); tmuxOn(AGENTS, "set-hook", "-g", "-u", "session-closed[0]"); tmuxOn(AGENTS, "set-option", "-g", "-u", "@operator-closed"); tmuxOn(AGENTS, "unbind-key", "-a", "-q", "-T", "operator"); });
  const a = await agent("hooks");
  const ran = () => tmuxOn(AGENTS, "show-options", "-gqv", "@operator-closed") === "1";
  tmuxOn(AGENTS, "set-hook", "-g", "session-closed[0]", "set-option -g @operator-closed 1");
  tmuxOn(AGENTS, "bind-key", "-T", "operator", "F12", "detach-client");
  const first = await view(a, { key: "F12" });
  const second = await view(a, { key: "F12" });
  const hooks = closedHooks();
  assert.equal(hooks.length, 2, hooks.join(" | "));
  assert.match(hooks[0], /^session-closed\[0\] set-option -g @operator-closed 1$/);
  assert.match(hooks[1], /^session-closed\[900\] if-shell -F /);
  killTogether(first);
  await waitUntil(() => viewerTables().length === 1, `the killed viewer's table is gone; tables ${viewerTables()}`);
  assert.deepEqual(viewerTables(), [second.session]);
  second.press("F12");
  assert.equal(await second.ended(), SESSION_DETACHED_EXIT, second.shows());
  nothingLeft("both viewers closed");
  await waitUntil(ran, "the operator's own session-closed[0] ran");
  assert.ok("operator" in keyTables(), "a table that is not a viewer's stays");
  assert.deepEqual(closedHooks(), hooks, "the entries are unchanged");
});

test("a killed keyed viewer that no hook removed (its own client-detached hook gone, and the session-closed entry, which does nothing before 3.2, where run-shell has no -C) is removed by the next attach's sweep, its session and its table", async (t) => {
  t.after(sweep);
  const a = await agent("no-hook");
  tmuxOn(AGENTS, "set-hook", "-g", "-u", "session-closed[900]");
  const front = tmuxInFront("no-hook", `case " $* " in *" set-hook -g "*) exit 0 ;; esac`);
  const killed = await view(a, { key: "F12", front });
  assert.deepEqual(closedHooks().filter((h) => h.startsWith("session-closed[900]")), [], "no hook entry");
  tmuxOn(AGENTS, "set-hook", "-u", "-t", `=${killed.session}:`, "client-detached");
  killTogether(killed);
  await waitUntil(() => !attached().includes(killed.session), "the killed viewer's client is gone");
  assert.deepEqual(viewerSessions(), [killed.session], "its session is left");
  assert.deepEqual(viewerTables(), [killed.session], "its table is left");
  const next = await view(a, { key: "F12", front });
  assert.deepEqual(viewerSessions(), [next.session], "the sweep removed the session");
  assert.deepEqual(viewerTables(), [next.session], "the sweep removed the table");
  next.press("F12");
  assert.equal(await next.ended(), SESSION_DETACHED_EXIT, next.shows());
  nothingLeft("after the sweeping attach");
});
