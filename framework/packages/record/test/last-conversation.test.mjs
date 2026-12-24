import "../../../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { initializeNativeHistory, nativeHistoryPath, prepareNativeStart, recordNativeStart } from "../lib/native-history.mjs";
import { CODEX_TURN_TAIL_BYTES, codexTurn, codexTurnBoundary, lastConversation } from "../lib/last-conversation.mjs";

const T0 = Date.parse("2020-01-01T00:00:00.000Z"); // before any real recorder startedAt
const at = minutes => new Date(T0 + minutes * 60_000);

function fixture(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "last-conversation-")));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const home = join(base, "home"), user = join(base, "user");
  mkdirSync(join(home, "work"), { recursive: true }); mkdirSync(user);
  initializeNativeHistory(home);
  return { base, home, user, env: { HOME: user } };
}
function start(f, runtime, args = []) {
  const id = prepareNativeStart(f.home, runtime);
  recordNativeStart(f.home, id, runtime, args, f.env);
  return id;
}
function receipt(f, row) {
  const id = row.id ?? randomUUID();
  writeFileSync(join(nativeHistoryPath(f.home), `${id}.json`), JSON.stringify({ version: 1, id, home: f.home, ...row }), { mode: 0o600 });
}
function transcript(path, lines, mtime) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, lines.map(l => JSON.stringify(l) + "\n").join(""));
  utimesSync(path, mtime, mtime);
  return path;
}
const ccProject = f => join(f.user, ".claude", "projects", "-home");
const cc = (f, id, cwd, mtime, dir = ccProject(f)) => transcript(join(dir, `${id}.jsonl`), [{ type: "queue-operation" }, { type: "user", cwd, sessionId: id }], mtime);
const piDir = f => join(f.user, ".pi", "agent", "sessions", "--home--");
const pi = (f, id, cwd, mtime, headerId = id) => transcript(join(piDir(f), `${mtime.toISOString().replace(/[:.]/g, "-")}_${id}.jsonl`), [{ type: "session", version: 3, id: headerId, timestamp: mtime.toISOString(), cwd }], mtime);

test("no custody, a captured (v2) home, or no qualifying receipt is no-receipts", t => {
  const f = fixture(t), since = at(0).toISOString();
  const bare = join(f.base, "bare"); mkdirSync(bare);
  assert.deepEqual(lastConversation(bare, { harness: "claude", since }), { none: "no-receipts" });
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since }), { none: "no-receipts" }, "manifest only");
  const locations = [join(f.user, ".claude", "projects")];
  receipt(f, { runtime: "claude", state: "pending" });
  receipt(f, { runtime: "pi", state: "started", startedAt: at(5).toISOString(), locations: [join(f.user, ".pi", "agent", "sessions")] });
  receipt(f, { runtime: "claude", state: "started", startedAt: at(-5).toISOString(), locations });
  receipt(f, { version: 2, runtime: "claude", state: "started", startedAt: at(5).toISOString(), locations });
  writeFileSync(join(nativeHistoryPath(f.home), `${randomUUID()}.json.${randomUUID()}.tmp`), "{");
  cc(f, randomUUID(), f.home, at(10));
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since }), { none: "no-receipts" });
  assert.equal(lastConversation(f.home, { harness: "pi", since }).none, "no-conversation", "the pi receipt qualifies for pi");

  const captured = join(f.base, "captured"); mkdirSync(captured); initializeNativeHistory(captured);
  writeFileSync(join(nativeHistoryPath(captured), "history.json"), JSON.stringify({ version: 2, home: captured, completeHistory: true, capturedPi: {} }));
  receipt({ home: captured }, { runtime: "claude", state: "started", startedAt: at(5).toISOString(), locations });
  assert.deepEqual(lastConversation(captured, { harness: "claude", since }), { none: "no-receipts" });
});

test("claude: newest transcript started in the home itself since createdAt, never a sidechain, a helper or another home", t => {
  const f = fixture(t), since = at(0);
  mkdirSync(join(f.user, ".claude", "projects"), { recursive: true });
  start(f, "claude"); // startedAt is now, after `since`
  const older = randomUUID(), newest = randomUUID();
  cc(f, older, f.home, at(10));
  const expected = cc(f, newest, f.home, at(20));
  cc(f, randomUUID(), join(f.home, "work"), at(30)); // a helper started in work/
  cc(f, randomUUID(), join(f.base, "other"), at(40)); // another home
  cc(f, randomUUID(), f.home, at(-10)); // an earlier incarnation of this name
  // Sidechains, newer than the real session and carrying the home's cwd.
  transcript(join(ccProject(f), newest, "subagents", "agent-x.jsonl"), [{ type: "user", cwd: f.home }], at(50));
  transcript(join(ccProject(f), "agent-x.jsonl"), [{ type: "user", cwd: f.home }], at(50));
  transcript(join(ccProject(f), `${randomUUID()}.jsonl`), [{ type: "queue-operation" }], at(60)); // no cwd
  for (const s of [since, since.toISOString(), since.getTime()]) {
    assert.deepEqual(lastConversation(f.home, { harness: "claude", since: s }), { sessionId: newest, path: expected });
  }
  assert.throws(() => lastConversation(f.home, { harness: "claude" }), /since/);
  assert.throws(() => lastConversation(f.home, { harness: "gemini", since }), /unsupported/);
});

test("claude: equal mtimes break ties by path; nothing newer than since is no-conversation", t => {
  const f = fixture(t), since = at(0);
  start(f, "claude");
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since }), { none: "no-conversation" }, "a recorded root nobody wrote yet");
  cc(f, randomUUID(), f.home, at(-1));
  cc(f, randomUUID(), join(f.home, "work"), at(5));
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since }), { none: "no-conversation" });
  const [a, b] = [randomUUID(), randomUUID()].sort();
  const first = cc(f, a, f.home, at(7)); cc(f, b, f.home, at(7));
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since }), { sessionId: a, path: first });
});

test("a reused name: the earlier incarnation's receipt and transcript predate since", t => {
  const f = fixture(t);
  receipt(f, { runtime: "claude", state: "started", startedAt: at(-60).toISOString(), locations: [join(f.user, ".claude", "projects")] });
  cc(f, randomUUID(), f.home, at(-30));
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since: at(0) }), { none: "no-receipts" });
  // The new incarnation starts; the old transcript sits in the same root and path space.
  start(f, "claude");
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since: at(0) }), { none: "no-conversation" });
  const id = randomUUID(), path = cc(f, id, f.home, at(1));
  assert.deepEqual(lastConversation(f.home, { harness: "claude", since: at(0) }), { sessionId: id, path });
});

test("pi: the session header's id from the recorded session directory, started in the home", t => {
  const f = fixture(t), since = at(0);
  start(f, "pi");
  const old = randomUUID(), id = randomUUID();
  pi(f, old, f.home, at(5));
  const expected = pi(f, id, f.home, at(10));
  pi(f, randomUUID(), join(f.home, "work"), at(20));
  pi(f, randomUUID(), f.home, at(-5));
  assert.deepEqual(lastConversation(f.home, { harness: "pi", since }), { sessionId: id, path: expected });
  // A resumed launch (bare --session id) records the same directory.
  start(f, "pi", ["--session", id]);
  assert.deepEqual(lastConversation(f.home, { harness: "pi", since }), { sessionId: id, path: expected });
  // The header id is what pi's --session matches.
  const header = randomUUID(), renamed = pi(f, randomUUID(), f.home, at(30), header);
  assert.deepEqual(lastConversation(f.home, { harness: "pi", since }), { sessionId: header, path: renamed });
  assert.equal(lastConversation(f.home, { harness: "claude", since }).none, "no-receipts");
});

test("codex: generic format lookup", t => {
  const f = fixture(t), since = at(0);
  start(f, "codex");
  const id = randomUUID(), dir = join(f.user, ".codex", "sessions", "2020", "01", "01");
  const path = transcript(join(dir, `rollout-2020-01-01T00-10-00-${id}.jsonl`), [{ type: "session_meta", payload: { id, cwd: f.home } }], at(10));
  transcript(join(dir, `rollout-2020-01-01T00-20-00-${randomUUID()}.jsonl`), [{ type: "session_meta", payload: { cwd: join(f.home, "work") } }], at(20));
  assert.deepEqual(lastConversation(f.home, { harness: "codex", since }), { sessionId: id, path });
  // As codex-cli 0.177.1 writes them: the instance's own, and later ones of its helpers and of codex exec.
  const own = randomUUID(), at30 = join(dir, `rollout-2020-01-01T00-30-00-${own}.jsonl`);
  transcript(at30, [{ type: "session_meta", payload: { id: own, cwd: f.home, source: "cli", thread_source: "user" } }], at(30));
  for (const [n, by] of [{ source: { subagent: { thread_spawn: { parent_thread_id: own } } }, thread_source: "subagent" }, { source: "cli", thread_source: "subagent" }, { source: "exec", thread_source: "user" }].entries()) {
    transcript(join(dir, `rollout-2020-01-01T00-4${n}-00-${randomUUID()}.jsonl`), [{ type: "session_meta", payload: { cwd: f.home, ...by } }], at(40 + n));
  }
  assert.deepEqual(lastConversation(f.home, { harness: "codex", since }), { sessionId: own, path: at30 });
});

test("codex: a newer helper session in the home (exec, mcp, a subagent) is never its conversation, for resume or for its turn", t => {
  const f = fixture(t), since = at(0);
  start(f, "codex");
  const dir = join(f.user, ".codex", "sessions", "2020", "01", "01");
  const turn = (type, minutes) => ({ timestamp: at(minutes).toISOString(), type: "event_msg", payload: { type } });
  const id = randomUUID();
  const path = transcript(join(dir, `rollout-2020-01-01T00-10-00-${id}.jsonl`), [{ type: "session_meta", payload: { id, cwd: f.home, source: "cli" } }, turn("task_started", 11)], at(11));
  // Helpers Codex itself records with the same cwd, each newer than the agent's own session
  // (SessionSource, codex-cli 0.177.1: exec, mcp, and a subagent's tagged source).
  const sources = ["exec", "mcp", { subagent: { thread_spawn: { parent_thread_id: id, depth: 1 } } }, { subagent: "review" }];
  sources.forEach((source, i) => {
    const helper = randomUUID();
    transcript(join(dir, `rollout-2020-01-01T00-2${i}-00-${helper}.jsonl`), [{ type: "session_meta", payload: { id: helper, cwd: f.home, source } }, turn("task_started", 20 + i), turn("task_complete", 21 + i)], at(21 + i));
  });
  assert.deepEqual(lastConversation(f.home, { harness: "codex", since }), { sessionId: id, path });
  assert.deepEqual(codexTurn(f.home, since), { event: "turn-start", at: at(11).toISOString() });
  // A session of another interactive source, or of none recorded, is the agent's.
  const vscode = randomUUID();
  const newer = transcript(join(dir, `rollout-2020-01-01T00-30-00-${vscode}.jsonl`), [{ type: "session_meta", payload: { id: vscode, cwd: f.home, source: "vscode" } }], at(30));
  assert.deepEqual(lastConversation(f.home, { harness: "codex", since }), { sessionId: vscode, path: newer });
  const bare = randomUUID();
  const unsourced = transcript(join(dir, `rollout-2020-01-01T00-40-00-${bare}.jsonl`), [{ type: "session_meta", payload: { id: bare, cwd: f.home } }], at(40));
  assert.deepEqual(lastConversation(f.home, { harness: "codex", since }), { sessionId: bare, path: unsourced });
});

test("codex: the turn tail reads a first line that starts at its bound, and never a fragment or an unterminated line", t => {
  const f = fixture(t);
  const path = join(f.base, "rollout.jsonl");
  const event = (type, minutes) => JSON.stringify({ timestamp: at(minutes).toISOString(), type: "event_msg", payload: { type } }) + "\n";
  const started = event("task_started", 1);
  const filler = n => JSON.stringify({ type: "response_item", payload: { text: "x".repeat(n) } }) + "\n";
  const fill = (bytes) => { const empty = filler(0).length; return filler(bytes - empty); };
  // The tail is exactly the last CODEX_TURN_TAIL_BYTES: its first line starts right after a newline.
  const tail = started + fill(CODEX_TURN_TAIL_BYTES - started.length);
  assert.equal(Buffer.byteLength(tail), CODEX_TURN_TAIL_BYTES);
  writeFileSync(path, fill(100) + tail);
  assert.deepEqual(codexTurnBoundary(path), { event: "turn-start", at: at(1).toISOString() }, "a line aligned with the bound is whole");
  // One byte more before it, and the bound falls inside that event: a fragment, never read.
  writeFileSync(path, fill(100) + started + fill(CODEX_TURN_TAIL_BYTES - started.length + 1));
  assert.equal(codexTurnBoundary(path), null, "a line cut by the bound is a fragment");
  // A final event with no newline is still being written.
  writeFileSync(path, event("task_started", 1) + event("task_complete", 2).trimEnd());
  assert.deepEqual(codexTurnBoundary(path), { event: "turn-start", at: at(1).toISOString() });
});
