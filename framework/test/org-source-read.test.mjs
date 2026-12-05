// The private org-source-read entry (aweb-adyx.31.7): the producer of reader contract v8 (sha256 29e5512c…) behind
// the internal callable agreed with the launcher's guard (docs/design/aweb-cli.md §2.8.2 at 88e7672c).
import test from "node:test";
import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { oatsError } from "../lib/errors.mjs";
import { defaultCacheRoot } from "../lib/remote.mjs";
import { entry, incompleteOf, REQUEST_LIMIT } from "../lib/org-source-read.mjs";

/** stdin as the guard hands it: a byte stream that ends. */
const stdinOf = (bytes) => Readable.from([Buffer.from(bytes)]);
/** stdout as the guard hands it: every write kept, and the number of writes. */
function stdoutDouble() {
  const chunks = [];
  let writes = 0;
  const stream = new Writable({ write(chunk, _enc, done) { writes++; chunks.push(Buffer.from(chunk)); done(); } });
  return { stream, text: () => Buffer.concat(chunks).toString("utf8"), writes: () => writes };
}
/** Run entry on `request` (an object, or raw text) with `env`; → { code, text, envelope }. */
async function run(request, env = {}) {
  const out = stdoutDouble();
  const code = await entry({ stdin: stdinOf(typeof request === "string" ? request : JSON.stringify(request)), stdout: out.stream, env });
  const text = out.text();
  assert.equal(out.writes(), 1, "entry writes its envelope once");
  assert.equal(text.endsWith("\n"), true);
  assert.equal(text.indexOf("\n"), text.length - 1, "one document and one newline");
  return { code, text, envelope: JSON.parse(text) };
}
const refusal = (code, details) => (r) => {
  assert.equal(r.code, 1);
  assert.deepEqual(Object.keys(r.envelope), ["schemaVersion", "ok", "error"]);
  assert.equal(r.envelope.schemaVersion, 1);
  assert.equal(r.envelope.ok, false);
  assert.equal(r.envelope.error.code, code);
  assert.equal(typeof r.envelope.error.message, "string");
  assert.deepEqual(r.envelope.error.details, details);
};
const EMPTY = { v: 8, repositories: [], packages: [] };

// ---------------------------------------------------------------------------
// v8 §4.1 and §4.2: a framework read error, as the row it becomes
// ---------------------------------------------------------------------------

const unreadable = (details) => oatsError("E_REMOTE_UNREADABLE", "untrusted text that decides nothing", details);
const DIAGNOSTICS_NULL = { status_code: null, signal: null, start: null };

test("git-failed keeps the one diagnostic the runtime gave, under the row's names, all three keys present", () => {
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 128, signal: null, start: null })), { reason: "git-failed", status_code: 128, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 129, signal: null, start: null })), { reason: "git-failed", status_code: 129, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: "SIGKILL", start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL, signal: "SIGKILL" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: "ENOENT" })), { reason: "git-failed", ...DIAGNOSTICS_NULL, start: "ENOENT" });
  // All null: nothing reported, the kernel's output budget included.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL });
});

test("the producer normalises before encoding: an out-of-pattern or out-of-range diagnostic is null, never a malformed row", () => {
  for (const start of ["ERR_SPAWN-X", "enoent", "E", "E".padEnd(64, "A"), 7]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `start ${JSON.stringify(start)}`);
  }
  for (const signal of ["sigkill", "KILL", "SIG", "SIGABCDEFGHIJKLM", 9]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `signal ${JSON.stringify(signal)}`);
  }
  for (const status of [0, 1, 256, -1, 2.5, "128"]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status, signal: null, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `status ${JSON.stringify(status)}`);
  }
  // Exactly the edges admitted.
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: 2, signal: null, start: null })).status_code, 2);
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: 255, signal: null, start: null })).status_code, 255);
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: "SIGABCDEFGHIJKL", start: null })).signal, "SIGABCDEFGHIJKL");
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: "E".padEnd(63, "A") })).start, "E".padEnd(63, "A"));
  // More than one still non-null: only the first of status_code, signal, start is kept.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 128, signal: "SIGTERM", start: "ENOENT" })), { reason: "git-failed", status_code: 128, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 1, signal: "SIGTERM", start: "ENOENT" })), { reason: "git-failed", status_code: null, signal: "SIGTERM", start: null });
  // Missing detail keys are nothing reported.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed" })), { reason: "git-failed", ...DIAGNOSTICS_NULL });
});

test("the total mapping: each framework reason by code and reason, never by text", () => {
  assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version: "2.39.5" })), { reason: "old-git", git_version: "2.39.5" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version: "2.40.0" })), { reason: "old-git", git_version: "2.40.0" });
  for (const version of [null, undefined, "", "v2.39", "2.39.5 (Apple Git-157)", "x".repeat(70), 2.39]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version })), { reason: "old-git", git_version: null }, `version ${JSON.stringify(version)}`);
  }
  assert.deepEqual(incompleteOf(unreadable({ reason: "damaged" })), { reason: "damaged" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "cache" })), { reason: "cache" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached" })), { reason: "not-cached" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached", corrupt: true })), { reason: "not-cached", corrupt: true });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached", corrupt: false })), { reason: "not-cached" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "timeout" })), { reason: "timeout" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "unknown", cancelled: true })), { reason: "unknown", cancelled: true });
  // The fallback is unreadable, never not-cached.
  for (const details of [{ reason: "killed", signal: "SIGKILL" }, { reason: "auth" }, { reason: "network" }, { reason: "not-found" },
    { reason: "unknown" }, { reason: "unknown", cancelled: false }, { reason: "unknown", abandoned: true }, { reason: "a-reason-of-a-later-framework" }, {}]) {
    assert.deepEqual(incompleteOf(unreadable(details)), { reason: "unreadable" }, JSON.stringify(details));
  }
  // The same text under different reasons gives different rows: the message never decides.
  assert.notDeepEqual(incompleteOf(unreadable({ reason: "not-cached" })), incompleteOf(unreadable({ reason: "network" })));
});

test("a message is carried as untrusted text, cut to 300 UTF-8 bytes at a code-point boundary", () => {
  const short = oatsError("E_REMOTE_UNREADABLE", "git failed reading this host's cache", { reason: "timeout" });
  assert.deepEqual(incompleteOf(short, { message: true }), { reason: "timeout", message: "git failed reading this host's cache" });
  const long = oatsError("E_REMOTE_UNREADABLE", "é".repeat(200), { reason: "timeout" });
  const { message } = incompleteOf(long, { message: true });
  assert.equal(Buffer.byteLength(message), 300);
  assert.equal(message, "é".repeat(150));
  const odd = oatsError("E_REMOTE_UNREADABLE", `a${"€".repeat(120)}`, { reason: "timeout" });
  const cut = incompleteOf(odd, { message: true }).message;
  assert.equal(Buffer.byteLength(cut) <= 300, true);
  assert.equal(cut, `a${"€".repeat(99)}`);
  assert.equal(Buffer.from(cut, "utf8").toString("utf8"), cut, "no broken code point");
});

// ---------------------------------------------------------------------------
// The callable: one bounded request, one envelope, its exit status
// ---------------------------------------------------------------------------

// The in-process controls below hand entry its own `env`. That env supplies OATS_REMOTE_CACHE only: the default root
// (defaultCacheRoot) and git's HOME and PATH come from this process's environment. In the launch both are the one
// environment the launcher built; the spawned-child control below tests the process side.
test("an empty v8 request reads nothing and answers one ok envelope with exit 0, the cache root and its basis", async () => {
  const r = await run(EMPTY, {});
  assert.equal(r.code, 0);
  assert.deepEqual(r.envelope, { schemaVersion: 1, ok: true, result: { v: 8, cache: { root: defaultCacheRoot(), basis: "default" }, repositories: [], packages: [] } });
});

test("the cache root: OATS_REMOTE_CACHE when it is set, the default when it is unset or empty, and a relative value refused", async () => {
  assert.deepEqual((await run(EMPTY, { OATS_REMOTE_CACHE: "/srv/oats-cache" })).envelope.result.cache, { root: "/srv/oats-cache", basis: "OATS_REMOTE_CACHE" });
  assert.deepEqual((await run(EMPTY, { OATS_REMOTE_CACHE: "" })).envelope.result.cache, { root: defaultCacheRoot(), basis: "default" });
  refusal("E_CACHE_ROOT_INVALID", { v: 8, variable: "OATS_REMOTE_CACHE", fault: "relative" })(await run(EMPTY, { OATS_REMOTE_CACHE: "cache/here" }));
  // The entry reads its env argument, not its own process's.
  const saved = process.env.OATS_REMOTE_CACHE;
  process.env.OATS_REMOTE_CACHE = "relative/in/process";
  try { assert.equal((await run(EMPTY, {})).envelope.result.cache.basis, "default"); }
  finally { if (saved === undefined) delete process.env.OATS_REMOTE_CACHE; else process.env.OATS_REMOTE_CACHE = saved; }
});

test("in a child process, as the guard runs it: with OATS_REMOTE_CACHE unset the default root is under the process's own HOME", () => {
  const home = mkdtempSync(join(tmpdir(), "oats-org-source-home-"));
  try {
    const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
    const driver = `import { entry } from ${JSON.stringify(module)}; process.exitCode = await entry({ stdin: process.stdin, stdout: process.stdout, env: process.env });`;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", driver], {
      input: JSON.stringify(EMPTY), cwd: "/", env: { PATH: process.env.PATH, HOME: home, NODE_DISABLE_COMPILE_CACHE: "1" }, encoding: "utf8",
    });
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stderr, "");
    assert.deepEqual(JSON.parse(child.stdout).result.cache, { root: join(home, ".cache", "oats", "remotes"), basis: "default" });
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test("the request's version: v 8 only; any other is E_REQUEST_INVALID with details.v", async () => {
  refusal("E_REQUEST_INVALID", { v: 3 })(await run({ ...EMPTY, v: 3 }));
  refusal("E_REQUEST_INVALID", { v: 9 })(await run({ ...EMPTY, v: 9 }));
  refusal("E_REQUEST_INVALID", { v: null })(await run({ ...EMPTY, v: "8" }));
  refusal("E_REQUEST_INVALID", { v: null })(await run({ repositories: [], packages: [] }));
});

test("the request is one closed JSON object: not JSON, a duplicate member, an unknown member or a wrong type is refused", async () => {
  for (const text of ["", "{", "[]", "8", '{"v":8,"repositories":[],"packages":[]} {}', '{"v":8,"v":8,"repositories":[],"packages":[]}', "﻿{\"v\":8,\"repositories\":[],\"packages\":[]}"]) {
    const r = await run(text);
    assert.equal(r.envelope.error?.code, "E_REQUEST_INVALID", JSON.stringify(text));
  }
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, extra: 1 }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ v: 8, packages: [] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ v: 8, repositories: [] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: {} }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source: "github.com/o/r", extra: 1 }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "oats.okf" }] }));
});

test("the request's bounds: 64 KiB of stdin, 64 rows of each kind, no duplicate key or id, forge-form sources", async () => {
  // At the limit the request is read; one byte over is refused before it is parsed.
  const padded = (bytes) => { const base = JSON.stringify(EMPTY); return `${base.slice(0, -1)}${" ".repeat(bytes - base.length)}}`; };
  assert.equal(Buffer.byteLength(padded(REQUEST_LIMIT)), REQUEST_LIMIT);
  assert.equal((await run(padded(REQUEST_LIMIT))).code, 0);
  refusal("E_REQUEST_INVALID", { v: null })(await run(padded(REQUEST_LIMIT + 1)));
  const repos = (n) => Array.from({ length: n }, (_, i) => ({ source: `github.com/o/r${i}` }));
  const pkgs = (n) => Array.from({ length: n }, (_, i) => ({ id: `p${i}`, version: "v1.0.0" }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: repos(65) }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: pkgs(65) }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source: "github.com/o/r" }, { source: "github.com/o/r" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "v1" }, { id: "p", version: "v2" }] }));
  for (const source of ["https://github.com/o/r", "git:github.com/o/r", "/abs/path", "file:///x", "github.com/o", "github.com/o/r/x", "Github.com/o/r", "github.com/o/r.git", "", 7]) {
    refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source }] }));
  }
  for (const id of ["", "Oats", "../x", 7]) refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id, version: "v1" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "v".repeat(257) }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p".repeat(257), version: "v1" }] }));
});

test("the deployment: absolute when given, else E_DEPLOYMENT_INVALID; its lock path at most 1 024 bytes, else E_REQUEST_INVALID", async () => {
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: "relative/dir" }));
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: "" }));
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: 7 }));
  const lockOf = (dir) => `${dir}/oats-lock.json`;
  const deploymentWithLockOf = (bytes) => `/${"d".repeat(bytes - lockOf("/").length)}`;
  assert.equal(Buffer.byteLength(lockOf(deploymentWithLockOf(1024))), 1024);
  assert.equal((await run({ ...EMPTY, deployment: deploymentWithLockOf(1024) })).code, 0);
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: deploymentWithLockOf(1025) }));
});
