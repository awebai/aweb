import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's run of the pinned client: within the limit it is given, with no home selector
// in its environment, answering its exit status and the JSON it printed.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runNative } from "../oats-package/capabilities/aweb-messaging/lib/native.mjs";

function script(t, body) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "aweb-native-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "client");
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}

test("a run past its limit is ended, with no answer", (t) => {
  const client = script(t, "sleep 5\necho '{}'");
  const started = Date.now();
  const r = runNative([client], { timeoutMs: 200 });
  assert.equal(r.status, -1);
  assert.equal(r.json, null);
  assert.ok(Date.now() - started < 4_000, "ended at its limit");
});

test("a run within its limit answers its status, its JSON, its stdout as printed and what it said on stderr", (t) => {
  const client = script(t, "sleep 0.3\necho '{\"ok\":1}'\necho said >&2\nexit 3");
  assert.deepEqual(runNative([client], { timeoutMs: 5_000 }), { status: 3, json: { ok: 1 }, stdout: '{"ok":1}\n', stderr: "said\n" });
});

// aweb-aejk: what a run said before its limit ended it is kept, so the start can tell why it waited.
test("a run ended by its limit keeps what it said on stderr", (t) => {
  const client = script(t, "echo \"Waiting for this machine's ID statement, which its wake service keeps.\" >&2\nsleep 5");
  const answer = runNative([client], { timeoutMs: 500 });
  assert.equal(answer.status, -1);
  assert.equal(answer.stderr, "Waiting for this machine's ID statement, which its wake service keeps.\n");
});

test("the client is told its limit", (t) => {
  const client = script(t, `printf '{"limit":"%s"}' "$AWEB_STEP_LIMIT_MS"`);
  assert.deepEqual(runNative([client], { timeoutMs: 5_000 }).json, { limit: "5000" });
});

test("the client never sees a home selector from the environment", (t) => {
  const client = script(t, `printf '{"a":"%s","b":"%s"}' "$AWEB_IDENTITY_HOME" "$AWEB_STANDING_IDENTITY_HOME"`);
  process.env.AWEB_IDENTITY_HOME = "/x";
  process.env.AWEB_STANDING_IDENTITY_HOME = "/y";
  t.after(() => { delete process.env.AWEB_IDENTITY_HOME; delete process.env.AWEB_STANDING_IDENTITY_HOME; });
  assert.deepEqual(runNative([client], { timeoutMs: 5_000 }).json, { a: "", b: "" });
});
