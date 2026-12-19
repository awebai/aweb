import "../../../scripts/test-file-tmpdir.mjs";
// A capture pass runs in bounded memory, whatever the record's size (awebai/oats#456). On a host with a
// 2.6 GB record, every pass under --max-old-space-size=256 died within seconds: the first append to a stream
// parsed its whole journal, the aw dedupe read the whole aw journal, and each changed comm log was read whole.
// Here the synchronous library algorithms capture a record several times their heap,
// then a comm log and session each grow by one line. Every call, including initial
// capture, must succeed under a small heap. The ordinary CLI has its own fixed
// supervised policy: changing its parent's heap cannot lower the worker's heap.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, createWriteStream, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const HEAP_MB = 64;
const PAD = "x".repeat(1800);

async function writeLines(path, count, line) {
  const out = createWriteStream(path);
  for (let i = 0; i < count; i++) if (!out.write(line(i) + "\n")) await once(out, "drain");
  out.end();
  await once(out, "finish");
}
const awEntry = (i, tag = "") => JSON.stringify({ ts: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(), dir: i % 2 ? "recv" : "send", ch: "mail",
  msg_id: `m${tag}${i}`, conversation_id: `c${i % 997}`, from: "acme/alpha", to: "acme/beta", subject: `s${i}`, body: `${i} ${PAD}` });
const ccLine = (i) => JSON.stringify({ type: i % 2 ? "assistant" : "user", cwd: "/w", sessionId: "big", timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
  message: { role: i % 2 ? "assistant" : "user", content: [{ type: "text", text: `${i} ${PAD}` }] } });

test(`synchronous capture over a record several times the heap captures a grown comm log and session under --max-old-space-size=${HEAP_MB}`, async (t) => {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "turn-record-bounded-")));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const home = join(base, "home"), logs = join(home, ".config", "aw", "logs"), proj = join(home, ".claude", "projects", "-w");
  mkdirSync(logs, { recursive: true }); mkdirSync(proj, { recursive: true });
  // About 150 MB of aw log over two accounts and a 100 MB session.
  await writeLines(join(logs, "acme-a.jsonl"), 40000, (i) => awEntry(i, "a"));
  await writeLines(join(logs, "acme-b.jsonl"), 40000, (i) => awEntry(i, "b"));
  await writeLines(join(proj, "big.jsonl"), 50000, ccLine);
  const root = join(base, "record");
  const env = { HOME: home, PATH: process.env.PATH, TMPDIR: base, XDG_CACHE_HOME: base, TURN_RECORD_ROOT: root, TURN_RECORD_OWNER: "host" };
  const driver = join(base, "capture-library.mjs"), url = name => JSON.stringify(new URL(`../lib/${name}.mjs`, import.meta.url).href);
  writeFileSync(driver, `import {RecordStore} from ${url("store")};
    import {captureAllSessions} from ${url("capture-cc")}; import {captureAwLogs} from ${url("capture-aw")};
    import {RecordIndex} from ${url("index-db")}; import {loadIgnore} from ${url("ignore")};
    const root=process.env.TURN_RECORD_ROOT, owner=process.env.TURN_RECORD_OWNER;
    const store=new RecordStore(root,{owner}), ignore=loadIgnore(root);
    for(const result of captureAllSessions(store,{owner,ignore,collectIssues:false})) if(!result.complete) throw new Error('native capture incomplete');
    for(const result of captureAwLogs(store,{owner,ignore,collect:false})) if(result.failed) throw new Error('AW capture failed');
    const index=new RecordIndex(store); try{index.update()}finally{index.close()}`);
  const run = (heap) => spawnSync(process.execPath, [`--max-old-space-size=${heap}`, driver], { encoding: "utf8", env, maxBuffer: 16 * 1024 * 1024 });
  // The first capture of all of it (a host whose job was off) is itself under the small heap.
  const built = run(HEAP_MB);
  assert.equal(built.status, 0, built.stderr);
  const journal = (stream) => statSync(join(root, "streams", stream, "journal.jsonl")).size;
  assert.ok(journal("host~aw") + journal("host~cc.big") > 4 * HEAP_MB * 1024 * 1024, "the record is several times the heap");

  // The host's periodic pass: one new message in one log, one new line in the session.
  appendFileSync(join(logs, "acme-a.jsonl"), awEntry(0, "new") + "\n");
  appendFileSync(join(proj, "big.jsonl"), ccLine(50000) + "\n");
  const before = { aw: journal("host~aw"), cc: journal("host~cc.big") };
  const pass = run(HEAP_MB);
  assert.equal(pass.status, 0, `the pass died: ${pass.signal ?? ""} ${pass.stderr.slice(-600)}`);
  assert.ok(journal("host~aw") > before.aw, "the new message was captured");
  assert.ok(journal("host~cc.big") > before.cc, "the new session line was captured");

  // And it deduplicates as before: the same pass again appends nothing.
  const after = { aw: journal("host~aw"), cc: journal("host~cc.big") };
  appendFileSync(join(logs, "acme-b.jsonl"), "\n"); // a changed file whose entries are all known
  const again = run(HEAP_MB);
  assert.equal(again.status, 0, again.stderr.slice(-600));
  assert.equal(journal("host~aw"), after.aw, "nothing known was appended twice");
  assert.equal(journal("host~cc.big"), after.cc);

  // The session offsets are derived state: lost, the pass rebuilds them from the journal, also in bounded memory.
  rmSync(join(root, "index", "capture.db"), { force: true });
  appendFileSync(join(proj, "big.jsonl"), ccLine(50001) + "\n");
  const rebuilt = run(HEAP_MB);
  assert.equal(rebuilt.status, 0, `the pass died: ${rebuilt.signal ?? ""} ${rebuilt.stderr.slice(-600)}`);
  assert.ok(journal("host~cc.big") > after.cc, "the line after the rebuilt offset was captured");

  // A session first seen after a long gap (the host job was off for weeks): its whole backlog in one pass.
  const late = join(home, ".claude", "projects", "-late");
  mkdirSync(late, { recursive: true });
  await writeLines(join(late, "late.jsonl"), 50000, ccLine);
  const backlog = run(HEAP_MB);
  assert.equal(backlog.status, 0, `the pass died: ${backlog.signal ?? ""} ${backlog.stderr.slice(-600)}`);
  assert.ok(journal("host~cc.late") > HEAP_MB * 1024 * 1024, "the late session's backlog was captured");
});
