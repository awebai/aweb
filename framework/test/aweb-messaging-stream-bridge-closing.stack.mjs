import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's stream bridge (lib/stream-bridge.mjs) with the real aweb client against the real
// server and registry, for an agent whose threads with its person close by themselves.
// cli/go/aweb/cmd/aweb TestStreamBridgeWhereThreadsCloseOnTheRealStack makes the world and runs this
// file: the agent has one mail of its person in each of two threads. Only Claude is a stand-in.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { closesNotice, runBridge } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { CLAUDE } from "./helpers/stand-in-claude.mjs";

const WORLD = JSON.parse(process.env.AWEB_STREAM_BRIDGE_WORLD || "null");
if (!WORLD) throw new Error("this file is run by cli/go/aweb/cmd/aweb TestStreamBridgeWhereThreadsCloseOnTheRealStack, which sets AWEB_STREAM_BRIDGE_WORLD");
const CLIENT_ENV = { ...process.env, ...WORLD.env };
const client = (...args) => {
  const r = spawnSync(WORLD.client, ["--identity-home", WORLD.seat, ...args, "--json"], { env: CLIENT_ENV, encoding: "utf8", timeout: 60_000 });
  return { exit: r.status, answer: JSON.parse(r.stdout), said: r.stderr };
};
const bodies = (thread) => client("mail", "show", "--conversation-id", thread.conversation_id).answer.messages.slice()
  .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at)).map((m) => m.body.trimEnd());
const START = { type: "message_start", message: {} };
const says = (text) => [START, { type: "content_block_delta", index: 0, delta: { type: "text_delta", text } }];

test("the agent gets each thread's card with the mail; the thread with a Task in progress stays, the other closes with one line, and no state line is sent", async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "stream-bridge-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "claude"), CLAUDE);
  chmodSync(join(dir, "claude"), 0o755);
  writeFileSync(join(dir, "turns.json"), JSON.stringify([says("Not yet."), says("It is right."), says("Noted.")]));
  const stdout = new PassThrough(), stderr = new PassThrough();
  let shown = "";
  for (const stream of [stdout, stderr]) stream.on("data", (chunk) => { shown += chunk; });
  const env = { ...CLIENT_ENV, STAND_IN_DIR: dir, AWEB_STREAM_CLAUDE: join(dir, "claude"), AWEB_STANDING_CLIENT: WORLD.client, AWEB_STANDING_IDENTITY_HOME: WORLD.seat };
  // The wait for the card is longer than in use: this machine may be loaded, and the time limit has
  // its own test.
  const signals = new EventEmitter(), stop = setTimeout(() => signals.emit("SIGTERM"), 60_000);
  const status = await runBridge({ argv: ["--", ""], env, cwd: dirname(WORLD.seat), io: { stdin: new PassThrough(), stdout, stderr }, signals, cardWaitMs: 20_000 });
  clearTimeout(stop);
  assert.equal(status, 0, shown);
  const given = readFileSync(join(dir, "claude-turns.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line).message.content);
  assert.equal(given.length, 3, shown);

  const card = (turn) => turn.split('<channel source="aweb" type="channel" notice="thread_card">\n')[1] ?? "";
  assert.match(given[0], new RegExp(`message_id="${WORLD.working.message_id}"`));
  assert.match(card(given[0]), /^Thread: Fix the count\n/, given[0]);
  assert.match(card(given[0]), /\nTask: task-1/);
  assert.match(given[1], new RegExp(`message_id="${WORLD.done.message_id}"`));
  assert.match(card(given[1]), /^Thread: The title\nOwed now, beside your answer: nothing\n/, given[1]);
  assert.equal(given[2], closesNotice(WORLD.done.conversation_id));

  assert.deepEqual(bodies(WORLD.working), ["I start.", "task: task-1", "Is it done?", "state: working", "Not yet."]);
  assert.deepEqual(bodies(WORLD.done), ["I start.", "Is the title right?", "state: working", "It is right."]);
  const cardOf = (thread) => client("thread", "card", "--conversation-id", thread.conversation_id).answer;
  const working = cardOf(WORLD.working), done = cardOf(WORLD.done);
  assert.deepEqual([working.open, working.owed, working.task.step], [true, [{ kind: "task", id: "task-1", name: "The count" }], "Mend it"]);
  assert.deepEqual([done.open, done.owed, done.cannot_tell], [false, [], []]);

  // What the agent may no more do, by the same client.
  for (const args of [["mail", "resolve", WORLD.working.conversation_id], ["mail", "state", "idle", "--conversation-id", WORLD.working.conversation_id]]) {
    const refused = client(...args);
    assert.equal(refused.exit, 2, JSON.stringify(refused));
    assert.equal(refused.answer.error.code, "thread_closes_by_itself", JSON.stringify(refused.answer));
    assert.deepEqual(refused.answer.error.owed ?? refused.answer.owed, [{ kind: "task", id: "task-1", name: "The count" }], JSON.stringify(refused.answer));
  }
});
