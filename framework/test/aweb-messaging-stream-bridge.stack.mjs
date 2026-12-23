import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's stream bridge (lib/stream-bridge.mjs) with the real aweb client against the real
// server and registry. cli/go/aweb/cmd/aweb TestStreamBridgeOnTheRealStack makes the world and runs
// this file: two seats of one team. `helper` runs the bridge; `asker` mails it, and reads what reaches
// it: the drafts on its own event stream and the mails of its conversation. Only Claude is a stand-in
// (helpers/stand-in-claude.mjs): an outside program, which each test scripts.
//
// What a reader sees is what the bridge wrote after the client paced it: `aweb mail draft --stdin`
// sends the newest draft of each mail and slot, and drops one that a newer line replaced while it
// waited (cli/go/aweb/cmd/aweb mail_draft.go, tested there). So a test here pins what reaches the
// reader whatever the pace: drafts in order of seq, the first, the last and every final, and the
// mails themselves. A `received` mark, which the bridge sends at the mail's event, may be replaced
// before it is sent, so a test accepts it and does not wait for it.
//
// The asker is an agent, not the seat's person. In a turn on its mail the bridge sends no state line
// and mails no thinking line: that line stays a draft.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { randomUUID } from "node:crypto";
import { BRIDGE_RULES, claudeSettingsOptions, runBridge } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { CLAUDE } from "./helpers/stand-in-claude.mjs";

const WORLD = JSON.parse(process.env.AWEB_STREAM_BRIDGE_WORLD || "null");
if (!WORLD) throw new Error("this file is run by cli/go/aweb/cmd/aweb TestStreamBridgeOnTheRealStack, which sets AWEB_STREAM_BRIDGE_WORLD");
const CLIENT_ENV = { ...process.env, ...WORLD.env };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const LIMIT_MS = 30_000;

/** A run of the real client as `home`: its stdout, or a failure with what it said. */
function client(home, args) {
  const r = spawnSync(WORLD.client, ["--identity-home", home, ...args], { env: CLIENT_ENV, encoding: "utf8", timeout: 60_000 });
  if (r.status !== 0) throw new Error(`aweb ${args.join(" ")}: exit ${r.status}\n${r.stderr}${r.stdout}`);
  return r.stdout;
}
const asker = (...args) => client(WORLD.asker, args);
/** The asker mails the helper a new thread: its message and conversation IDs. */
function ask(body, more = []) {
  const sent = JSON.parse(asker("mail", "send", "--to", WORLD.alias, "--subject", `Question ${randomUUID().slice(0, 8)}`, "--body", body, ...more, "--json"));
  assert.match(sent.message_id, UUID_RE, JSON.stringify(sent));
  assert.match(sent.conversation_id, UUID_RE, JSON.stringify(sent));
  return sent;
}
/** The mails of a conversation as the asker reads them, oldest first. */
const conversation = (id) => JSON.parse(asker("mail", "show", "--conversation-id", id, "--json")).messages
  .slice().sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));

/** Waits for `ready()` to be true, each time `changed` fires, at most LIMIT_MS. */
function until(changed, ready, what) {
  return new Promise((resolve, reject) => {
    const check = () => { if (ready()) { clearTimeout(timer); changed.off("change", check); resolve(); } };
    const timer = setTimeout(() => { changed.off("change", check); reject(new Error(`no ${what} within ${LIMIT_MS} ms`)); }, LIMIT_MS);
    changed.on("change", check);
    check();
  });
}

/** The asker's event stream, read from its start: the drafts that reach it, as the bridge's tests
 *  name their keys. `settle(conversationId, inReplyTo)` makes every draft the bridge sent in a
 *  conversation reach it: the helper's own client sends one more draft there, after the bridge
 *  ended, and the stream gives the drafts of one sender in order. */
async function readerOf(t) {
  const stream = spawn(WORLD.client, ["--identity-home", WORLD.asker, "events", "stream", "--json"], { env: CLIENT_ENV, stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => stream.kill("SIGTERM"));
  let errors = "", connected = false;
  const drafts = [], fromHelper = [], changed = new EventEmitter();
  stream.stderr.on("data", (chunk) => { errors += chunk; });
  createInterface({ input: stream.stdout }).on("line", (line) => {
    let event;
    try { event = JSON.parse(line); } catch { return; }
    if (event.type === "connected") connected = true;
    if (event.type === "message_draft") {
      const { conversation_id, message_id, in_reply_to, seq, kind, text, final } = event;
      drafts.push({ conversation_id, message_id, in_reply_to, seq, kind, text: text ?? "", final: final === true });
    }
    // A mail or chat of the helper's that reaches the asker.
    if (["actionable_mail", "actionable_chat", "mail_message", "chat_message"].includes(event.type) && event.from_alias === WORLD.alias) fromHelper.push({ type: event.type, message_id: event.message_id });
    changed.emit("change");
  });
  await until(changed, () => connected, `connected line on the asker's event stream (${errors.trim()})`);
  return {
    drafts: (conversationId) => drafts.filter((d) => d.conversation_id === conversationId),
    allDrafts: () => drafts.slice(),
    fromHelper: () => fromHelper.slice(),
    changed,
    async settle(conversationId, inReplyTo) {
      const barrier = randomUUID();
      client(WORLD.seat, ["mail", "draft", "--conversation-id", conversationId, "--message-id", barrier, "--in-reply-to", inReplyTo, "--seq", "1", "--kind", "text", "--body", "barrier", "--final"]);
      await until(changed, () => drafts.some((d) => d.message_id === barrier), "barrier draft");
      const at = drafts.findIndex((d) => d.message_id === barrier);
      drafts.splice(at, 1);
    },
    /** settle() for a conversation that can hold no draft (an encrypted one): the barrier goes to a
     *  new plaintext thread, opened after the bridge ended and then marked read by the helper, so no bridge reads it. */
    async settleElsewhere() {
      const plain = ask("Barrier.");
      await this.settle(plain.conversation_id, plain.message_id);
      client(WORLD.seat, ["mail", "ack", plain.message_id]);
    },
  };
}

const text = (index, piece) => ({ type: "content_block_delta", index, delta: { type: "text_delta", text: piece } });
const START = { type: "message_start", message: {} };

/** Runs the bridge as the helper, with the stand-in Claude scripted by `turns`, after the asker's
 *  mails were sent: the channel hands them over as it connects. */
async function bridge(t, { turns, prompt = "", typed = "" }) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "stream-bridge-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "home"), bin = join(dir, "bin");
  mkdirSync(home); mkdirSync(bin);
  writeFileSync(join(bin, "claude"), CLAUDE);
  chmodSync(join(bin, "claude"), 0o755);
  writeFileSync(join(dir, "turns.json"), JSON.stringify(turns));
  const stdin = new PassThrough(), stdout = new PassThrough(), stderr = new PassThrough();
  let shown = "";
  stdout.on("data", (chunk) => { shown += chunk; });
  stderr.on("data", (chunk) => { shown += chunk; });
  if (typed) stdin.write(typed);
  const env = { ...CLIENT_ENV, STAND_IN_DIR: dir, AWEB_STREAM_CLAUDE: join(bin, "claude"), AWEB_STANDING_CLIENT: WORLD.client, AWEB_STANDING_IDENTITY_HOME: WORLD.seat };
  const status = await runBridge({ argv: ["--model", "opus", "--", ...(prompt ? [prompt] : [])], env, cwd: home, io: { stdin, stdout, stderr }, signals: new EventEmitter() });
  const lines = (name) => existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  return { status, home, shown, claudeArgs: lines("claude-args.jsonl"), given: lines("claude-turns.jsonl").map((l) => l.message.content) };
}

/** The drafts that say something: all but the `received` mark, which is the first when it comes. */
const saying = (drafts) => {
  assert.ok(drafts.every((d, i) => d.kind !== "received" || (i === 0 && !d.text && !d.final)), JSON.stringify(drafts));
  return drafts.filter((d) => d.kind !== "received");
};
/** The turn that Claude is given for a mail of the asker: the channel's attributes, then its text. */
const mailTurn = (sent, body) => new RegExp(`^<channel source="aweb" type="mail" [^>]*message_id="${sent.message_id}"[^>]*conversation_id="${sent.conversation_id}"[^>]*>\\n${body.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\n</channel>$`);

test("a mail is answered by the turn's text: drafts while it is written, the thinking line only as a draft, then one reply under the drafts' ID", async (t) => {
  const reader = await readerOf(t);
  const sent = ask("What is 2 + 2?");
  const r = await bridge(t, {
    turns: [[START, text(0, "thinking: I add "), { wait: 150 }, text(0, "the numbers\n"), { wait: 150 }, text(0, "The answer "), { wait: 150 }, text(0, "is 4."),
      { sub: text(0, "a subagent's words") }, { type: "content_block_stop", index: 0 }]],
  });
  assert.equal(r.status, 0, r.shown);
  // Claude runs headless and warm, with the launch's own options, the bridge's rules, and its
  // settings: the hook that tells it of a mail that waits (the bridge's own test pins them).
  assert.deepEqual(r.claudeArgs, [["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--include-partial-messages", "--verbose", "--replay-user-messages", "--model", "opus", "--append-system-prompt", BRIDGE_RULES, ...claudeSettingsOptions(join(r.home, ".aweb-stream", "waiting"))]]);
  assert.equal(r.given.length, 1, r.shown);
  assert.match(r.given[0], mailTurn(sent, "What is 2 + 2?"));
  assert.match(r.given[0], /trust_status="verified"/);

  // The drafts that reach the reader: one mail's, in order of seq and under one ID, the `received`
  // mark's too when it comes. The first that says something is the thinking line, the last the whole answer and the only final one.
  await reader.settle(sent.conversation_id, sent.message_id);
  const drafts = reader.drafts(sent.conversation_id);
  assert.ok(drafts.length >= 2, JSON.stringify(drafts));
  const id = drafts[0].message_id;
  assert.match(id, UUID_RE);
  for (const d of drafts) assert.deepEqual([d.conversation_id, d.message_id, d.in_reply_to], [sent.conversation_id, id, sent.message_id]);
  for (let i = 1; i < drafts.length; i++) assert.ok(drafts[i].seq > drafts[i - 1].seq, JSON.stringify(drafts));
  const [first] = saying(drafts);
  assert.equal(first.kind, "thinking", JSON.stringify(drafts));
  assert.ok("I add the numbers".startsWith(first.text) && first.text, first.text);
  assert.equal(drafts.at(-1).kind, "text", JSON.stringify(drafts));
  for (const d of drafts.filter((d) => d.kind === "text")) assert.ok("The answer is 4.".startsWith(d.text), d.text);
  // The final draft is paced like the others, and the reply may reach the server first: then the
  // server refuses it ("This mail is sent"), the reader has the mail itself, and the bridge says
  // nothing of it. A final draft that reaches the reader is the only one and the whole answer.
  const finals = drafts.filter((d) => d.final);
  assert.ok(finals.length <= 1, JSON.stringify(drafts));
  for (const d of finals) assert.deepEqual([d, d.text], [drafts.at(-1), "The answer is 4."]);
  assert.doesNotMatch(r.shown, /draft: /, "no draft failed");

  // The mails: the asker's mail was marked read, and the reply is one mail under the drafts'
  // message ID. The thinking line is no mail: between two agents it would wake the asker for a turn.
  const mails = conversation(sent.conversation_id);
  assert.deepEqual(mails.map((m) => [m.from_alias, m.body]), [["asker", "What is 2 + 2?"], [WORLD.alias, "The answer is 4."]]);
  assert.ok(mails[0].read_at, "the helper marked the mail read");
  assert.equal(mails[1].message_id, id);
  await until(reader.changed, () => reader.fromHelper().some((e) => e.message_id === id), "the reply on the asker's event stream");
  assert.doesNotMatch(JSON.stringify([drafts, mails]), /subagent/, "a subagent's text is not the agent's reply");
});

test("a mail that needs no reply gets none: no mail, and a draft or a mark that was shown is ended", async (t) => {
  const reader = await readerOf(t);
  const quietMail = ask("Thanks.");
  const quiet = await bridge(t, { turns: [[START, text(0, "[no reply]")]] });
  assert.equal(quiet.status, 0, quiet.shown);
  await reader.settle(quietMail.conversation_id, quietMail.message_id);
  // Nothing is said. A `received` mark that reached the reader is ended by a final draft with no
  // text, which comes alone when it replaced the mark.
  const quietDrafts = reader.drafts(quietMail.conversation_id);
  assert.ok(saying(quietDrafts).every((d) => d.kind === "text" && d.text === "" && d.final), JSON.stringify(quietDrafts));
  if (quietDrafts.length) assert.equal(quietDrafts.at(-1).final, true, JSON.stringify(quietDrafts));
  const quietMails = conversation(quietMail.conversation_id);
  assert.deepEqual(quietMails.map((m) => m.from_alias), ["asker"]);
  assert.ok(quietMails[0].read_at, "the helper marked the mail read");

  const shownMail = ask("Is this for you?");
  const shown = await bridge(t, { turns: [[START, text(0, "thinking: is this for me\n"), { wait: 150 }, text(0, "[no reply]")]] });
  assert.equal(shown.status, 0, shown.shown);
  await reader.settle(shownMail.conversation_id, shownMail.message_id);
  assert.deepEqual(saying(reader.drafts(shownMail.conversation_id)).map((d) => [d.kind, d.text, d.final]), [["thinking", "is this for me", false], ["text", "", true]]);
  assert.deepEqual(conversation(shownMail.conversation_id).map((m) => [m.from_alias, m.body]), [["asker", "Is this for you?"]], "no mail, the thinking line too");
});

test("an encrypted mail is answered with no drafts and no chosen ID", async (t) => {
  const reader = await readerOf(t);
  const sent = ask("Is it secret?", ["--e2ee"]);
  const r = await bridge(t, { turns: [[START, text(0, "Yes.")]] });
  assert.equal(r.status, 0, r.shown);
  assert.match(r.given[0], /encrypted="true"/);
  assert.match(r.given[0], /decrypted="true"/);
  await reader.settleElsewhere();
  assert.deepEqual(reader.drafts(sent.conversation_id), []);
  const mails = conversation(sent.conversation_id);
  assert.deepEqual(mails.map((m) => [m.from_alias, m.body]), [["asker", "Is it secret?"], [WORLD.alias, "Yes."]]);
  assert.ok(mails[1].encrypted_envelope, "the reply in an encrypted thread is encrypted");
});

test("a plaintext mail in a thread that holds an encrypted one gets no drafts either", async (t) => {
  // The channel marks only a mail it decrypted, so this one reaches the bridge unmarked: the client
  // reads the conversation, finds it encrypted, and sends no draft (aweb mail draft, mail_draft.go).
  const reader = await readerOf(t);
  const sealed = ask("Is it secret?", ["--e2ee"]);
  client(WORLD.seat, ["mail", "ack", sealed.message_id]);
  const plain = JSON.parse(asker("mail", "send", "--conversation-id", sealed.conversation_id, "--body", "And this?", "--plaintext", "--json"));
  const r = await bridge(t, { turns: [[START, text(0, "thinking: is it secret\n"), { wait: 150 }, text(0, "Also secret.")]] });
  assert.equal(r.status, 0, r.shown);
  assert.equal(r.given.length, 1, r.shown);
  assert.match(r.given[0], mailTurn(plain, "And this?"));
  assert.doesNotMatch(r.given[0], /encrypted=/);
  await reader.settleElsewhere();
  assert.deepEqual(reader.drafts(sealed.conversation_id), [], r.shown);
  const mails = conversation(sealed.conversation_id);
  assert.deepEqual(mails.map((m) => [m.from_alias, m.body]), [["asker", "Is it secret?"], ["asker", "And this?"], [WORLD.alias, "Also secret."]]);
  assert.ok(mails[2].encrypted_envelope, "the reply in an encrypted thread is encrypted");
});

test("the first task, a chat and a typed line are turns whose text reaches nobody; turns keep their order", async (t) => {
  const reader = await readerOf(t);
  await reader.settleElsewhere();
  const draftsBefore = reader.allDrafts().length, fromHelperBefore = reader.fromHelper().length;
  const chat = JSON.parse(asker("chat", "send-and-leave", WORLD.alias, "Are you there?", "--json"));
  assert.match(chat.message_id ?? "", UUID_RE, JSON.stringify(chat));
  const r = await bridge(t, { prompt: "Read TASK.md and start.", typed: "status?\n", turns: [[START, text(0, "Started.")], [START, text(0, "I answer with the client.")], [START, text(0, "Fine.")]] });
  assert.equal(r.status, 0, r.shown);
  assert.equal(r.given.length, 3, r.shown);
  assert.equal(r.given[0], "Read TASK.md and start.");
  const [chatTurn] = r.given.slice(1).filter((g) => g !== "status?");
  assert.ok(r.given.slice(1).includes("status?"), JSON.stringify(r.given));
  assert.match(chatTurn, /^<channel source="aweb" type="chat" [^>]*session_id="[^"]+"[^>]*>\nAre you there\?\n<\/channel>$/);
  assert.match(r.shown, /Started\./, "the terminal shows what Claude writes");
  // The chat was marked read by the helper.
  const pending = JSON.parse(client(WORLD.seat, ["chat", "pending", "--json"]));
  assert.ok(!JSON.stringify(pending).includes(chat.message_id), JSON.stringify(pending));
  // Nothing of the turns reached the asker: no draft, and no mail or chat of the helper's.
  await reader.settleElsewhere();
  assert.deepEqual(reader.allDrafts().slice(draftsBefore), [], r.shown);
  assert.deepEqual(reader.fromHelper().slice(fromHelperBefore), [], r.shown);
});
