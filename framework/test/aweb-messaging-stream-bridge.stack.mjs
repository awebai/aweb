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
// and mails no thinking line: that line stays a draft. One mail is the person's own (WORLD.person): the Go
// test sent it to a third seat, `reader`, before this file runs, and reads the thread as the person after it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { randomUUID } from "node:crypto";
import { BRIDGE_RULES, claudeSettingsOptions, runBridge } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { CLAUDE } from "./helpers/stand-in-claude.mjs";

const WORLD = JSON.parse(process.env.AWEB_STREAM_BRIDGE_WORLD || "null");
if (!WORLD) throw new Error("this file is run by cli/go/aweb/cmd/aweb TestStreamBridgeOnTheRealStack, which sets AWEB_STREAM_BRIDGE_WORLD");
// The session that runs the suite can have the bridge's own settings (an agent behind the bridge does).
const CLIENT_ENV = Object.fromEntries(Object.entries({ ...process.env, ...WORLD.env }).filter(([name]) => !name.startsWith("AWEB_STREAM_")));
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
 *  mails were sent: the channel hands them over as it connects. `dir`: the directory of an earlier
 *  run, whose home this one starts in, as a stop and a start of one agent do. `stopWhen`: the bridge is
 *  told to stop (SIGTERM) as soon as its home says so. `ackRetryMs`: the steps at which it tries again. */
async function bridge(t, { turns, prompt = "", typed = "", dir: earlier = null, stopWhen = null, seat = WORLD.seat, ackRetryMs = undefined }) {
  const dir = earlier ?? realpathSync(mkdtempSync(join(tmpdir(), "stream-bridge-")));
  if (!earlier) t.after(() => rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "home"), bin = join(dir, "bin");
  mkdirSync(home, { recursive: true }); mkdirSync(bin, { recursive: true });
  for (const name of ["claude-args.jsonl", "claude-turns.jsonl"]) rmSync(join(dir, name), { force: true });
  writeFileSync(join(bin, "claude"), CLAUDE);
  chmodSync(join(bin, "claude"), 0o755);
  writeFileSync(join(dir, "turns.json"), JSON.stringify(turns));
  const stdin = new PassThrough(), stdout = new PassThrough(), stderr = new PassThrough();
  let shown = "";
  stdout.on("data", (chunk) => { shown += chunk; });
  stderr.on("data", (chunk) => { shown += chunk; });
  if (typed) stdin.write(typed);
  const env = { ...CLIENT_ENV, STAND_IN_DIR: dir, AWEB_STREAM_CLAUDE: join(bin, "claude"), AWEB_STANDING_CLIENT: WORLD.client, AWEB_STANDING_IDENTITY_HOME: seat };
  const signals = new EventEmitter(), until = Date.now() + LIMIT_MS;
  const stop = stopWhen && setInterval(() => { if (stopWhen(home) || Date.now() > until) { clearInterval(stop); signals.emit("SIGTERM"); } }, 20);
  const status = await runBridge({ argv: ["--model", "opus", "--", ...(prompt ? [prompt] : [])], env, cwd: home, io: { stdin, stdout, stderr }, signals, ackRetryMs });
  if (stop) clearInterval(stop);
  const lines = (name) => existsSync(join(dir, name)) ? readFileSync(join(dir, name), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  return { status, dir, home, shown, claudeArgs: lines("claude-args.jsonl"), given: lines("claude-turns.jsonl").map((l) => l.message.content) };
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
  // A teammate: from inside the team, by the service's word and by the ID chain that ends at the seat's person.
  assert.match(r.given[0], /trust_status="verified" verified="true" sender_id="did:[^"]+" responsibility="[^"]*nearest_human[^"]*&quot;kind&quot;:&quot;agent&quot;/);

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

test("a mail of the person that the turn answers with nothing gets one read receipt, whose signed field names that mail, and the thread still waits", async (t) => {
  const { seat, message_id, conversation_id, waiting } = WORLD.person;
  const thread = () => JSON.parse(client(seat, ["mail", "show", "--conversation-id", conversation_id, "--json"]));
  assert.equal(thread().thread.state?.message_id, waiting, "the thread waits before the turn");
  const r = await bridge(t, { seat, turns: [[START, text(0, "[no reply]")]] });
  assert.equal(r.status, 0, r.shown);
  assert.equal(r.given.length, 1, r.shown);
  assert.match(r.given[0], mailTurn({ message_id, conversation_id }, "Thanks. Go on."));
  assert.match(r.given[0], /trust_status="verified" verified="true" sender_id="did:aw:[^"]+" responsibility="[^"]*nearest_human[^"]*&quot;kind&quot;:&quot;human&quot;/);
  const { messages, thread: after } = thread();
  const receipts = messages.filter((m) => m.body.startsWith("state: read"));
  assert.deepEqual(receipts.map((m) => [m.body, JSON.parse(m.signed_payload).thread_line]), [["state: read", { key: "state", value: "read", answers: message_id }]], r.shown);
  // The working line of the turn came after the wait, so the bridge says the wait again; the receipt is no state.
  assert.equal(after.state?.word, "waiting", JSON.stringify(after));
  assert.notEqual(after.state.message_id, receipts[0].message_id);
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

// ---- what a stop, or a refusal of the service, leaves in the home ----

/** Whether the stand-in Claude of the home was given a turn with these words. */
const has = (home, name, words) => { const file = join(home, "..", name); return existsSync(file) && readFileSync(file, "utf8").includes(words); };
const kept = (home, name) => { const dir = join(home, ".aweb-stream", name); return existsSync(dir) ? readdirSync(dir) : []; };
const RESUMED = [START, text(0, "Resumed.")];
/** Runs the command that a notice gives, as the agent does: in a shell, with the seat's own client. */
function asTold(notice) {
  const [, command] = /send it yourself[^:]*: (.*)\n/i.exec(notice) ?? [];
  assert.ok(command, notice);
  return spawnSync("/bin/sh", ["-c", command.replace(/ If the client answers .*$/, "")], { env: { ...CLIENT_ENV, AWEB_STANDING_CLIENT: WORLD.client, AWEB_STANDING_IDENTITY_HOME: WORLD.seat }, encoding: "utf8", timeout: 60_000 });
}

test("a reply that the service refuses is kept in the home, the next start tells the agent, and the agent's send under its message ID is one mail", async (t) => {
  const sent = ask("Tell me everything.");
  // The world's service takes no request above 256 KiB (TestStreamBridgeOnTheRealStack).
  const long = "All of it. ".repeat(30_000).trim();
  // The bridge stops in the notice's own turn, so the next start has to give it again.
  const r = await bridge(t, { turns: [[START, text(0, long)], [START, { wait: LIMIT_MS }]], stopWhen: (home) => kept(home, "unsent").length > 0 && has(home, "claude-turns.jsonl", "reply_not_sent") });
  assert.equal(r.given.length, 2, r.shown);
  assert.match(r.given[1], new RegExp(`notice="reply_not_sent">\\nYour reply to the mail ${sent.message_id} was not sent: .*413`));
  assert.deepEqual(conversation(sent.conversation_id).map((m) => m.from_alias), ["asker"], "nothing was sent");
  const [name] = kept(r.home, "unsent"), file = join(r.home, ".aweb-stream", "unsent", name), id = name.slice(sent.message_id.length + 1, -3);
  assert.equal(name, `${sent.message_id}.${id}.md`);
  assert.match(id, UUID_RE);
  assert.equal(readFileSync(file, "utf8"), `${long}\n`);

  const again = await bridge(t, { dir: r.dir, prompt: "Go on.", turns: [RESUMED, [START, text(0, "I make it shorter, and send it.")]] });
  assert.equal(again.given.length, 2, again.shown);
  assert.match(again.given[1], new RegExp(`notice="reply_not_sent">\\nYour reply to the mail ${sent.message_id} was not sent: the bridge stopped before`));
  assert.equal(kept(again.home, "cut").length, 1, "the bridge saw no command that sent the reply");
  writeFileSync(file, "Most of it.\n");
  // Sent two times, as by an agent that is not sure: the service keeps one mail.
  for (const time of ["first", "second"]) { const run = asTold(again.given[1]); assert.equal(run.status, 0, `${time}: ${run.stderr}`); }
  assert.deepEqual(conversation(sent.conversation_id).map((m) => [m.from_alias, m.message_id, m.body]), [["asker", sent.message_id, "Tell me everything."], [WORLD.alias, id, "Most of it."]]);
  // The bridge did not see that send, so the next start asks again, and the agent says that none is owed.
  const last = await bridge(t, { dir: r.dir, prompt: "Go on.", turns: [RESUMED, [START, text(0, "[no reply]")]] });
  assert.equal(last.given[1], again.given[1], last.shown);
  assert.deepEqual(kept(last.home, "cut"), [], "done");
  assert.equal(conversation(sent.conversation_id).length, 2);
});

test("mails that wait across a stop are read again by the client, and Claude gets them as from the channel; the home holds no text of them", async (t) => {
  const first = ask("What is 2 + 2?");
  const plain = ask("And 3 + 3?"), sealed = ask("Is it secret?", ["--e2ee"]);
  const records = (home) => kept(home, "waiting").map((name) => readFileSync(join(home, ".aweb-stream", "waiting", name), "utf8")).join("");
  const bothWait = (home) => [plain, sealed].every((mail) => records(home).includes(mail.message_id));
  // The first turn runs until both other mails wait in the home, and the stop cuts it. The record of the first
  // mail can be there too, until the client marked that mail read.
  const r = await bridge(t, { turns: [[START, text(0, "It is"), { wait: LIMIT_MS }]], stopWhen: (home) => bothWait(home) && kept(home, "cut").length === 1 });
  assert.equal(r.given.length, 1, r.shown);
  const waiting = records(r.home);
  for (const mail of [plain, sealed]) assert.ok(waiting.includes(mail.message_id), r.shown);
  assert.doesNotMatch(waiting, /3 \+ 3|secret|verified/);

  // A mail that comes from the channel itself, to compare with.
  const live = ask("And 4 + 4?");
  const again = await bridge(t, { dir: r.dir, prompt: "Go on.", turns: [RESUMED, ...Array(4).fill([START, text(0, "Noted.")])], ackRetryMs: [50] });
  assert.equal(again.given.length, 5, again.shown);
  assert.match(again.given[1], new RegExp(`notice="reply_cut">\\nA stop or a crash cut your turn on the mail ${first.message_id} `));
  const [plainAgain, sealedAgain, cameLive] = [[plain, "And 3 + 3?"], [sealed, "Is it secret?"], [live, "And 4 + 4?"]].map(([sent, body]) => {
    const turns = again.given.filter((given) => mailTurn(sent, body).test(given));
    assert.equal(turns.length, 1, `${body}: ${JSON.stringify(again.given)}`);
    return turns[0];
  });
  assert.match(sealedAgain, /encrypted="true"/);
  assert.match(sealedAgain, /decrypted="true"/);
  // The same attributes, but for the word on the sender. In this world the registry is private, and
  // `aweb verify`, which reads no registry of the seat's own, cannot reach it; the channel reads it by the
  // seat's pin. So the mails that waited were read again 6 times, and came as not verified.
  const attributes = (turn) => Object.fromEntries([.../ ([a-z_]+)="([^"]*)"/g[Symbol.matchAll](turn.split("\n")[0])].map(([, key, value]) => [key, ["message_id", "conversation_id", "sent_at", "subject"].includes(key) ? "" : value]));
  const { trust_status: word, verified, sender_id, responsibility, ...came } = attributes(cameLive);
  assert.deepEqual([word, verified, came.sender_membership_state], ["verified", "true", "active"]);
  assert.match(sender_id, /^did:key:/);
  assert.match(responsibility, /&quot;outcome&quot;:&quot;nearest_human&quot;/);
  assert.deepEqual(attributes(plainAgain), { ...came, trust_status: "unverified", verified: "false", responsibility_status: "responsibility_unavailable" });
  assert.match(sealedAgain, /trust_status="unverified" verified="false"/);
  // Each is answered one time, and the encrypted one encrypted.
  for (const mail of [plain, sealed, live]) assert.deepEqual(conversation(mail.conversation_id).map((m) => m.body).slice(1), ["Noted."]);
  assert.ok(conversation(sealed.conversation_id)[1].encrypted_envelope);
  assert.deepEqual(kept(again.home, "waiting"), []);
  // The cut reply: the agent finishes it, and sends it as it was told.
  const [name] = kept(again.home, "unsent");
  writeFileSync(join(again.home, ".aweb-stream", "unsent", name), "It is 4.\n");
  const run = asTold(again.given[1]);
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(conversation(first.conversation_id).map((m) => m.body), ["What is 2 + 2?", "It is 4."]);
});
