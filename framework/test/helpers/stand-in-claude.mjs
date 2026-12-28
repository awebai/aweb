// The stand-in Claude of the stream bridge's tests (aweb-messaging-stream-bridge.test.mjs and
// .stack.mjs): Claude is an outside program, so a scripted stand-in for it is the test's double.
// Claude: as Claude's stream does, each turn starts with `init` and ends with a result, and Claude
// echoes each message it takes, with its uuid, where it is asked to (`--replay-user-messages`).
// It answers each message with the next scripted turn (lines of its stream, whole lines of its
// own, and waits); it ends after the last. It records its arguments and each message it read.
// `{ waitsFor: <message ID> }` is a turn that runs until that message waits in the bridge, and
// `{ ran: <command>, times: <n> }` one that runs until the bridge ran that command of the client
// n times. `{ drafts: <n> }` goes on when the bridge has shown n drafts: it shows a text at most
// each DRAFT_INTERVAL_MS, so a text that comes too soon after a draft is a part of the next one.
// `{ hold: true }` is a turn that runs until a SIGTERM (with the file `linger-on-term` it goes on
// then). `claude-rests` says when Claude has nothing to do, or holds a turn: how many lines it read
// and wrote until then.
// `{ until: <file> }` goes on when the test wrote that file beside these records.
// `{ unread: <n> }` runs until n messages came that Claude did not take, and a turn with
// `{ unechoed: true }` is one whose message Claude takes without its echo.
// `{ fails: <kind> }`: an error ends the turn, in the form that Claude Code 2.1.355 gave (seen on 25 December
// 2026 with no sign-in, and with a service on the same machine that refused the request): a line with the
// error's text and its kind, and a result that says `success` and has only the text. `true` is a service that
// is down. `{ fails: "" }` is an error of Claude Code's own, which has no such line.
// `{ works: <words> }` is a command of the turn's work, one line in the file `work` for each run: a turn runs
// it when its message does not have those words, which tell an agent that it ran already.
// `{ answers: <text> }` runs the command of the turn's message that sends the reply, with that text.
// `own.json`: a turn of Claude's own, at its start, as when a background task ends; its `init`
// comes after `initAfter` ms, or with `initAfterRead` when Claude has read a message and not taken
// it, as a line that the bridge has not read yet. `after`: steps between that turn's end and Claude's
// next turn. In such a turn,
// `{ absorb: true }` is where Claude takes a message that came meanwhile, in the middle of the
// turn, as it does at a tool's result. `{ hook: <input> }` runs the settings' hook for the input's
// event, as Claude does after a call, and records what it adds to the context (hooks.jsonl). With the file
// `linger-on-term`, a SIGTERM lets the turn that runs end before Claude does.
export const CLAUDE = `#!${process.execPath}
const { appendFileSync, existsSync, readdirSync, readFileSync, writeFileSync } = require("node:fs");
const dir = process.env.STAND_IN_DIR;
if (process.argv.includes("--help")) { console.log(existsSync(dir + "/no-echo") ? "Usage: claude [options]" : "Usage: claude [options]\\n  --replay-user-messages  Re-emit user messages"); process.exit(0); }
if (!process.argv.includes("-p")) { console.log("stand-in claude " + process.argv.slice(2).join(" ")); process.exit(0); }
appendFileSync(dir + "/claude-args.jsonl", JSON.stringify(process.argv.slice(2)) + "\\n");
// The mark of the bridge's own state lines, if Claude got it (it must not: its commands would carry it).
if ("AWEB_STREAM_BRIDGE" in process.env) appendFileSync(dir + "/claude-bridge-send", process.env.AWEB_STREAM_BRIDGE);
const turns = JSON.parse(readFileSync(dir + "/turns.json", "utf8"));
// With the file no-echo, a Claude that takes the flag and never echoes.
const replay = process.argv.includes("--replay-user-messages") && !existsSync(dir + "/no-echo");
let linesRead = 0, wrote = 0;
const rests = (at) => writeFileSync(dir + "/claude-rests", JSON.stringify(at ? { read: linesRead, wrote } : null));
const out = (o) => { wrote++; if (o.type === "result" || o.subtype === "init") appendFileSync(dir + "/claude-order.jsonl", JSON.stringify(o.type === "result" ? "result" : "init") + "\\n"); process.stdout.write(JSON.stringify(o) + "\\n"); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ERRORS = {
  authentication_failed: [401, "Failed to authenticate. API Error: 401 OAuth token has expired. Please obtain a new token or refresh your existing token."],
  no_sign_in: [null, "Not logged in · Please run /login", "authentication_failed"],
  oauth_org_not_allowed: [403, "Claude Code can't use your Claude subscription, usually because your plan has ended or a payment is past due · Pay or renew at https://claude.ai/settings/billing (if you just paid, try again shortly)"],
  rate_limit: [429, "You've hit your 5-hour limit · resets 6:29pm (Europe/Madrid)"],
  billing_error: [400, "Credit balance is too low"],
  server_error: [529, "API Error: 529 Overloaded. This is a server-side issue, usually temporary — try again in a moment."],
  invalid_request: [400, "Prompt is too long"],
};
const failure = (kind) => {
  if (kind === "") return { type: "result", subtype: "error_during_execution", is_error: true };
  const [status, words, error = kind] = ERRORS[kind];
  out({ type: "assistant", message: { model: "<synthetic>", role: "assistant", content: [{ type: "text", text: words }] }, parent_tool_use_id: null, session_id: "s", error, is_api_error_message: true });
  return { type: "result", subtype: "success", is_error: true, api_error_status: status, terminal_reason: kind === "invalid_request" ? "prompt_too_long" : "api_error", result: words };
};
let chain = Promise.resolve(), last = "", taken = 0, term = false, failed = null;
const read = [];
const take = () => {
  const m = JSON.parse(read.shift());
  last = m.message.content;
  const steps = turns[taken++] || [];
  if (replay && !steps.some((step) => step.unechoed)) out({ type: "user", message: m.message, session_id: "s", parent_tool_use_id: null, uuid: m.uuid, timestamp: "", isReplay: true });
  return steps.filter((step) => !step.unechoed);
};
// A message with this ID waits in the bridge's store (Claude runs in the seat's home).
const inStore = (id) => { try { return readdirSync(".aweb-stream/waiting").some((name) => readFileSync(".aweb-stream/waiting/" + name, "utf8").includes(id)); } catch { return false; } };
const ran = (command) => { try { return readFileSync(dir + "/client.jsonl", "utf8").split("\\n").filter((line) => line && JSON.parse(line).args[1] === command).length; } catch { return 0; } };
const drafts = () => existsSync(dir + "/drafts.jsonl") ? readFileSync(dir + "/drafts.jsonl", "utf8").split("\\n").length - 1 : 0;
const run = async (steps) => {
  for (const step of steps) {
    if (step.wait) await sleep(step.wait);
    else if (step.waitsFor) for (let i = 0; i < 2000 && !inStore(step.waitsFor); i++) await sleep(10);
    else if (step.ran) for (let i = 0; i < 2000 && ran(step.ran) < step.times; i++) await sleep(10);
    else if (step.drafts) for (let i = 0; i < 2000 && drafts() < step.drafts; i++) await sleep(10);
    else if (step.unread) for (let i = 0; i < 2000 && read.length < step.unread; i++) await sleep(10);
    else if (step.until) for (let i = 0; i < 6000 && !existsSync(dir + "/" + step.until); i++) await sleep(10);
    else if (step.hold) { rests(true); while (!term) await sleep(10); rests(false); }
    else if ("fails" in step) failed = step.fails === true ? "server_error" : step.fails;
    else if (step.works) { if (!last.includes(step.works)) appendFileSync(dir + "/work", "ran\\n"); }
    else if (step.answers) {
      const [, mail, id] = / mail reply (\\S+) --body-file \\S+(?: --message-id (\\S+))?/.exec(last);
      writeFileSync(dir + "/answer.md", step.answers);
      require("node:child_process").spawnSync(process.env.AWEB_STANDING_CLIENT, ["--identity-home", process.env.AWEB_STANDING_IDENTITY_HOME, "mail", "reply", mail, "--body-file", dir + "/answer.md", ...(id ? ["--message-id", id] : [])]);
    }
    // The file that the turn's message names (--body-file), as a command of the agent's would read it.
    else if (step.copies) require("node:fs").copyFileSync(/ --body-file (\\S+)/.exec(last)[1], dir + "/copied");
    else if (step.hook) {
      const settings = JSON.parse(process.argv[process.argv.lastIndexOf("--settings") + 1]);
      const ran = require("node:child_process").spawnSync("/bin/sh", ["-c", settings.hooks[step.hook.hook_event_name][0].hooks[0].command], { encoding: "utf8", input: JSON.stringify(step.hook) });
      appendFileSync(dir + "/hooks.jsonl", JSON.stringify(ran.stdout ? JSON.parse(ran.stdout).hookSpecificOutput : "") + "\\n");
    }
    else if (step.absorb) { if (read.length) await run(take()); }
    else if (step.line) out(step.line);
    else out(step.sub ? { type: "stream_event", parent_tool_use_id: "toolu_1", event: step.sub } : { type: "stream_event", parent_tool_use_id: null, event: step });
  }
};
const turn = (steps, { initAfter = 0, initAfterRead = false, after = [] } = {}) => { chain = chain.then(async () => {
  if (initAfter) await sleep(initAfter);
  while (initAfterRead && !read.length) await sleep(10);
  // A message's own turn; nothing when Claude took it already, in the middle of another.
  if (steps === null && !read.length) return rests(true);
  out({ type: "system", subtype: "init", session_id: "s" });
  if (steps === null) steps = take();
  failed = null;
  await run(steps);
  out(failed !== null ? failure(failed) : { type: "result", subtype: "success", is_error: false });
  await run(after);
  if (!read.length) rests(true);
  if (term || (taken >= turns.length && !read.length)) setTimeout(() => process.exit(0), 50);
}); };
if (existsSync(dir + "/linger-on-term")) process.on("SIGTERM", () => { term = true; });
if (existsSync(dir + "/own.json")) { const own = JSON.parse(readFileSync(dir + "/own.json", "utf8")); turn(own.steps, own); }
else rests(true);
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  appendFileSync(dir + "/claude-turns.jsonl", line + "\\n");
  appendFileSync(dir + "/claude-order.jsonl", JSON.stringify("read") + "\\n");
  linesRead++;
  rests(false);
  read.push(line);
  turn(null);
  // The bridge keeps this stdin open for as long as it runs: with the bridge gone, also this ends.
}).on("close", () => process.exit(0));
`;
