// Claude's `PostToolUse` hook behind the stream bridge: it tells the agent, in its running turn,
// that a message waits for that turn's end (docs/aweb-messaging.md, "The stream form", the limit
// "A mail does not interrupt a turn"). The bridge gives a message to Claude only between turns,
// and a turn can last hours; without this an agent that asked a question and worked on did not
// know that the answer was in (weasley-record-store, 20 December 2026: 54 minutes).
//
//   node bin/mail-waits.mjs <home>/.aweb-stream/waiting
//
// The bridge starts Claude with this hook (`--settings`), and names its own waiting store
// (lib/stream-bridge.mjs, WaitingStore). For each record in state `waiting` that it has not told
// yet, the hook adds one line to Claude's context: the sender's address as the record's metadata
// gives it (only in aweb's address form), the message ID and the send time. Never the subject and
// never the text: both are the sender's words, and a hook's context reads to Claude as an
// instruction. The message itself comes as its turn, with its trust data, when the running turn
// ends.
//
// Only the agent's own turn is told: Claude runs the hook for a subagent's tool calls too (its input
// then has `agent_id`), and a subagent can neither end the turn nor take the message, so such a call
// tells nothing and the record waits for the agent's next own call. The hook reads its input only
// for that.
//
// Each record is told one time: the names of the records that it handled are kept in
// `.aweb-stream/told` (mode 0600, in the store's folder of mode 0700). Claude can run the hook for
// several tool calls at once, so one run at a time holds `.aweb-stream/told.lock`; a run that finds
// it tells nothing, and the next call tells. A record that is `given`, or that cannot be read as a
// record, is never told. The hook never fails a tool call: any error ends it with exit 0 and no
// output.
//
// Its time is bounded by WORK_LIMIT_MS from the start of main(): Claude's input must be in by then
// (it is read without blocking, so the limit holds while Claude keeps the input open), and the
// records are read only until then. What it read by then is told, and kept in `told`; the rest
// waits for the next call. A record is read whole, so one read can pass the limit by its own time
// (a record is at most RECORD_MAX_BYTES). bin/mail-waits.mjs ends the process at TIME_LIMIT_MS as a
// backstop; it can fire only while the input is read, before the lock is taken. Claude ends the
// hook at the 2 s that the bridge gives it: then `told` is not written, and the lock is taken over
// after LOCK_STALE_MS.
import { closeSync, lstatSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { basename, dirname, isAbsolute, join } from "node:path";

/** A record's file name in the store: `<time, 16 digits>-<n, 6 digits>.json`. */
const RECORD_NAME = /^\d{16}-\d{6}\.json$/;
/** A record holds the message's text; a larger one is not read here (it still comes as its turn). */
export const RECORD_MAX_BYTES = 1 << 20;
/** The lines of one context; the rest are counted ("and N more"). */
export const LINES_MAX = 5;
/** The records read in one call, so that a call stays short. The rest wait for the next call. */
const READ_MAX = 200;
/** The time of one run, from the start of main(): Claude's input must be in by then, and no record is
 *  read after it. */
export const WORK_LIMIT_MS = 1000;
/** The process's backstop (bin/mail-waits.mjs), inside the 2 s that the bridge gives the hook. */
export const TIME_LIMIT_MS = 1500;
/** Claude's input after a tool call holds the call's result; a larger input tells nothing. */
export const INPUT_MAX_BYTES = 16 << 20;
/** Claude ends a hook after 2 s, so a lock that is older was left by a run that Claude ended: it is
 *  taken over. */
export const LOCK_STALE_MS = 5_000;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
// A sender in aweb's address form, as aweb's channel itself shows a sender that it cannot verify
// (packages/channel-core message_presentation.ts, claimedSenderIdentifier): an alias,
// `<domain>/<alias>` (`reyero.io/luna-threads-rethink`), or a did:aw or did:key. Never spaces or
// other words of the sender; an alias can still be words with dashes, as in the channel's own tag.
const ALIAS = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const DID = /^(?:did:aw:[1-9A-HJ-NP-Za-km-z]{1,28}|did:key:z[1-9A-HJ-NP-Za-km-z]{1,47})$/;

/** The sender as the line shows it, or null when `from` is not in aweb's address form. */
export function senderAddress(from) {
  if (typeof from !== "string") return null;
  if (ALIAS.test(from) || DID.test(from)) return from;
  const [domain, alias, extra] = from.split("/");
  return extra === undefined && alias !== undefined && ALIAS.test(alias) && DOMAIN.test(domain) && !isIP(domain) ? from : null;
}
const KINDS = { mail: "Mail", chat: "A chat message" };

/** The line that tells one waiting record, or null for a record that is not told. */
export function waitingLine(record) {
  if (!record || typeof record !== "object" || record.state !== "waiting") return null;
  const awakening = record.awakening;
  const what = KINDS[awakening?.kind];
  const meta = awakening?.meta;
  if (!what || !meta || typeof meta !== "object") return null;
  const from = senderAddress(meta.from) ?? "a sender whose name cannot be shown";
  const id = typeof meta.message_id === "string" && UUID.test(meta.message_id) ? `, message ${meta.message_id}` : "";
  const sent = [meta.sent_at, record.since].find((at) => typeof at === "string" && TIME.test(at));
  return `${what} waits behind this turn: from ${from}${id}${sent ? `, sent ${sent}` : ""}.`;
}

/** The context for the lines, or "" for none. */
export function waitingContext(lines) {
  if (!lines.length) return "";
  const shown = lines.slice(0, LINES_MAX);
  if (lines.length > LINES_MAX) shown.push(`And ${lines.length - LINES_MAX} more.`);
  shown.push(`${lines.length === 1 ? "It comes" : "They come"} when this turn ends. End the turn when you wait for it.`);
  return shown.join("\n");
}

/** Whether `path` is a folder of this user that nobody else may write or read (mode 0700). */
function privateFolder(path) {
  const stat = lstatSync(path);
  return stat.isDirectory() && (stat.mode & 0o077) === 0 && (typeof process.getuid !== "function" || stat.uid === process.getuid());
}

/** Takes the lock `file`: true, or false when another run holds it. */
function takeLock(file, now = Date.now()) {
  for (let tries = 0; tries < 2; tries += 1) {
    try {
      closeSync(openSync(file, "wx", 0o600));
      return true;
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
      const stat = lstatSync(file);
      if (!stat.isFile() || now - stat.mtimeMs < LOCK_STALE_MS) return false;
      rmSync(file, { force: true });
    }
  }
  return false;
}

/**
 * Tells the records of the store `dir` that wait and were not told: the context to add, or "".
 * Records the names that it handled in `told`, beside the store. It reads no record at or after
 * `deadline` (a time of `now`): the records that it did not read wait for the next call.
 */
export function tellWaiting(dir, { deadline = Infinity, now = Date.now } = {}) {
  if (typeof dir !== "string" || !isAbsolute(dir) || basename(dir) !== "waiting" || basename(dirname(dir)) !== ".aweb-stream") return "";
  const stream = dirname(dir);
  if (!privateFolder(stream) || !privateFolder(dir)) return "";
  const lock = join(stream, "told.lock");
  if (!takeLock(lock)) return "";
  try {
    return tellUnlocked(dir, join(stream, "told"), () => now() >= deadline);
  } finally {
    rmSync(lock, { force: true });
  }
}

function tellUnlocked(dir, toldFile, late) {
  let told = [];
  try { told = readFileSync(toldFile, "utf8").split("\n").filter((name) => RECORD_NAME.test(name)); } catch { /* none yet */ }
  const names = readdirSync(dir).filter((name) => RECORD_NAME.test(name)).sort();
  const present = new Set(names);
  const handled = new Set(told.filter((name) => present.has(name)));
  const lines = [];
  let read = 0;
  for (const name of names) {
    if (handled.has(name)) continue;
    if (++read > READ_MAX || late()) break;
    const file = join(dir, name);
    try {
      const stat = lstatSync(file);
      if (!stat.isFile() || stat.size > RECORD_MAX_BYTES) { handled.add(name); continue; }
      const line = waitingLine(JSON.parse(readFileSync(file, "utf8")));
      if (line) lines.push(line);
    } catch { /* not a record: never told */ }
    handled.add(name);
  }
  const keep = names.filter((name) => handled.has(name));
  if (keep.length !== told.length || keep.some((name, i) => name !== told[i])) {
    const tmp = `${toldFile}.${process.pid}.tmp`;
    try {
      writeFileSync(tmp, keep.length ? `${keep.join("\n")}\n` : "", { mode: 0o600 });
      renameSync(tmp, toldFile);
    } catch (error) {
      rmSync(tmp, { force: true });
      // Told lines that cannot be kept would be told again at each call: tell nothing.
      throw error;
    }
  }
  return waitingContext(lines);
}

/** Whether Claude's hook input `text` is of a tool call of the agent's own turn: a JSON object
 *  with no `agent_id` (a subagent's call has one). */
export function ownTurn(text) {
  const input = JSON.parse(text);
  return Boolean(input) && typeof input === "object" && !Array.isArray(input) && input.agent_id === undefined;
}

/**
 * Claude's hook input from `stream`, read without blocking: its text, or "" when it is not whole by
 * `deadline` (a time of Date.now) or is larger than INPUT_MAX_BYTES. The stream is closed after.
 */
export function readInput(deadline, stream = process.stdin) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0, done = false;
    const finish = (text) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      stream.destroy?.();
      resolve(text);
    };
    const timer = setTimeout(() => finish(""), Math.max(0, deadline - Date.now()));
    stream.on("data", (chunk) => {
      size += chunk.length;
      if (size > INPUT_MAX_BYTES) finish("");
      else chunks.push(chunk);
    });
    stream.on("end", () => finish(Buffer.concat(chunks).toString("utf8")));
    stream.on("error", () => finish(""));
  });
}

/** The hook's run: its output on stdout, and always exit 0. */
export async function main(argv = process.argv.slice(2), out = process.stdout, input = readInput, now = Date.now) {
  try {
    const deadline = now() + WORK_LIMIT_MS;
    if (!ownTurn(await input(deadline))) return;
    const context = tellWaiting(argv[0], { deadline, now });
    if (context) out.write(`${JSON.stringify({ hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: context } })}\n`);
  } catch { /* the hook never fails a tool call */ }
}

