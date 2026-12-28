/**
 * The lines of the coordinators' channel (docs/coordinators.md) that the agent did not read yet, for the top of
 * its turns, and the questions among them, which start a turn (stream-bridge.mjs).
 *
 * The seat's client reads them, `aweb coordinators unread --json`, and keeps how far the agent read. It decides
 * which agent gets lines, which ones, and which questions still wake. The bridge hands the answer's `mark` back
 * (`--given`) when a turn that had the lines ended with a result: only then are they read.
 *
 * A run of the client is a process, so there is one only when it can say something new: the channel's file
 * (`watch`) changed, a mark is to be handed back, or a turn ended while there were lines (the agent can have read
 * them by a command). Else a look costs one `stat`, and an agent that may not post in the channel has none at all.
 *
 * A fault is said, and stops nothing: the turn goes without the lines, and a later one has them.
 */
import { readFileSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";

/** Whether the agent whose home is `cwd` may post in the channel, as its record says it at the start. */
export function mayPost(cwd) {
  try { return JSON.parse(readFileSync(join(cwd, "instance.json"), "utf8"))?.topLevelThreads === true; } catch { return false; }
}

/** The client's answer, or null when it is none. */
function answerOf({ ok, stdout }) {
  if (!ok) return null;
  let value;
  try { value = JSON.parse(stdout); } catch { return null; }
  const { lines, text, older, rest, questions, unreadable, mark, watch } = value ?? {};
  const whole = Array.isArray(lines) && [older, questions, unreadable].every(Number.isInteger) && [text, rest, mark, watch].every((part) => typeof part === "string") && isAbsolute(watch)
    // The mark is an argument of the next run.
    && /^[\w.:-]{0,200}$/.test(mark);
  return whole ? { lines, text: text.trim(), older, rest, questions, unreadable, mark, watch } : null;
}

/** Why a run gave no answer, in the client's own words: with `--json` a refusal is on stdout. */
function whyNot({ ok, stdout, diagnostic }) {
  try { const { message } = JSON.parse(stdout).error; if (typeof message === "string" && message) return message; } catch { /* no refusal */ }
  return ok ? "the client's answer is not one" : diagnostic || "no diagnostic";
}

/** What changes when a line is posted. A file that is not there, or that cannot be read, has a stamp too. */
function stampOf(file) {
  try { const { size, mtimeMs } = statSync(file); return `${size} ${mtimeMs}`; } catch (error) { return error.code ?? "unknown"; }
}

const questionsOf = ({ lines }) => lines.filter((line) => line?.kind === "question").map(({ at, agent, text }) => JSON.stringify([at, agent, text]));

export class CoordinatorLines {
  #run; #say; #now; #retryMs;
  #running = null; #answer = null; #watch = ""; #stamp = null; #stale = true; #mark = ""; #failed = 0; #retryAt = 0; #fault = ""; #woke = new Set();
  /** `run(args)`: a run of the seat's client → `{ ok, stdout, diagnostic }`. One that rejects failed. `retryMs`: the
   *  waits after 1, 2, ... failures. */
  constructor({ on, run, say, now, retryMs }) { this.on = on; this.#run = run; this.#say = say; this.#now = now; this.#retryMs = retryMs; }

  /** Asks the client when it can say something new → a promise of the end of that run, or null for none. */
  read() {
    if (!this.on || this.#running) return this.#running;
    if (this.#now() < this.#retryAt) return null;
    // Before the run: a line that is posted during it changes the file again. The first run names the file.
    const stamp = this.#watch ? stampOf(this.#watch) : null, mark = this.#mark;
    if (!this.#stale && !mark && stamp === this.#stamp) return null;
    this.#stale = false;
    this.#running = this.#run(["coordinators", "unread", "--json", ...(mark ? ["--given", mark] : [])]).catch((error) => ({ ok: false, stdout: "", diagnostic: String(error?.message ?? error) })).then((result) => {
      this.#running = null;
      const answer = answerOf(result);
      if (!answer) return this.#fails(whyNot(result));
      this.#failed = 0;
      this.#fault = "";
      this.#watch = answer.watch;
      this.#stamp = stamp;
      // A turn gave lines while this run went: its answer can have them still, and the next run has the mark.
      const older = this.#mark !== mark;
      if (!older) this.#mark = "";
      this.#answer = older ? null : answer;
    });
    return this.#running;
  }
  #fails(why) {
    this.#stale = true;
    this.#retryAt = this.#now() + this.#retryMs[Math.min(this.#failed++, this.#retryMs.length - 1)];
    // The same fault is said one time, and not at each try.
    if (why !== this.#fault) this.#say(`the coordinators' channel could not be read: ${why.replace(/\s+/g, " ")}; turns go on without its new lines`);
    this.#fault = why;
  }

  /** The lines for the turn that starts now, or null. */
  take() { return this.#answer?.text ? this.#answer : null; }
  /** The turn that had `lines` ended with a result: they are read. When the bridge ends before the client took the
   *  mark, the next start gives them one time more. */
  given(lines) {
    this.#mark = lines.mark;
    this.#answer = null;
    this.read();
  }
  /** A turn of Claude's ended, one of its own too. */
  ended() { if (this.take()) this.#stale = true; }

  /** Whether a question waits that started no turn yet. One question starts one turn at most in a run of the
   *  bridge, also when that turn ended in an error or its mark cannot be handed back: it then stands at the top of
   *  the next turn. */
  asks() { return Boolean(this.take()?.questions) && questionsOf(this.#answer).some((question) => !this.#woke.has(question)); }
  /** The questions that wait have their turn now. */
  woke() { this.#woke = new Set(questionsOf(this.#answer)); }
}
