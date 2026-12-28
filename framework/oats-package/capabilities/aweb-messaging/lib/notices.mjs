/**
 * What the stream bridge and the kernel say to each other in the agent's home, in `.oats/live/`
 * (feature live-rules; the kernel's half is lib/home-notices.mjs and lib/renewal-record.mjs):
 *
 *   notices/waiting.json  the kernel's notice of what changed in the agent's rules. The bridge puts it
 *                         at the top of the agent's next turn, whatever starts that turn, and starts
 *                         none for it. It renames the file as it goes: `given.json` while the turn
 *                         runs, `known.json` once the turn has a result
 *   runner.json           the bridge's: that it gives notices, whether a turn runs and since when, and
 *                         what a restart would end (background commands and timers of the agent's own),
 *                         and since when the bridge's rules that Claude started with are old.
 *                         It stays when the bridge ends: the next start reads it, and removes it
 *   hold.json             the kernel's word to start no turn until a time: it is about to restart the
 *                         program. A message that comes meanwhile waits in the bridge's store
 *
 * A file that cannot be read or written is said, and never stops the bridge.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const API = 1;

const read = (file) => {
  try {
    const value = JSON.parse(readFileSync(file, "utf8"));
    return value?.api === API ? value : null;
  } catch { return null; }
};
const write = (file, value) => {
  writeFileSync(`${file}.tmp`, `${JSON.stringify({ api: API, ...value })}\n`, { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
};

/** A notice and what was given before it: each text on its own, so that a turn's own can be told apart. */
const partsOf = ({ parts, id, text }) => parts ?? [{ id, text }];
const joined = (notice, parts) => ({ ...notice, parts, text: parts.map((part) => part.text).join("\n\n") });

/** The notices of one home. */
export class RuleNotices {
  constructor(home, say) {
    const dir = join(home, ".oats", "live", "notices");
    this.file = (name) => join(dir, `${name}.json`);
    this.say = say;
  }
  /** The notice for the turn that starts now, or null: its `text` is for the agent (the bridge's rulesNotice). One that an
   *  earlier turn had, and that did not end well, comes again, before the newer one. */
  take() {
    try {
      const left = read(this.file("given"));
      if (existsSync(this.file("waiting"))) {
        renameSync(this.file("waiting"), this.file(left ? "next" : "given"));
        if (left) {
          const next = read(this.file("next"));
          if (next) write(this.file("given"), joined(next, [...partsOf(left), ...partsOf(next)]));
          rmSync(this.file("next"), { force: true });
        }
      }
      const notice = read(this.file("given"));
      return typeof notice?.text === "string" ? notice : null;
    } catch (error) { this.say(`the notice of the changed rules could not be read: ${error.message}`); return null; }
  }
  /** The turn that had `notice` ended: with a result, the agent was told that one. A newer one, which a turn after it
   *  has (Claude took this turn late), is not told by it: it stays, and only the texts of this turn go from it. */
  given(notice, ok) {
    const now = read(this.file("given"));
    if (!now && read(this.file("known"))?.id === notice.id) return; // the turn before this one had the same notice
    if (!ok) return this.say("the notice of the changed rules ended in an error: the next turn has it again");
    try {
      if (!now || now.id === notice.id) return renameSync(this.file("given"), this.file("known"));
      const parts = partsOf(now);
      write(this.file("known"), notice);
      write(this.file("given"), joined(now, parts.slice(parts.findIndex((part) => part.id === notice.id) + 1)));
    } catch (error) { this.say(`the notice of the changed rules could not be marked as given: ${error.message}`); }
  }
}

/** The lines typed while the kernel holds the next turn, `.aweb-stream/typed.json`: the restart ends the
 *  program that has them, and the next one gives them. A line goes from it when its turn starts. */
export class HeldLines {
  constructor(home, say) { this.dir = join(home, ".aweb-stream"); this.file = join(this.dir, "typed.json"); this.say = say; this.kept = this.load(); }
  load() {
    const { lines } = read(this.file) ?? {};
    return Array.isArray(lines) ? lines.filter((line) => typeof line === "string" && line) : [];
  }
  keep(lines) {
    if (JSON.stringify(lines) === JSON.stringify(this.kept)) return;
    try {
      if (lines.length) { mkdirSync(this.dir, { recursive: true, mode: 0o700 }); write(this.file, { lines }); }
      else rmSync(this.file, { force: true });
      this.kept = lines;
    } catch (error) { this.say(`the typed lines that wait could not be written in the home (${error.message}): a restart loses them`); }
  }
}

/** Tools of Claude Code whose timer lives in the program and ends with it. */
const TIMER = "CronCreate", TIMER_GONE = "CronDelete", WAKE = "ScheduleWakeup";
const TIMER_TOOLS = new Set([TIMER, TIMER_GONE, WAKE]);
const WAKE_MAX_S = 3_600, WAKE_LATE_S = 60;

/** What the bridge says of the program that it runs. */
export class RunnerRecord {
  constructor(home, say, now = Date.now) {
    this.dir = join(home, ".oats", "live");
    this.on = existsSync(join(home, ".oats"));
    this.say = say;
    this.now = now;
    this.startedAt = now();
    this.value = { notices: true, turn: { running: false, since: this.time() }, waits: { background: 0, timers: 0, wakeAt: null } };
    this.calls = new Map();
    this.lists = false;
    this.save();
  }
  time(at = this.now()) { return new Date(at).toISOString(); }
  /** An old word is worse than none: it can say that a working agent is quiet. So when a write fails the
   *  file goes, or is emptied where it cannot go, and the next change writes it again. */
  save() {
    if (!this.on) return;
    const file = join(this.dir, "runner.json");
    try { mkdirSync(this.dir, { recursive: true, mode: 0o700 }); write(file, this.value); this.failed = false; }
    catch (error) {
      if (!this.failed) this.say(`what this program does could not be written in the home: ${error.message}`);
      this.failed = true;
      try { rmSync(file, { force: true }); } catch { try { truncateSync(file); } catch { /* nothing can be written here, and so no hold: nobody stops this program for a restart */ } }
    }
  }

  /** A turn starts now, unless the kernel holds it → how long it holds it (ms), 0 when the turn may
   *  start. The turn is written before the hold is read, and the kernel does the two the other way
   *  round, so one of them always sees the other. */
  begin() {
    const { turn } = this.value;
    this.turn(true);
    const held = read(join(this.dir, "hold.json"));
    const until = Date.parse(held?.until) - this.now();
    // (One from before this program is the hold that its own start ends.)
    if (!(until > 0) || !(Date.parse(held.at) >= this.startedAt)) return 0;
    this.value.turn = turn;
    this.save();
    return until;
  }
  turn(running) {
    if (this.value.turn.running === running) return;
    this.value.turn = { running, since: this.time() };
    this.save();
  }

  /** Whether the rules that Claude got at its start are not the bridge's rules now. */
  oldRules(old) {
    if (old === Boolean(this.value.oldRules)) return;
    if (old) this.value.oldRules = this.time(); else delete this.value.oldRules;
    this.save();
  }

  /** One line of Claude's: what the agent started that a restart would end. */
  line(message) {
    const { waits } = this.value, before = JSON.stringify(waits);
    if (message.type === "system" && message.subtype === "background_tasks_changed" && Array.isArray(message.tasks)) { this.lists = true; waits.background = message.tasks.length; }
    // A Claude that starts a task and never lists its tasks: nobody knows what still runs.
    else if (message.type === "system" && message.subtype === "task_started" && !this.lists) waits.background = null;
    else for (const part of Array.isArray(message.message?.content) ? message.message.content : []) {
      if (part.type === "tool_use" && TIMER_TOOLS.has(part.name)) this.calls.set(part.id, part);
      const call = part.type === "tool_result" ? this.calls.get(part.tool_use_id) : null;
      if (!call) continue;
      this.calls.delete(part.tool_use_id);
      if (part.is_error) continue;
      if (call.name === TIMER) waits.timers++;
      else if (call.name === TIMER_GONE) waits.timers = Math.max(0, waits.timers - 1);
      else waits.wakeAt = call.input?.stop ? null : this.time(this.now() + (Math.min(Number(call.input?.delaySeconds) || WAKE_MAX_S, WAKE_MAX_S) + WAKE_LATE_S) * 1000);
    }
    if (JSON.stringify(waits) !== before) this.save();
  }
}
