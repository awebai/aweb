/** lib/renewal-record.mjs — what a home says of its renewals (feature live-rules), beside its notices in
 *  `.oats/live/`. A leaf: the renewal, the quiet restart, a start and the status row read and write it.
 *
 *    renewal.json  the kernel's: when the home was last checked, what a restart must still bring (since
 *                  when, and which parts), and why the last renewal did not reach it
 *    runner.json   written by what runs the agent (the stream bridge): that it gives notices, whether a
 *                  turn runs and since when, what the agent waits for (timers, background commands), and
 *                  since when its own rules, which only a start gives, are old (`oldRules`).
 *                  A start removes it, so it is always of the program that runs now
 *    hold.json     the kernel's word to that runner to start no turn until a time, just before a stop. The
 *                  start with the conversation marks it (`started`), and it goes when, past its time, the
 *                  program is found to run. So one that is past its time in a home where nothing runs
 *                  says that a restart died before its start, or its new program after it */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { noticeOf } from "./home-notices.mjs";
import { LIVE_DIR } from "./live-swap.mjs";
import { writeFileAtomic } from "./write-file-atomic.mjs";

const API = 1;
/** An agent is quiet when it did nothing for this long and waits for nothing of its own. */
export const QUIET_MS = 60 * 60_000;
/** After this long an agent that never is quiet is renewed too, between two turns. */
export const OVERDUE_MS = 24 * 60 * 60_000;
/** How long a runner starts no turn for a restart; a restart that takes longer cuts nothing that a
 *  stop would not cut. */
export const HOLD_MS = 2 * 60_000;
/** The reasons that are the program's alone, so a restart brings them with no file that moves: it started
 *  before its bridge could give notices; or it is one that gives none (Claude on its own screen, another
 *  harness), and its rules changed since it started. */
export const OLD_BRIDGE = "old bridge";
export const UNTOLD = "its program is told of no new rules";
/** The bridge's rules changed since the program started (its own word, runner.json `oldRules`). */
export const OLD_RULES = "old bridge rules";
/** Another client than the installed one. Its bytes hold the commit of the build, so each build gives this
 *  reason, also one that changed nothing for an agent. */
export const OLD_CLIENT = "old client";
/** For that reason alone an agent is restarted one time in this long: a day of many builds is one restart. */
export const CLIENT_MS = 24 * 60 * 60_000;
export const ofProgram = (reasons) => [OLD_BRIDGE, UNTOLD, OLD_RULES].some((reason) => reasons.includes(reason));

/** Whether the agent of the home was retired, which can be in the middle of a run: a write would make the home
 *  again, as an agent that nobody started and whose name is taken. */
export const isGone = (home) => !existsSync(join(home, "instance.json"));

const read = (home, name) => {
  try {
    const value = JSON.parse(readFileSync(join(home, LIVE_DIR, name), "utf8"));
    return value?.api === API ? value : null;
  } catch { return null; }
};
const write = (home, name, value) => {
  if (isGone(home)) return;
  mkdirSync(join(home, LIVE_DIR), { recursive: true, mode: 0o700 });
  writeFileAtomic(join(home, LIVE_DIR, name), `${JSON.stringify({ api: API, ...value }, null, 2)}\n`, { mode: 0o600 });
};

export const readRenewal = (home) => read(home, "renewal.json");
export const readRunner = (home) => { const r = read(home, "runner.json"); return r?.notices === true ? r : null; };

const restartOf = (old, reasons, at) => (reasons.length ? { since: old?.restart?.since ?? at, reasons } : null);
/** What the program itself is old in, for a renewal → its reasons. `mute`: a start did not bring a runner
 *  that gives notices, so no further one will: such a program is restarted only for rules it was not told. */
export function programReasons(home) {
  if (readRunner(home)) return [];
  if (!readRenewal(home)?.mute) return [OLD_BRIDGE];
  return noticeOf(home) ? [UNTOLD] : [];
}
/** What only a restart of the home's program brings → `{ since, reasons }` or null: what the last renewal
 *  recorded, and what the program says of itself now. No record keeps that word: it can end with no restart. */
export function restartNeeded(home) {
  const recorded = readRenewal(home)?.restart ?? null, since = readRunner(home)?.oldRules;
  if (!since) return recorded;
  return { since: recorded?.since < since ? recorded.since : since, reasons: [...(recorded?.reasons ?? []), OLD_RULES] };
}
/** Records one renewal: `restart`, what only a restart brings; `respawn`, what only a new agent gets. */
export function recordRenewal(home, { restart = [], respawn = [], at = new Date().toISOString() }) {
  const old = readRenewal(home);
  const next = { at, restart: restartOf(old, restart, at), ...(respawn.length ? { respawn } : {}), ...(old?.mute && !readRunner(home) ? { mute: true } : {}) };
  write(home, "renewal.json", next);
  return next;
}
/** Records that a renewal did not reach the home; the next one that does removes it. */
export function recordFailure(home, reason, at = new Date().toISOString()) {
  write(home, "renewal.json", { ...readRenewal(home), failed: { at, reason } });
}
/** An upgrade of the stopped home brought its files up: what is left for a start is the program itself, and
 *  what of its rules stayed old (`stayed`, or null). */
export function recordUpgraded(home, stayed = null) {
  const old = readRenewal(home);
  if (old) recordRenewal(home, { restart: (old.restart?.reasons ?? []).filter((reason) => ofProgram([reason])), respawn: old.respawn });
  if (stayed) recordFailure(home, stayed);
}
/** A start of the home's program → `{ runner, mute }`: what the last one said of itself (runner.json), or
 *  null; and whether the program is one that gives no notices, as its last start showed. */
export function recordStart(home) {
  const runner = readRunner(home), old = readRenewal(home), reasons = old?.restart?.reasons ?? [];
  rmSync(join(home, LIVE_DIR, "runner.json"), { force: true });
  const mute = !runner && Boolean(old?.mute);
  if (ofProgram(reasons) || old?.mute) {
    const { mute: _, ...rest } = old;
    write(home, "renewal.json", { ...rest, restart: restartOf(old, reasons.filter((reason) => !ofProgram([reason])), old.at), ...(runner ? {} : { mute: true }) });
  }
  return { runner, mute };
}

/** Holds the runner's next turn back → false when another restart holds it: one restart at a time. */
export function hold(home, now = Date.now()) {
  if (held(home, now)) return false;
  release(home);
  mkdirSync(join(home, LIVE_DIR), { recursive: true, mode: 0o700 });
  const value = { api: API, at: new Date(now).toISOString(), until: new Date(now + HOLD_MS).toISOString() };
  try { writeFileSync(join(home, LIVE_DIR, "hold.json"), `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: "wx" }); }
  catch (error) { if (error.code === "EEXIST") return false; throw error; }
  return true;
}
/** Holds the runner's next turn for the whole time again: a restart that waits for the end of a turn. */
export function holdOn(home, now = Date.now()) {
  const value = read(home, "hold.json");
  if (value) write(home, "hold.json", { ...value, until: new Date(now + HOLD_MS).toISOString() });
}
/** `details.action` of a start that is refused because a quiet restart holds the home (core.mjs startClaimed). */
export const QUIET_RESTART = "quiet-restart";
/** Whether a restart holds the home now, and did not start its program yet. */
export function held(home, now = Date.now()) {
  const value = read(home, "hold.json");
  return Date.parse(value?.until) > now && !value.started;
}
/** The restart started the program: from now a stop is somebody's, and a program that is gone died. */
export function markStarted(home, at) {
  const value = read(home, "hold.json");
  if (value) write(home, "hold.json", { ...value, started: at });
}
export function release(home) { rmSync(join(home, LIVE_DIR, "hold.json"), { force: true }); }
/** Whether a hold is past its time: its restart died, its new program died, or it never came. */
export function holdOver(home, now = Date.now()) {
  const held = read(home, "hold.json");
  return held !== null && !(Date.parse(held.until) > now);
}
/** Somebody stopped the home: a restart that never came, or that ended, starts it no more. The restart's
 *  own stop comes inside its time and before its start, and leaves the hold. */
export function dropHold(home) { if (!held(home)) release(home); }

/** The status row's `rules` of an agent that runs:
 *    state    "current", "waiting" (it is told at its next turn), "restart" (a part of it is old until
 *             its program starts again), "behind" (the last renewal did not reach it) or "unchecked" (no
 *             renewal read its rules yet, and its program is one that cannot say that its own are old)
 *    notice   whether a notice waits for its next turn
 *    restart  `{ since, reasons }` or null
 *    reason   for "behind"
 *    checked  when a renewal last read its rules, or null */
export function rulesRow(home) {
  const renewal = readRenewal(home), notice = noticeOf(home) !== null;
  const restart = restartNeeded(home);
  const behind = renewal?.failed?.reason ?? renewal?.respawn?.join("; ");
  return {
    state: behind ? "behind" : restart ? "restart" : notice ? "waiting" : renewal || readRunner(home) ? "current" : "unchecked",
    notice, restart, ...(behind ? { reason: behind } : {}), checked: renewal?.at ?? null,
  };
}
/** The row in one line, for the text of `oats status`. */
export function rulesLine({ state, notice, restart, reason }) {
  if (state === "behind") return `not renewed: ${reason}`;
  if (state === "unchecked") return "not checked yet";
  if (state !== "restart") return notice ? "told at its next turn" : "current";
  const told = restart.reasons.includes(OLD_BRIDGE) ? "told after it" : "told at its next turn";
  return `needs a restart (${restart.reasons.join(", ")})${notice ? `; new rules ${told}` : ""}`;
}
