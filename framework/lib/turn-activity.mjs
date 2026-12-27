/** lib/turn-activity.mjs — the turn fact (feature status-activity): whether a running agent works on a
 *  turn now or waits at its prompt. `activity` on `oats status --json` instance rows and on `oats server
 *  roster --json` rows: `"working"` (the harness started a turn that has not ended), `"idle"` (its last
 *  turn ended and no new one started) or `null` (OATS cannot tell). Display only; the boundary behind it also tells an input whether Codex or pi waits for a
 *  message (lib/harness-prompt.mjs).
 *
 *  Two sources, one per backend, and neither can go stale:
 *  - a tmux home: `<home>/.oats/turn.json`, the last turn boundary the harness's own hooks wrote
 *    (oats.core's Claude Code hooks, the @awebai/oats-pi bridge), `{ "event": "turn-start" | "turn-end",
 *    "at": "<ISO>" }`, replaced whole
 *    (a temporary file, then a rename). It is read only for a row whose harness is observed live
 *    (`running: true`) and counts only from the row's `startedAt`: a start begins only after the
 *    previous harness is proven gone, so no earlier session's hook writes after it, and a record from
 *    before it is the last session's. While a start is under way its instant is in its pending
 *    receipt before it is in the row, and the later of the two counts. A Codex home has no hooks
 *    (Codex runs none until a person trusts it): its boundary is the last turn event of its own
 *    rollout, the conversation its resume reads (packages/record codexTurn), under the same rules;
 *    none to read is `null`, never idle.
 *  - a provider home: the provider's own answer at that read (`activity` in its inspect result,
 *    lib/session-providers.mjs judgeInspect). The file is never read there, though the pi bridge
 *    writes it in every home: on a provider home only the provider's answer counts.
 *
 *  The file is in the agent's home, and in full mode its user can write any file there: a record
 *  written by hand gives a wrong label and nothing else. So the read takes a regular file only, under
 *  a real `.oats` directory, without following a link, up to RECORD_MAX bytes, and whatever is not a
 *  record reads `null`, never an error. A leaf: the status read loads it without core.mjs. */
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { readFileHead } from "./bounded-read.mjs";
import { codexTurn } from "../packages/record/lib/last-conversation.mjs";

export const ACTIVITY = Object.freeze({ WORKING: "working", IDLE: "idle" });
const ACTIVITIES = new Set(Object.values(ACTIVITY));
/** The two boundaries a record names. */
export const TURN_EVENT = Object.freeze({ START: "turn-start", END: "turn-end" });
/** The record's place in a home, kernel-owned (under `.oats/`). */
export const TURN_FILE = join(".oats", "turn.json");
/** A record larger than this is not one. */
export const RECORD_MAX = 4096;
/** A start's pending receipt in its home (lib/core.mjs startInstanceSession): written, with the
 *  start's `startedAt`, before the start makes the harness's pane, and kept after the start is
 *  recorded. Read here for that instant alone, up to PENDING_MAX bytes. */
export const START_PENDING_FILE = ".oats-start-pending.json";
const PENDING_MAX = 1024 * 1024;
/** How long a Claude Code turn that started and wrote no end reads `"working"`. Claude Code fires no
 *  hook when a person interrupts a turn (Esc): neither Stop nor, afterwards, its idle notice (probed
 *  at Claude Code 2.1.332), so the turn's start would stand until the next prompt. Past this the row
 *  reads `null`: OATS cannot tell a long turn from an interrupted one. */
export const CLAUDE_OPEN_TURN_MAX_MS = 30 * 60 * 1000;

/** A row's `activity` as a provider or another kernel gave it, by this kernel's own rule → the value
 *  (`"working"`, `"idle"` or `null`), or undefined when it is not one. */
export function readActivity(value) {
  return value === null || ACTIVITIES.has(value) ? value : undefined;
}

/** The instant of the start a home's pending receipt names, in ms, or NaN: no receipt, one that is
 *  not a regular file of at most PENDING_MAX bytes, not a JSON object, or without a `startedAt`
 *  that is an instant. Never throws. */
function pendingStart(home) {
  try {
    const { bytes, size } = readFileHead(join(home, START_PENDING_FILE), PENDING_MAX + 1);
    if (size > PENDING_MAX) return NaN;
    const receipt = JSON.parse(bytes.toString("utf8"));
    return receipt !== null && typeof receipt === "object" && typeof receipt.startedAt === "string" ? Date.parse(receipt.startedAt) : NaN;
  } catch { return NaN; }
}

/** The last turn boundary of the harness that runs in a tmux home since its current start →
 *  `{ event, at }` (`at` in ms) or null; the parameters and the nulls are tmuxActivity's. */
export function turnBoundary(home, { startedAt, harness = null } = {}) {
  // agy reports nothing (no hook is installed in its home): whatever stands in its home (a record
  // written by hand, or by a pi started inside it) says nothing of its turn.
  if (harness === "antigravity") return null;
  // The start that counts: the row's, or the later one a pending receipt names. A start records
  // its `startedAt` in the home's record only once its pane is made and its launch prompt seen,
  // and never when that write fails: meanwhile the new harness already runs, the row still
  // carries the previous start's instant, and the previous session's record would count.
  const recorded = typeof startedAt === "string" ? Date.parse(startedAt) : NaN, pending = pendingStart(home);
  const started = Number.isFinite(recorded) && Number.isFinite(pending) ? Math.max(recorded, pending) : Number.isFinite(recorded) ? recorded : pending;
  if (!Number.isFinite(started)) return null;
  let record;
  // Codex: its own rollout, never the home's turn file (a pi started inside it could write one).
  if (harness === "codex") { try { record = codexTurn(home, started); } catch { return null; } }
  else try {
    // `.oats` itself must be the home's own directory: a link there is never followed.
    if (!lstatSync(join(home, ".oats")).isDirectory()) return null;
    const { bytes, size } = readFileHead(join(home, TURN_FILE), RECORD_MAX + 1);
    if (size > RECORD_MAX) return null;
    record = JSON.parse(bytes.toString("utf8"));
  } catch { return null; }
  if (record === null || typeof record !== "object" || Array.isArray(record)) return null;
  const at = typeof record.at === "string" ? Date.parse(record.at) : NaN;
  if (!Number.isFinite(at) || at < started) return null;
  return Object.values(TURN_EVENT).includes(record.event) ? { event: record.event, at } : null;
}

/** A tmux home's turn fact → `"working"`, `"idle"` or `null`. `startedAt`: the row's (the current
 *  start's instant); `harness`: the home's; `now`: the read's instant, in ms. `null` for: an
 *  Antigravity home, always; a Codex home whose rollout since the start names no turn event (or
 *  cannot be read); no file; a file that is not a regular one of at most RECORD_MAX bytes; bad JSON, a record without a known
 *  `event` or an `at` that is an instant, a row with no `startedAt` and no pending start, a record from before the start that counts, and a
 *  Claude Code turn-start older than CLAUDE_OPEN_TURN_MAX_MS. A record's other keys are not read.
 *  Never throws. */
export function tmuxActivity(home, options) { return lastTurn(home, options)?.activity ?? null; }
/** The same with its time → `{ activity, at }` (`at` in ms), or null when nothing says it. */
export function lastTurn(home, { startedAt, harness = null, now = Date.now() } = {}) {
  const last = turnBoundary(home, { startedAt, harness });
  if (!last) return null;
  if (last.event === TURN_EVENT.END) return { activity: ACTIVITY.IDLE, at: last.at };
  if (harness === "claude" && now - last.at > CLAUDE_OPEN_TURN_MAX_MS) return null;
  return { activity: ACTIVITY.WORKING, at: last.at };
}
