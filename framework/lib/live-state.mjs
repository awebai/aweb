/** lib/live-state.mjs — feature thread-tie: an agent's live state on its status row, `liveState`, as the
 *  machine knows it at the read (lib/instance-listing.mjs), and the home's record of a start that failed.
 *
 *  `liveState` is one of:
 *   - `working`: its session is there and its turn fact says it works (`activity: "working"`);
 *   - `idle`: its session is there, and the turn fact does not say it works (idle, or not known);
 *   - `failed`: its session is not there (or not known), and its last start did not reach a running
 *     session: a start that failed (the record below), a launch sent to a session provider whose outcome
 *     is not recorded while no command is launching it (lib/session-providers.mjs launchSentOf), or a
 *     home quarantined by a spawn or a retire that did not finish (`rollbackIncomplete`), which no start
 *     brings back;
 *   - `stopped`: its session is not there, and nothing failed: stopped, ended, never launched, or a
 *     spawn or a start still on its way;
 *   - `null`: not known: the row cannot tell whether the session is there (`running: null`, an unreadable
 *     record, an unreachable server or provider), and no failure is known. Never read as stopped.
 *  "Its session is there" is `running: true`, or a turn fact on the row (`activity`, which a provider
 *  home carries for a session that is there whatever its `running`: lib/instance-listing.mjs). Display
 *  only: no act reads it.
 *
 *  The record of a failed start is `.oats-start-failed.json` in the home, `{"at": "<ISO>", "code":
 *  "<E_…>"}`, kernel-private: a start under the home's claim writes it when it fails with one of
 *  START_FAILURE_CODES (it tried to launch and no session runs from it), and a start that succeeds removes
 *  it (lib/core.mjs startClaimed), or with a session provider's own refusal of the launch (`E_BACKEND_*`,
 *  isStartFailure). A start refused for what was asked, or beside another command (busy,
 *  already running, retiring, a state it cannot read), leaves it as it is. Never in instance.json: a start
 *  that fails leaves the home's record as it was. Dependency-free: status loads it. */
import { join } from "node:path";
import { readFileHead } from "./bounded-read.mjs";

export const START_FAILED_FILE = ".oats-start-failed.json";
export const LIVE_STATE = Object.freeze({ WORKING: "working", IDLE: "idle", STOPPED: "stopped", FAILED: "failed" });

/** The codes of a start that tried to launch and did not reach a running session. */
export const START_FAILURE_CODES = Object.freeze(new Set([
  "E_SESSION_START_FAILED", // tmux or the session provider did not launch it, or the launch could not be confirmed
  "E_SPAWN_LAUNCH_FAILED",
  "E_LAUNCH_PREPARATION", // a capability's launch hook could not prepare the launch
  "E_LAUNCH_EXECUTABLE", "E_HARNESS_UNAVAILABLE", // the harness to run is not there
  "E_LAUNCH_ENV_MISSING", "E_LAUNCH_ENV_CHANGED", // the launch's environment
  "E_CLAUDE_LOGIN_CREDENTIAL", "E_CLAUDE_CONFIG_REMOVED", // Claude Code's sign-in
  "E_BACKEND_NOT_READY", // the session provider cannot take the launch
]));

/** Whether a start that failed with `code` failed to launch: one of START_FAILURE_CODES, or a session
 *  provider's own refusal of the launch (`E_BACKEND_*`, which the kernel relays as the provider gave it). */
export const isStartFailure = (code) => typeof code === "string" && (START_FAILURE_CODES.has(code) || /^E_BACKEND_[A-Z0-9_]+$/.test(code));

const RECORD_MAX = 4096;
const CODE_RE = /^E_[A-Z0-9_]{1,64}$/;

/** The record of `home`'s failed start → `{ at, code }`, or null when there is none or it is not one.
 *  Never throws. */
export function readStartFailed(home) {
  try {
    const { bytes, size } = readFileHead(join(home, START_FAILED_FILE), RECORD_MAX + 1);
    if (size > RECORD_MAX) return null;
    const v = JSON.parse(bytes.toString("utf8"));
    if (!v || typeof v !== "object" || Array.isArray(v)) return null;
    if (typeof v.at !== "string" || !Number.isFinite(Date.parse(v.at)) || typeof v.code !== "string" || !CODE_RE.test(v.code)) return null;
    return { at: v.at, code: v.code };
  } catch { return null; }
}

/** The record a start that failed with `code` writes, at `at` (an ISO instant). */
export const startFailedRecord = (code, at = new Date().toISOString()) => ({ at, code });

/** A row's live state, from its own facts (`running`, `activity`: present or not) and `failed` (whether
 *  a failure of its last start is known): one of LIVE_STATE's, or null (not known). */
export function liveStateOf(row, { failed = false } = {}) {
  const sessionThere = row.running === true || Object.hasOwn(row, "activity");
  if (sessionThere) return row.activity === LIVE_STATE.WORKING ? LIVE_STATE.WORKING : LIVE_STATE.IDLE;
  if (failed) return LIVE_STATE.FAILED;
  return row.running === false ? LIVE_STATE.STOPPED : null;
}
