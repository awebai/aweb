/** lib/agent-restart.mjs — one agent's program started again, with its conversation (feature agent-restart;
 *  docs/execution-targets.md "Restart with the conversation"): `oats restart <instance>`.
 *
 *  The rule: the conversation goes on, or nothing is stopped. So the conversation is looked up before
 *  anything else, and once more under the lock that the stop and the start share (core.mjs
 *  restartInstanceSession with `continue`). There is no fall back to an empty conversation: `empty` is
 *  the caller's own choice of one, with the same wait and the same lock, and it looks up nothing.
 *
 *  A turn that runs is waited for, two minutes at most: the home's hold (renewal-record.mjs) keeps the
 *  agent's next turn back meanwhile, and keeps any other restart away until this one has its answer.
 *  `now` cuts the turn.
 *
 *  A stop wins over a restart that is at work: an agent that ran, and does not run any more when it is
 *  its turn to be stopped, is not started again (errors.mjs endedMeanwhile). */
import { basename } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { continuedConversation, identifiedHomeRecord, inspectInstanceSession, restartInstanceSession, startInstanceSession } from "./core.mjs";
import { endedMeanwhile, lifecycleBusy, oatsError } from "./errors.mjs";
import { clientCommand } from "./framework-pair.mjs";
import { doing } from "./quiet-restart.mjs";
import { hold, holdOn, HOLD_MS, release } from "./renewal-record.mjs";
import { instanceSessionTarget, providerHomeOf } from "./session-inspect.mjs";

/** How long a restart waits for the end of the agent's turn. */
export const TURN_WAIT_MS = HOLD_MS;
/** How long the new program must live before the restart is a restart. */
const SETTLE_MS = 5_000;
const LOOK_MS = 500;

/** Whether the program of the home runs → true, false, or null: that cannot be told. `failed`: the look itself
 *  failed. (A session provider can say of a session that is there that it does not know.) */
const look = (home, io) => { try { return { runs: inspectInstanceSession(home, { io }).running }; } catch { return { runs: null, failed: true }; } };

/** Waits until no turn of the agent runs → how long, in ms. The hold is written before the turn is read, and
 *  the program that runs the agent does the two the other way round, so no turn starts unseen. An agent that
 *  `ran` and whose program ended meanwhile has no turn to wait for: that is the end of the restart. */
async function turnEnded(home, meta, { ran, waitMs, say, again, io }) {
  const begun = Date.now();
  for (let said = false; ; said = true) {
    holdOn(home);
    const { turn } = doing(home, meta, Date.now());
    const waitedMs = Date.now() - begun;
    if (ran && look(home, io).runs === false) throw endedMeanwhile(meta.instance);
    if (turn === false) return waitedMs;
    const now = `\`${again} --now\` cuts it`;
    if (turn === null) throw Object.assign(oatsError("E_TURN_RUNNING", `whether a turn of ${meta.instance} runs cannot be told; nothing was stopped. If one runs, ${now}`), { details: { turn: "unknown", waitedMs } });
    if (waitedMs >= waitMs) throw Object.assign(oatsError("E_TURN_RUNNING", `a turn of ${meta.instance} still runs after ${Math.round(waitedMs / 1000)} s; nothing was stopped. ${now}`), { details: { turn: "running", waitedMs } });
    if (!said) say?.(`a turn of ${meta.instance} runs: the restart waits for its end, ${Math.round(waitMs / 1000)} s at most`);
    await sleep(LOOK_MS);
  }
}

/** Restarts the agent of `home` with its conversation, or with an empty one (`empty`) → the start's answer,
 *  and `restart`:
 *    wasRunning  whether its program ran before (a stopped agent is started)
 *    waitedMs    how long the end of its turn was waited for
 *    cut         whether a turn was cut: true, false, or null when that cannot be told (`now` alone)
 *  Every refusal says in `details.running` whether the agent runs after it: true, false or null. Until the
 *  old program was asked to end, a refusal leaves the agent as it was. */
export async function restartAgent(home, { now = false, empty = false, waitMs = TURN_WAIT_MS, settleMs = SETTLE_MS, say, io, ...start } = {}) {
  let holds = false;
  try {
    const { meta, path } = identifiedHomeRecord(home, "nothing was stopped or started");
    if (!meta) throw oatsError("E_UNIDENTIFIED_INSTANCE_HOME", `${path} is not there, so ${basename(home)} cannot be told; nothing was stopped or started`);
    const again = `${clientCommand()} restart ${meta.instance}${empty ? " --empty" : ""}`;
    const how = { ...start, io, holdsHome: true, ...(empty ? {} : { continue: true }) };
    if (!empty) {
      // (A session provider continues no conversation: the restart says so, before anything is waited for.)
      if (providerHomeOf(instanceSessionTarget(home))) return restartInstanceSession(home, how);
      continuedConversation(home, meta, "nothing was stopped or started");
    }
    const running = look(home, io).runs, ran = running === true;
    if (!hold(home)) throw lifecycleBusy("running", `another restart of ${meta.instance} is at work; nothing was stopped or started`, "wait for it to finish, two minutes at most", { instance: basename(home), home });
    holds = true;
    const before = running === false ? { turn: false } : now ? doing(home, meta, Date.now()) : null;
    const waitedMs = before ? 0 : await turnEnded(home, meta, { ran, waitMs, say, again, io });
    const cut = before ? before.turn : false;
    // It gets a turn when it may have something to take up again: what this restart ended, or what ended before
    // it, in an agent that did not run. (An empty conversation begins with its task, always.)
    if (!empty && ran && cut === false && doing(home, meta, Date.now()).waits === false) how.noTurn = true;
    // (The state is read again under the claim: a stop, or a start, that came since then wins.)
    const started = running === false ? startInstanceSession(home, how) : restartInstanceSession(home, { ...how, mustRun: ran });
    await sleep(settleMs);
    const after = look(home, io);
    if (after.failed) throw oatsError("E_SESSION_UNKNOWN", `${meta.instance} was started again, and whether its program runs cannot be told: \`${clientCommand()} status\` shows it`);
    if (after.runs === false) throw oatsError("E_SESSION_START_FAILED", `${meta.instance} was started again, and its program does not run${empty ? "" : "; its conversation is kept"}: \`${again}\` tries again`);
    return { ...started, restart: { wasRunning: running !== false, waitedMs, cut } };
  } catch (error) {
    if (error && typeof error === "object") error.details = { ...error.details, running: look(home, io).runs };
    throw error;
  } finally { if (holds) release(home); }
}
