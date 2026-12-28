/** lib/quiet-restart.mjs — which running agents need their program started again, and whether now is the
 *  moment (feature live-rules; docs/upgrading.md "The quiet restart"). It decides, and holds the agent's
 *  next turn back for the caller (`aweb refresh --when-quiet`), which stops, upgrades and starts it.
 *
 *  An agent is due when it needs a restart and
 *   - is quiet: no turn for an hour, and no timer and no background command of its own, which a restart
 *     would end. What runs the agent says so (runner.json); for a program that says nothing, nobody knows
 *     whether it waits for something, and it does not count as quiet;
 *   - or has needed the restart for a day, and is between two turns;
 *   - or was stopped for its restart and does not run: that restart was killed, or its new program died
 *     (hold.json).
 *  When only its client is old, and for less than 24 hours, an agent whose program started in the last 24 hours
 *  is not due: each merge of aweb makes a build, each build is another client, and most of them bring a running
 *  agent nothing. (A plain start brings no newer client, so the age of the need counts too.)
 *  An agent whose conversation cannot be loaded is never due: a restart would begin an empty one. */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inspectInstanceSession, listInstances, resumeConversation } from "./core.mjs";
import { resolveInstance } from "./instance-lifecycle.mjs";
import { mendSwap, runningHomes } from "./live-renewal.mjs";
import { CLIENT_MS, held, hold, holdOver, ofProgram, OLD_CLIENT, OVERDUE_MS, QUIET_MS, readRenewal, readRunner, release, restartNeeded } from "./renewal-record.mjs";
import { ACTIVITY, lastTurn } from "./turn-activity.mjs";

const time = (iso) => { const at = Date.parse(iso ?? ""); return Number.isFinite(at) ? at : null; };
const startOf = (meta) => meta.restarts?.at(-1)?.startedAt ?? meta.createdAt;

/** What the agent does now → `{ turn: true | false | null, since, waits: true | false | null }`: null is
 *  not known. `since`: when its last turn ended, or its program started. */
export function doing(home, meta, now) {
  const runner = readRunner(home);
  if (runner) {
    const { background = null, timers = null, wakeAt = null } = runner.waits ?? {};
    const waits = background === null || timers === null ? null : background > 0 || timers > 0 || (time(wakeAt) ?? 0) > now;
    return { turn: runner.turn?.running ?? null, since: time(runner.turn?.since), waits };
  }
  const last = lastTurn(home, { startedAt: startOf(meta), harness: meta.harness, now });
  return { turn: last === null ? null : last.activity === ACTIVITY.WORKING, since: last?.at ?? null, waits: null };
}

/** Whether `home`'s agent is due now → `{ agent, needs, due, why?, reason?, failed?, turn? }`. `why`: "quiet"
 *  or "overdue", or "unfinished" with `stopped: true`. `reason`: why it is not due. `failed`: it is due and cannot be restarted. `turn`: whether
 *  the agent must get a turn at the restart, because it may wait for something that the restart ends.
 *  `program`: the program itself is old, so a restart helps also when no file of its home moves. */
export function restRow({ name, home }, now = Date.now()) {
  const restart = restartNeeded(home);
  if (!restart) return { agent: name, needs: false, due: false, reason: "needs no restart" };
  const meta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  const row = { agent: name, needs: true, since: restart.since, reasons: restart.reasons, program: ofProgram(restart.reasons), due: false };
  const inTheDay = (at, unread) => now - (time(at) ?? unread) < CLIENT_MS;
  if (restart.reasons.every((reason) => reason === OLD_CLIENT) && inTheDay(startOf(meta), 0) && inTheDay(restart.since, now)) return { ...row, reason: "only its client is old, and it was started in the last 24 hours" };
  const { turn, since, waits } = doing(home, meta, now);
  if (turn === null) return { ...row, reason: "it is not known whether a turn of it runs" };
  if (turn) return { ...row, reason: "a turn of it runs" };
  const quiet = since !== null && now - since >= QUIET_MS && waits === false;
  const overdue = now - (time(restart.since) ?? now) >= OVERDUE_MS;
  if (!quiet && !overdue) return { ...row, reason: waits === null ? "it is not known whether it waits for a timer or a command" : waits ? "it waits for a timer or a command of its own" : "it did something in the last hour" };
  const { sessionId, reason } = resumeConversation(home, meta);
  if (!sessionId) return { ...row, failed: true, reason: `its conversation cannot be loaded (${reason}): it is left as it is` };
  return { ...row, due: true, why: quiet ? "quiet" : "overdue", turn: waits !== false };
}

/** The row of a home where nothing runs because its restart was killed after the stop, or its new program
 *  died: only the start is left of it. */
function unfinishedRow({ name, home }, now = Date.now()) {
  const meta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8")), restart = restartNeeded(home);
  const row = { agent: name, needs: true, stopped: true, since: restart?.since ?? null, reasons: restart?.reasons ?? [], due: false };
  const { sessionId, reason } = resumeConversation(home, meta);
  if (!sessionId) return { ...row, failed: true, reason: `it was stopped for a restart that did not end, and its conversation cannot be loaded (${reason}): start it by hand` };
  return { ...row, due: true, why: "unfinished", turn: doing(home, meta, now).waits !== false };
}

/** The rows of one agent, or of every one of the deployment, that runs or was stopped for a restart that
 *  did not end. */
export function restRows(ctx, root, { name = null, home, io } = {}) {
  // A home that cannot be read, or whose swap cannot be finished, is that agent's row and nobody else's.
  const row = (one, running) => {
    try { return rowsOf(one, running); }
    catch (error) { return [{ agent: one.name, needs: true, due: false, failed: true, reasons: readRenewal(one.home)?.restart?.reasons ?? [], reason: String(error?.message ?? error).split("\n")[0] }]; }
  };
  const rowsOf = (one, running) => {
    if (!running) return holdOver(one.home) ? [unfinishedRow(one)] : [];
    // A hold that its restart left behind holds nothing: gone, a later stop is only a stop.
    if (holdOver(one.home)) release(one.home);
    mendSwap(one.name, one.home);
    return [restRow(one)];
  };
  if (name) {
    const found = resolveInstance(ctx, root, name, { home });
    const { running } = inspectInstanceSession(found.home, { io });
    return running === null ? [] : row({ name, home: found.home }, running);
  }
  const stopped = listInstances(root, undefined, io, { askProviders: false }).flatMap((agent) => agent.instances)
    .filter((one) => one.running === false && !one.retirePending && !one.retire).map((one) => ({ name: one.instance, home: one.home }));
  return [...runningHomes(root, io).flatMap((one) => row(one, true)), ...stopped.flatMap((one) => row(one, false))];
}

/** Holds the agent's next turn back when it is due → its row. The runner writes that a turn runs before
 *  it reads the hold, and this writes the hold before it reads the turn: one of the two sees the other. */
export function holdForRestart(ctx, root, name, { home, io } = {}) {
  const [row] = restRows(ctx, root, { name, home, io }), at = resolveInstance(ctx, root, name, { home }).home;
  const other = { agent: name, needs: true, due: false, reason: "another command restarts it now" };
  if (!row) return held(at) ? other : { agent: name, needs: false, due: false, reason: "does not run" };
  if (!row.due || row.stopped) return row;
  if (!hold(at)) return other;
  const again = restRow({ name, home: at });
  if (!again.due) release(at);
  return again;
}
export function releaseHold(ctx, root, name, { home } = {}) {
  release(resolveInstance(ctx, root, name, { home }).home);
  return { agent: name, released: true };
}
