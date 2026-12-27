/** lib/live-renewal.mjs — new rules for an agent that runs (feature live-rules; docs/upgrading.md "New
 *  rules while an agent runs"): its rule text, its skills and its modules' files are made again in its
 *  home, with no stop and no cut turn, and the notice of what changed waits for its next turn.
 *
 *  The plan and the rendering are the upgrade's own (lib/instance-upgrade.mjs). What differs is the
 *  running program: nothing that it holds from its start moves (its client, its hook lines, its bridge),
 *  no hook is applied, and only the files that changed are replaced (lib/live-swap.mjs). A part that is
 *  old and cannot move is recorded: that agent needs a restart (lib/renewal-record.mjs).
 *
 *  The slow half, the reads and the rendering, holds nothing. The home's claim is taken for the swap,
 *  some milliseconds. There is no undo: the way back is to take the change of the rules back, which is
 *  a change like any other.
 *
 *  It reads the kernel's own files in the home, never the agent's: `scratch` can hold a build cache of many
 *  gigabytes, and the agents after this one wait. So it does not compare the home with its spawn baseline,
 *  and leaves that as it is: a renewed home counts as changed, and its retire keeps a recovery copy. */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, join, sep } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { claimHomeFor, inspectInstanceSession, listInstances, releaseHomeClaim } from "./core.mjs";
import { providerHomeTrust } from "./home-integrity.mjs";
import { hasNotices, RENDERED, renderedBytes, rememberRules, writeNotice } from "./home-notices.mjs";
import { appendEvent } from "./instance-events.mjs";
import { resolveInstance } from "./instance-lifecycle.mjs";
import { derivedMetadata, oldMembers, prepare, sharedReads, unreadSource } from "./instance-upgrade.mjs";
import { finishSwap, LIVE_DIR, stagingName, swapBegun, swapRows } from "./live-swap.mjs";
import { stageMaterialize } from "./materialize.mjs";
import { contentDigest, OATS_ALIAS_SYMLINK } from "./remote.mjs";
import { held, isGone, programReasons, recordFailure, recordRenewal, restartNeeded, UNTOLD } from "./renewal-record.mjs";
import { runFolder } from "./run-folder.mjs";
import { tooLargeToRead } from "./tree-copy.mjs";

/** The codes of a failed row that the next run mends by itself: a repository did not answer; another command
 *  had the agent for all of the wait. */
export const SOURCES_UNREACHABLE = "sources_unreachable", AGENT_BUSY = "busy";

const SKILLS = join(".agents", "skills");
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const oneLine = (error) => String(error?.message ?? error).split("\n")[0].trim();
const isBusy = (error) => error?.code === "E_LIFECYCLE_BUSY" || error?.code === "E_SESSION_START_BUSY" || error?.code === "home-moved";
/** How long a renewal waits for the homes that another command has: a restart takes less. */
const BUSY_MS = 45_000, BUSY_LOOK_MS = 500;
/** How long one agent keeps the ones after it from their rules: more than git's own limit for one answer
 *  (remote.mjs GIT_TIMEOUT_MS), so that a repository that is down is still named. */
const AGENT_MS = 60_000;
/** `act(goOn)` for at most `ms`. After that it is an error of the code "slow", and an `act` that still goes
 *  on ends at its next `goOn()`, with its own cleaning. It ends what waits (git, the network); nothing ends
 *  a read that is under way, which is why a renewal reads only the kernel's own files. */
async function within(ms, act) {
  let timer, over = false;
  const slow = () => Object.assign(new Error(`not done in ${ms / 1000} seconds; the run went on without it`), { code: "slow" });
  const limit = new Promise((_, reject) => { timer = setTimeout(() => { over = true; reject(slow()); }, ms); });
  try { return await Promise.race([act(() => { if (over) throw slow(); }), limit]); }
  finally { clearTimeout(timer); }
}

/** The homes of the deployment whose agent runs → `[{ name, home, meta }]`. */
export function runningHomes(root, io) {
  return listInstances(root, undefined, io, { askProviders: false }).flatMap((agent) => agent.instances)
    .filter((row) => row.running === true && !row.spawnInProgress && !row.retirePending && !row.retire && !row.rollbackIncomplete)
    .map((row) => ({ name: row.instance, home: row.home }));
}

/** Renews running agents → `{ status, code?, agents }`. `name`: one agent; without it, every agent of the
 *  deployment that runs. `status`: "done", "nothing", "failed" (for one agent or more: the others are
 *  done) or "behind" (the agent of `name` is). A row: `{ agent, status, reason?, told?, restart?, respawn? }`
 *  with status "renewed", "current", "failed" or "behind" (a member capability of it stayed old: `reason`
 *  names it, and the rest is done), `told` the count of what the notice names, `restart` what only a restart
 *  brings. `behind`: the count of such rows. They do not fail a run over all agents: only a change of the
 *  workspace mends one, so a timer would fail at each run until then. */
export async function renewRunning(ctx, root, { name = null, home, io, remoteOptions, catalog, runningClient, busyMs = BUSY_MS, agentMs = AGENT_MS } = {}) {
  let homes;
  if (name) {
    const found = resolveInstance(ctx, root, name, { home });
    homes = inspectInstanceSession(found.home, { io }).running === true ? [{ name, home: found.home }] : [];
  } else homes = runningHomes(root, io);
  const nobody = () => ({ status: "nothing", agents: [], reason: name ? `${name} does not run` : "no agent runs" });
  if (!homes.length) return nobody();
  const { dir, remove } = runFolder("renew");
  const opts = { live: true, members: true, io, remoteOptions, catalog, runningClient, shared: sharedReads(dir) };
  let agents = [];
  let unreachable = null;
  // → its row, or null: it was retired since the run began, so it does not run any more.
  const renew = async (one) => {
    const row = await renewed(one);
    if (!isGone(one.home)) return row;
    dropEmpty(one.home);
    return null;
  };
  const renewed = async (one) => {
    if (held(one.home)) return { agent: one.name, status: "failed", code: AGENT_BUSY, reason: "another command restarts it now" };
    try { return await within(agentMs, (goOn) => renewHome(ctx, root, one, opts, goOn)); }
    catch (error) {
      if (isBusy(error)) return { agent: one.name, status: "failed", code: AGENT_BUSY, reason: oneLine(error) };
      const source = unreadSource(error) ?? (error?.code === "slow" && !opts.shared.discovery ? `sources unreachable: no answer in ${agentMs / 1000} seconds` : null);
      // Without the organisation's own file no agent can be read: it is not asked for again for each.
      if (source && !opts.shared.discovery) unreachable = source;
      const row = { agent: one.name, status: "failed", ...(source ? { code: SOURCES_UNREACHABLE } : {}), reason: source ?? oneLine(error) };
      try { recordFailure(one.home, row.reason); } catch { /* the row says it */ }
      return row;
    }
  };
  try {
    for (const one of homes) {
      if (!unreachable) { agents.push(await renew(one)); continue; }
      try { recordFailure(one.home, unreachable); } catch { /* the row says it */ }
      agents.push({ agent: one.name, status: "failed", code: SOURCES_UNREACHABLE, reason: unreachable });
    }
    // Another command had the home (a restart, a stop): again, after all the others, until it is free.
    for (const n of agents.keys()) {
      for (const end = Date.now() + busyMs; agents[n]?.code === AGENT_BUSY && Date.now() < end;) { await sleep(Math.min(BUSY_LOOK_MS, busyMs)); agents[n] = await renew(homes[n]); }
    }
  } finally { remove(); }
  agents = agents.filter(Boolean);
  if (!agents.length) return nobody();
  const failed = agents.filter((row) => row.status === "failed");
  const code = runCode(failed), behind = agents.filter((row) => row.status === "behind").length;
  return {
    status: failed.length ? "failed" : behind && name ? "behind" : behind || agents.some((row) => row.status === "renewed") ? "done" : "nothing",
    ...(code ? { code } : {}),
    ...(behind ? { behind } : {}),
    agents,
  };
}

/** Removes what a renewal made of a home that is gone: its folders, and only empty ones. */
function dropEmpty(home) {
  try { for (const dir of [join(home, LIVE_DIR), join(home, ".oats"), home]) if (existsSync(dir)) rmdirSync(dir); }
  catch { /* it holds something: not a renewal's */ }
}

/** The code of a run with these failed rows, or null: it says "the next run mends it", so it stands only when
 *  that is true of each of them. */
export function runCode(failed) {
  if (!failed.length || !failed.every((row) => row.code)) return null;
  return failed.some((row) => row.code === SOURCES_UNREACHABLE) ? SOURCES_UNREACHABLE : AGENT_BUSY;
}

async function renewHome(ctx, root, { name, home }, opts, goOn) {
  if (providerHomeTrust(home)) return kept(home, name, [], ["its files are the session provider's: no renewal reaches them"]);
  if (existsSync(join(home, LIVE_DIR))) holding(name, home, () => finishSwap(home));
  const plan = await prepare(ctx, root, name, opts, { planOnly: true });
  try {
    goOn();
    const { modules, added, removed, soul, topLevelThreads, threadStays, teamTopLevelThreads } = plan.plan;
    const old = plan.plan.kept.filter((row) => row.needsRestart).flatMap((row) => row.old);
    const respawn = plan.plan.kept.filter((row) => row.needsRespawn).map((row) => row.reason);
    // Never "renewed" or "current" over a rule that stayed old.
    const stayed = oldMembers(plan.plan);
    const said = (row) => {
      if (!stayed) return row;
      recordFailure(home, stayed);
      return { ...row, status: "behind", reason: stayed };
    };
    const moves = modules.length || added.length || removed.length || soul?.moved || topLevelThreads || threadStays || teamTopLevelThreads;
    // Only a Claude Code agent is told of new rules in its next turn: another keeps the ones it knows.
    if (moves && (plan.meta.launch?.harness ?? plan.meta.harness) !== "claude") return said(kept(home, name, [...old, UNTOLD], respawn));
    const recorded = () => {
      recordRenewal(home, { restart: [...new Set([...old, ...programReasons(home)])], respawn });
      return restartNeeded(home)?.reasons ?? [];
    };
    if (!moves) {
      // The notice is made again from the home: a run that died before it wrote one is mended here.
      const notice = hasNotices(home) ? holding(name, home, () => writeNotice(home)) : null;
      const reasons = recorded();
      return said({ agent: name, status: "current", ...(notice ? { told: notice.changes } : {}), ...(reasons.length ? { restart: reasons } : {}), ...(respawn.length ? { respawn } : {}) });
    }
    const staged = await stage(home, plan);
    try {
      goOn();
      return said(holding(name, home, () => {
        rememberRules(home);
        const paths = swapStaged(home, plan, staged);
        const notice = writeNotice(home), reasons = recorded();
        const rendered = paths.some((path) => path === "AGENTS.md" || path.startsWith(SKILLS + sep));
        if (rendered) appendEvent(home, { kind: "modules-upgraded", data: { live: true, modules: [...modules, ...added, ...removed].map(({ capability, from, to }) => ({ capability, from, to })) } });
        return { agent: name, status: rendered ? "renewed" : "current", ...(notice ? { told: notice.changes } : {}), ...(reasons.length ? { restart: reasons } : {}), ...(respawn.length ? { respawn } : {}) };
      }));
    } finally { rmSync(staged.dir, { recursive: true, force: true }); }
  } finally { plan.clean(); }
}
function kept(home, agent, restart, respawn = []) {
  recordRenewal(home, { restart, respawn });
  return { agent, status: "current", restart, ...(respawn.length ? { respawn } : {}) };
}
/** `act` under the home's lifecycle claim: no start, stop, retire or upgrade beside it. */
function holding(name, home, act) {
  const claim = claimHomeFor("upgrade", name, home);
  try { return act(); } finally { releaseHomeClaim(claim); }
}

/** Finishes in the home of a running agent a swap whose process was killed. */
export function mendSwap(name, home) {
  if (!swapBegun(home)) return;
  try { holding(name, home, () => finishSwap(home)); }
  catch (error) { if (!isBusy(error)) throw error; } // it runs now
}

/** The home's new files, whole, beside the old ones → `{ dir, next }`; `next` is its record. */
async function stage(home, plan) {
  const dir = join(home, LIVE_DIR, stagingName(randomBytes(4).toString("hex")));
  mkdirSync(join(home, LIVE_DIR), { recursive: true, mode: 0o700 });
  try {
    const tx = await stageMaterialize(plan.resolution, home, { replace: true, staging: dir, existingModules: plan.existingModules, soulAgentsMd: plan.soulAgentsMd, blocks: plan.blocks, workBriefing: plan.workBriefing, lock: plan.lock });
    const next = derivedMetadata(plan, tx, { modules: plan.plan.modules, removed: plan.plan.removed, receipt: "live" });
    // Nothing of an earlier move is kept to go back to: the home is no longer the one that it left.
    for (const module of Object.values(next.modules)) delete module.previous;
    if (next.workspace?.soul?.previous) { next.workspace = { ...next.workspace, soul: { ...next.workspace.soul } }; delete next.workspace.soul.previous; }
    return { dir, next };
  } catch (error) { rmSync(dir, { recursive: true, force: true }); throw error; }
}

/** Replaces in the home what differs from the staged files, and brings the record up to them → the paths
 *  that it replaced. */
function swapStaged(home, plan, { dir, next }) {
  const record = join(home, "instance.json"), now = JSON.parse(readFileSync(record, "utf8"));
  const merged = { ...now };
  for (const key of new Set([...Object.keys(plan.meta), ...Object.keys(next)])) {
    if (same(plan.meta[key], next[key])) continue;
    if (!same(plan.meta[key], now[key])) throw Object.assign(new Error(`the record of ${plan.plan.instance} changed (${key}) while its new files were made; the next run makes them again`), { code: "home-moved" });
    if (next[key] === undefined) delete merged[key]; else merged[key] = next[key];
  }
  const digest = (path) => (existsSync(path) ? contentDigest(path, { allowSymlinks: OATS_ALIAS_SYMLINK }) : null);
  // The agent can write in the home: what it made there is named, not read, and a part of the kernel's that
  // is large now is not the kernel's any more.
  const isNow = (path, new_) => (existsSync(path) ? new_ !== null && !tooLargeToRead(path) && digest(path) === new_ : new_ === null);
  const rows = [], from = [];
  // A part goes only when the new record does not name it: a staged one that is not there is a fault.
  const tree = (path, staged, named) => {
    const new_ = digest(staged);
    if (named !== (new_ !== null)) throw new Error(`the new files of ${plan.plan.instance} are not whole (${path}): nothing was changed`);
    if (isNow(join(home, path), new_)) return;
    rows.push(new_ === null ? { path, gone: true } : { path });
    from.push(staged);
  };
  for (const id of new Set([...Object.keys(plan.meta.modules), ...Object.keys(next.modules)])) tree(join(".oats", "modules", id), join(dir, "modules", id), id in next.modules);
  const skills = new Set(next.skills.map((skill) => skill.name));
  const there = existsSync(join(home, SKILLS)) ? readdirSync(join(home, SKILLS), { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => entry.name) : [];
  for (const name of new Set([...there, ...skills])) tree(join(SKILLS, name), join(dir, "skills", name), skills.has(name));
  if (existsSync(join(home, ".oats", "previous"))) { rows.push({ path: join(".oats", "previous"), gone: true }); from.push(null); }
  const file = (path, text, mode = statSync(join(home, path)).mode & 0o777) => {
    if (existsSync(join(home, path)) && text === readFileSync(join(home, path), "utf8")) return;
    const staged = join(dir, `${basename(path)}.next`);
    writeFileSync(staged, text);
    chmodSync(staged, mode);
    rows.push({ path, file: true });
    from.push(staged);
  };
  const rules = readFileSync(join(dir, "AGENTS.md"), "utf8");
  file(RENDERED, renderedBytes({ rules, skills: Object.fromEntries([...skills].sort().map((name) => [name, digest(join(dir, "skills", name))])) }), 0o600);
  file("AGENTS.md", rules);
  file("instance.json", `${JSON.stringify(merged, null, 2)}\n`);
  mkdirSync(join(dir, "new"), { mode: 0o700 });
  from.forEach((staged, n) => { if (!rows[n].gone) renameSync(staged, join(dir, "new", String(n))); });
  swapRows(home, dir, rows);
  return rows.map((row) => row.path);
}
