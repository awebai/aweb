/**
 * lib/org-runs.mjs — the automations of the organisation's applied file that this machine runs, and their runs,
 * in the words of docs/automation-runs.md, for the native client's report to the team's service. The launcher's
 * private `org-runs` command prints it as one JSON line. It reads files of this deployment only: the automations
 * snapshot and the two run states.
 *
 *   { automations: [{ organization, team, name, commit, when, soul, soul_description, harness, owner }],
 *     runs: [{ organization, team, automation, id, started_at, cause, agent | grant | failure, over }] }
 *
 * `team` is the file's name of it. `over` says that nothing goes on in the run any more. No text of a failure and
 * no path is in it. A run that names no agent and is no failed start is left out: one recorded before runs kept
 * their agent (`who`, lib/schedule.mjs whoRuns), and one whose start is not settled yet.
 */
import { createHash } from "node:crypto";
import { automationSoul } from "./org-automations.mjs";
import { PR_EVENTS, readTriggerState } from "./triggers.mjs";
import { claimRefused, readState, runIdOf, scheduleStateKey, scopeAutomations } from "./schedule.mjs";
import { ORGANISATION } from "./org-machine.mjs";

/** Why a start failed, by the framework's code alone. */
const FAILURES = {
  E_LAUNCH_EXECUTABLE: "harness_missing", E_HARNESS_UNAVAILABLE: "harness_missing",
  E_REMOTE_UNREADABLE: "repository_unreachable",
  E_TEAM_MEMBERSHIP: "not_admitted",
  E_AUTOMATION_OWNER: "wrong_owner",
  E_SPAWN_UNCONFIRMED: "unconfirmed",
};
const failureOf = (code) => (Object.hasOwn(FAILURES, code) ? FAILURES[code] : "other");

/** One line of at most 200 characters, as the service takes it; null when there is nothing in it. */
const line = (text) => (typeof text === "string" ? [...text.replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ").trim()].slice(0, 200).join("") || null : null);

const runId = (...of) => createHash("sha256").update(of.join("|")).digest("hex").slice(0, 24);

/** The runs of the schedule `id`, as its job's state `js` holds them. Two schedules that start in one minute have
 *  the same runIdOf there, so the report's ID has the schedule in it. */
function scheduleRuns(id, js, always) {
  const rows = new Map((js?.recentRuns ?? []).filter((r) => typeof r?.runId === "string").map((r) => [r.runId, r]));
  // A run that goes on is in the history once it is settled.
  const last = runIdOf(js?.lastRun);
  if (last) rows.set(last, js.lastRun);
  return [...rows].map(([key, r]) => {
    const run = { id: runId(id, key), started_at: r.startedAt ?? r.scheduledFor, cause: always ? { kind: "always" } : { kind: "schedule", at: r.scheduledFor ?? r.startedAt } };
    if (r.who) return { ...run, ...r.who, harness: r.harness, over: !!(r.stoppedAt || r.endedAt || ["stopped", "ended"].includes(r.outcome)) };
    const failed = r.outcome === "launch-failed" || (r.outcome === "skipped" && r.errorCode && !claimRefused({ code: r.errorCode }));
    return failed ? { ...run, failure: failureOf(r.errorCode), over: true } : null;
  }).filter(Boolean);
}

/** The runs of one trigger, which watches one repository: each event that it fired for, and each start that failed. */
function triggerRuns(ts, on) {
  const run = (key, at, attempt, { event, number }) => ({
    id: runId(key, at, attempt), started_at: at,
    cause: { kind: "trigger", event: PR_EVENTS.includes(event) ? event : "other", subject: Number.isSafeInteger(number) ? `#${number}` : null,
      url: Number.isSafeInteger(number) && /^[^/\s]+\/[^/\s]+\/[^/\s]+$/.test(on.repo) ? `https://${on.repo}/pull/${number}` : null },
  });
  return [
    ...Object.entries(ts?.fired ?? {}).filter(([, f]) => f?.who).map(([key, f]) => ({ ...run(key, f.at, "", f), ...f.who, harness: f.harness, over: !!f.stoppedAt })),
    ...(ts?.failures ?? []).map((f) => ({ ...run(f.key, f.at, f.attempt, f), failure: failureOf(f.code), over: true })),
  ];
}

const newestFirst = (a, b) => Date.parse(b.started_at) - Date.parse(a.started_at) || a.id.localeCompare(b.id);

/** `ctx` is the deployment's automations (lib/automation-scope.mjs), read here unless it is given. */
export function orgRuns(ws, { ctx = scopeAutomations(ws) } = {}) {
  const jobs = readState(ws).jobs, fired = readTriggerState(ws).triggers;
  const automations = new Map(), runs = [];
  for (const entry of [...ctx.schedules, ...ctx.triggers]) {
    if (entry.origin?.kind !== ORGANISATION || !entry.placement.runsHere) continue;
    const { organization, team, commit, pointer } = entry.origin, def = entry.definition;
    // A trigger's own name has its repository in it: one automation is as many triggers as it watches repositories.
    const of = { organization, team, name: pointer.split("/").pop() };
    const found = entry.kind === "trigger" ? triggerRuns(fired[entry.id], def.on) : scheduleRuns(entry.id, jobs[scheduleStateKey(entry.id)], def.alwaysOn === true);
    const known = automations.get(pointer);
    if (known) known.when.repositories.push(line(def.on.repo));
    else automations.set(pointer, {
      ...of, commit, owner: entry.owner,
      when: entry.kind === "trigger" ? { kind: "trigger", event: def.on.events[0], repositories: [line(def.on.repo)] }
        : def.alwaysOn === true ? { kind: "always" } : { kind: "schedule", cron: def.cron, tz: def.tz },
      soul: automationSoul(def), soul_description: line(entry.soulDescription), harness: null,
    });
    for (const run of found) runs.push({ pointer, organization, team, automation: of.name, ...run });
  }
  runs.sort(newestFirst);
  for (const [pointer, one] of automations) {
    one.harness = runs.find((r) => r.pointer === pointer && r.harness)?.harness ?? null;
    if (one.when.kind === "trigger") one.when.repositories = one.when.repositories.sort().slice(0, 50);
  }
  return { automations: [...automations.values()], runs: runs.map(({ pointer: _p, harness: _h, ...run }) => run) };
}
