/** The automations an organisation's aweb-org.yaml declares (product spec section 12), as the schedules and
 *  triggers lib/automations.mjs places and the host tick runs (aweb-adyk.24). Two facts decide them, and the
 *  working file decides neither:
 *  - WHAT RUNS is the file the organisation applied: the blob `<definition_commit>:./aweb-org.yaml`, the
 *    commit the signed organisation record names, read as the permanent run reads it
 *    (lib/permanent-agent-definition.mjs verifyPermanentAgentDefinition). Its checks were made at review and
 *    apply (section 14), so no host-side owner or trust check is added.
 *  - WHERE is the machine's own file, aweb-local.yaml (Appendix D), never in Git: `machine: <team>/<machine>`
 *    says which declared machine this is. A host with no such file runs none of them.
 *  This version runs an automation of a soul, on a schedule (the machine's own time zone) or on a pull request
 *  event of the team's repositories (or, with none, the organisation's own). lib/org-definition.mjs refuses
 *  the others. */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decodeUtf8, lineAt } from "./canonical-json.mjs";
import { parseConfigData } from "./config-data.mjs";
import { ORG_FILE } from "./deployment-path.mjs";
import { gitRead } from "./instance-git.mjs";
import { parseOrgDefinition } from "./org-definition.mjs";
import { GIT_FETCH_TIMEOUT_MS, parseRepoRef as parseRef, runGit, scrubGitLine } from "./remote.mjs";

/** The machine's own file, beside the organisation's (Appendix D). */
export const MACHINE_FILE = "aweb-local.yaml";
/** The origin kind of an organisation's automation (lib/automations.mjs placementOf). */
export const ORGANISATION = "organisation";
const MACHINE_KEYS = ["organization", "machine"];
const MACHINE_RE = /^([a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?)\/([a-z0-9][a-z0-9_-]{0,127})$/;
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const problem = (code, message) => ({ problem: { code, message } });

/** This directory's repository, as its origin remote is configured (before any url.insteadOf rewrite, which
 *  says how to reach it, not which it is): `{ key, ref }` | null. */
export function originOf(dir, { parseRepoRef }) {
  const url = gitRead(dir, ["config", "--get", "remote.origin.url"]);
  if (!url.ok) return null;
  try { const { key } = parseRepoRef(url.out.trim()); return { key, ref: `git:${key}` }; } catch { return null; }
}

/** Which declared machine this host is, from `<dir>/aweb-local.yaml`, read for its two keys and nothing else.
 *  `origin` is the organisation directory's repository (originOf): the file's `organization:` must name it.
 *  → `{ machine: "<team>/<machine>" }` | `{ machine: null, reason }`, the reason in words for a person. */
export function machineOf(dir, { origin, parseRepoRef }) {
  const path = join(dir, MACHINE_FILE);
  let bytes;
  try { bytes = readFileSync(path); }
  catch (e) {
    if (e?.code === "ENOENT") return { machine: null, reason: `this machine has no ${MACHINE_FILE} beside ${ORG_FILE}, so it runs none of the organisation's automations; to run them here, write machine: <team>/<machine> in it` };
    return { machine: null, reason: `${path} cannot be read (${e?.code || e?.message})` };
  }
  let doc;
  try { doc = parseConfigData(bytes, { origin: { kind: "machine", path } }).value; }
  catch (e) { return { machine: null, reason: `${path} is not YAML: ${e.message}` }; }
  if (!isMap(doc)) return { machine: null, reason: `${path} is a mapping with organization: and machine:` };
  const other = Object.keys(doc).filter((k) => !MACHINE_KEYS.includes(k));
  if (other.length) return { machine: null, reason: `${path} has ${other.join(", ")}, which this version of aweb does not read; it reads only organization: and machine:` };
  if (typeof doc.machine !== "string" || !MACHINE_RE.test(doc.machine)) return { machine: null, reason: `${path}: machine: names this machine as <team>/<machine>, a machine the organisation's file declares` };
  let named = null;
  try { named = typeof doc.organization === "string" ? parseRepoRef(doc.organization.includes(":") ? doc.organization : `git:${doc.organization}`).key : null; } catch { named = null; }
  if (!named) return { machine: null, reason: `${path}: organization: names the repository that holds ${ORG_FILE}, such as github.com/acme/org` };
  if (!origin || named !== origin.key) return { machine: null, reason: `${path} names organization ${named}, but this directory's origin is ${origin?.key ?? "not a repository"}` };
  return { machine: doc.machine };
}

/** The definition the organisation applied, read in its directory `dir`: the signed record's commit
 *  (`applied(dir)`, lib/seat-settings.mjs appliedRecord), then aweb-org.yaml as the Git blob at that commit,
 *  fetched from origin once when it is not here. Never the working file, and never an answer kept from an
 *  earlier read. → `{ organization, commit, definition }` | `{ problem: { code, message } }` */
export async function appliedDefinition(dir, { applied, fetchOrigin }) {
  const answer = applied(dir);
  if (!answer || answer.why) return problem("E_ORG_APPLIED_UNAVAILABLE", `the organisation's applied record could not be read, so none of its automations run: ${answer?.why ?? "no answer"}`);
  const commit = answer.definition_commit;
  if (typeof commit !== "string" || !COMMIT.test(commit) || typeof answer.organization !== "string") return problem("E_ORG_APPLIED_UNAVAILABLE", "the organisation's applied record names no full commit id, so none of its automations run");
  const isCommit = () => { const r = gitRead(dir, ["--no-replace-objects", "cat-file", "-t", `${commit}^{commit}`]); return r.ok && r.out.trim() === "commit"; };
  if (!isCommit()) {
    const fetched = await fetchOrigin(dir);
    if (!isCommit()) return problem("E_ORG_APPLIED_UNAVAILABLE", `the organisation was applied from commit ${commit}, which is not in this repository even after fetching origin${fetched?.error ? ` (the fetch failed: ${fetched.error})` : ""}: it was most likely applied from a commit that was never pushed; push it, and nothing runs until it is here`);
  }
  const blob = gitRead(dir, ["--no-replace-objects", "cat-file", "blob", `${commit}:./${ORG_FILE}`], { encoding: "latin1" });
  if (!blob.ok) return problem("E_ORG_APPLIED_UNAVAILABLE", `commit ${commit}, which the organisation was applied from, has no ${ORG_FILE}`);
  const read = parseOrgDefinition(Buffer.from(blob.out, "latin1"));
  if (!read.valid) return problem("E_ORG_APPLIED_UNAVAILABLE", `the ${ORG_FILE} applied at ${commit} is not valid here: ${read.problems.map((p) => `${p.pointer || "/"}: ${p.message}`).join("; ")}`);
  // An edited organization: in the working file finds another organisation's record; its commit must still
  // say it is that organisation's, and it must be the one this directory serves.
  if (read.definition.organization !== answer.organization) return problem("E_ORG_APPLIED_UNAVAILABLE", `the record read is ${answer.organization}'s, but the ${ORG_FILE} at its commit ${commit} is ${read.definition.organization}'s, so none of its automations run`);
  return { organization: answer.organization, commit, definition: read.definition };
}

/** The task of one run. The file names a soul, which knows its work; the task says only who started it. A
 *  trigger's names the pull request by its repository, number and link, never its title or body. */
const scheduleTask = (org, team, a) => `Automation ${a.id} of team ${team} (${org}) started you on its schedule (${a.schedule}). Do the work your soul is for.`;
const triggerTask = (org, team, a) => `Automation ${a.id} of team ${team} (${org}) started you for pull request {repo}#{number} ({url}), on ${a.on}. Do the work your soul is for.`;

/** The name of the trigger that watches one repository: the automation's, then 8 hex of SHA-256 over the
 *  repository's canonical key (parseRepoRef's: `github.com/acme/web` however it is spelled). It does not
 *  depend on what else the team lists, so a trigger keeps its name, and its run state (keyed by it), when
 *  repositories are added or removed, and two repositories with the same last name are two triggers. */
export const repositoryTriggerName = (automation, key) => `${automation}-${createHash("sha256").update(String(key), "utf8").digest("hex").slice(0, 8)}`;

/** The entries (lib/automations.mjs's shape, before each kind expands them) of an applied definition.
 *  `origin` is the organisation's own repository (originOf), which a trigger of a team with no
 *  repositories watches; `tz` the machine's zone; `taken` the ids the members' own automations already
 *  have, per kind (both are named `<scope>/<id>`): an entry with one of them is not listed.
 *  → `{ byKind: { schedule, trigger }, problems }` */
export function orgAutomationEntries({ organization, commit, definition }, { origin, tz, taken = { schedule: new Set(), trigger: new Set() }, parseRepoRef }) {
  const byKind = { schedule: [], trigger: [] }, problems = [];
  const add = (entry) => {
    if (taken[entry.kind]?.has(entry.id)) {
      problems.push({ code: "E_AUTOMATION_DUPLICATE", kind: entry.kind, repoKey: origin?.key ?? null, path: `${ORG_FILE}#${entry.origin.pointer}`, message: `${entry.kind} ${entry.id} is also a member repository's; the organisation's is not listed — rename the automation or the member` });
      return;
    }
    byKind[entry.kind].push(entry);
  };
  for (const team of definition.teams) {
    for (const a of team.automations) {
      if (a.soul === null) continue; // refused by the definition's reader; nothing else is run
      const base = { member: team.name, description: null, owner: a.owner, runsOn: `${team.name}/${a.runs}`, enabled: true,
        origin: { kind: ORGANISATION, repoKey: origin?.key ?? null, path: ORG_FILE, commit, team: team.name, pointer: `/teams/${team.name}/automations/${a.id}` } };
      if (a.schedule !== null) {
        add({ ...base, kind: "schedule", id: `${team.name}/${a.id}`, name: a.id,
          source: { definition: { kind: "spawn", cron: a.schedule, tz, agent: a.soul, task: scheduleTask(organization, team.name, a) } } });
        continue;
      }
      const watched = team.repositories.length ? team.repositories : origin ? [origin.ref] : [];
      if (!watched.length) problems.push({ code: "E_AUTOMATION_SCHEMA", kind: "trigger", repoKey: null, path: `${ORG_FILE}#${base.origin.pointer}`, message: `trigger ${team.name}/${a.id}: team ${team.name} lists no repositories and this directory has no origin, so there is nothing to watch` });
      const seen = new Set(); // two spellings of one repository are one trigger
      for (const ref of watched) {
        let key = null;
        try { ({ key } = parseRepoRef(ref)); } catch { key = null; }
        const repo = key ?? String(ref);
        if (seen.has(repo)) continue;
        seen.add(repo);
        const name = repositoryTriggerName(a.id, repo);
        add({ ...base, kind: "trigger", id: `${team.name}/${name}`, name,
          source: { definition: { on: { source: "github.pull_request", repo, events: [a.on.slice("pull_request.".length)] },
            spawn: { soul: a.soul, task: triggerTask(organization, team.name, a) } } } });
      }
    }
  }
  return { byKind, problems };
}

/** A trigger's name, and the names of the agents it starts, do not depend on which repository it watches
 *  (repositoryTriggerName): a team with no repositories watches the organisation's own, which the file does not
 *  name, so its triggers are checked with this one. */
const CHECKED_REPOSITORY = "github.com/organisation/repository";
/** How long an automation on pull requests may be named: a trigger's name has at most 40 characters and its
 *  agents' default purpose, `<trigger>-<number>`, at most 40 with a five-digit number (lib/triggers.mjs
 *  validateTrigger); its name adds 9 (`-<8 hex>`) to the automation's and the purpose 6 more. */
const TRIGGERED_NAME_MAX = 40 - 9 - 6;

/**
 * What `aweb org check` says of `bytes`, an aweb-org.yaml (the launcher's private `org-definition` command): the
 * file's own reading (parseOrgDefinition), and then each automation it would run, expanded by the kind that runs
 * it (`kinds`: lib/schedule.mjs scheduleKind, lib/triggers.mjs triggerKind) as discovery expands it, so a
 * declaration the scheduler would refuse is refused at its place, before it is applied, and not left to fail on
 * the machine. → parseOrgDefinition's answer.
 */
export async function checkOrgDefinition(bytes, { kinds }) {
  const read = parseOrgDefinition(bytes);
  if (!read.valid) return read;
  const { definition } = read;
  const found = orgAutomationEntries({ organization: definition.organization, commit: "0".repeat(40), definition },
    { origin: { key: CHECKED_REPOSITORY, ref: `git:${CHECKED_REPOSITORY}` }, tz: "UTC", parseRepoRef: parseRef });
  const origins = parseConfigData(bytes, { format: "yaml" }).origins, source = decodeUtf8(bytes);
  const problems = [], refused = new Set();
  for (const kind of kinds) {
    for (const entry of found.byKind[kind.kind] || []) {
      const { pointer, team } = entry.origin;
      if (refused.has(pointer)) continue;
      try { await kind.expand(entry); } catch (error) {
        if (!error.code) throw error;
        refused.add(pointer);
        const id = pointer.slice(pointer.lastIndexOf("/") + 1), span = origins[pointer]?.span;
        const named = kind.kind === "schedule" && error.field === "id" && /runs would be named (\S+) \((\d+) characters\); instance names are at most (\d+)/.exec(error.message);
        const message = kind.kind === "trigger" && id.length > TRIGGERED_NAME_MAX
          ? `automation ${id} of team ${team} has a name of ${id.length} characters; an automation on pull requests may have at most ${TRIGGERED_NAME_MAX}, because aweb adds 9 to name the trigger of each repository it watches, and 6 more to name the agents it starts. Use a shorter name.`
          : named
            ? `automation ${id} of team ${team} would name its agents ${named[1]}, ${named[2]} characters, and an agent's name has at most ${named[3]}. Use a shorter name.`
            : `automation ${id} of team ${team} cannot run as declared: ${error.message}`;
        problems.push({ pointer, line: span ? lineAt(source, span.start) : null, message });
      }
    }
  }
  return problems.length ? { valid: false, problems } : read;
}

/** This machine's time zone, as the scheduler takes it (an IANA name). */
export const machineZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone;

/** `git fetch origin`, with the remote's configured refspec and nothing else: no merge, checkout, reset or
 *  force. It can add objects, never change the commit the record names. → `{}` | `{ error }` */
async function fetchOrigin(dir) {
  try { await runGit(["-C", dir, "fetch", "--quiet", "origin"], { timeout: GIT_FETCH_TIMEOUT_MS }); return {}; }
  catch (e) { return { error: scrubGitLine(String(e?.stderr ?? e?.message ?? "").trim().split("\n").pop() || "git fetch failed") }; }
}

/** The organisation's automations in its directory `dir`, expanded by each kind (`kinds`: lib/automations.mjs
 *  descriptors), for the snapshot: what discoverAutomations answers for the members.
 *  `io.applied` and `io.fetchOrigin` are the seams of the two reads that leave this process.
 *  → `{ byKind: { schedule, trigger }, problems, organisation: { commit } | null }` */
export async function discoverOrgAutomations(dir, { kinds, taken, io = {} }) {
  const applied = io.applied ?? (await import("./seat-settings.mjs")).appliedRecord;
  const origin = originOf(dir, { parseRepoRef: parseRef });
  const read = await appliedDefinition(dir, { applied, fetchOrigin: io.fetchOrigin ?? fetchOrigin });
  if (read.problem) return { byKind: { schedule: [], trigger: [] }, problems: [{ ...read.problem, repoKey: origin?.key ?? null, path: ORG_FILE }], organisation: null };
  const found = orgAutomationEntries(read, { origin, tz: io.tz ?? machineZone(), taken, parseRepoRef: parseRef });
  for (const list of Object.values(found.byKind)) for (const a of list) {
    const desc = kinds.find((k) => k.kind === a.kind);
    try { a.definition = await desc.expand(a); }
    catch (e) {
      a.definition = null;
      a.invalid = { code: e.code || "E_AUTOMATION_SCHEMA", message: e.message, ...(e.field ? { field: e.field } : e.details?.field ? { field: e.details.field } : {}) };
      found.problems.push({ code: a.invalid.code, kind: a.kind, repoKey: origin?.key ?? null, path: `${ORG_FILE}#${a.origin.pointer}`, message: `${a.kind} ${a.id}: ${e.message}` });
    }
  }
  return { ...found, organisation: { commit: read.commit } };
}
