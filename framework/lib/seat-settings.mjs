/** What a start in an organisation's directory tells aweb.messaging (its host settings), from the
 *  person's selected id, their membership of the team and this machine: the who and where of the
 *  start's three checks (product spec section 14). The what, that the team offers the soul, is the
 *  resolution's (lib/teams.mjs). Every answer is the pair's own aweb client's. */
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";
import { MESSAGING } from "./organisation.mjs";
import { PKG_ROOT } from "./version.mjs";

const fail = (code, message) => Object.assign(new Error(message), { code });
const CLIENT_TIMEOUT_MS = 60_000;
// The client selects its home only from its arguments, never from these.
const SELECTORS = ["AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME"];
const digest = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

/** The client's one JSON answer, or why it gave none and that answer's code. */
function ask(client, argv, input, cwd = undefined) {
  const env = { ...process.env };
  for (const k of SELECTORS) delete env[k];
  const stdio = [input === undefined ? "ignore" : "pipe", "pipe", "pipe"];
  const r = spawnSync(client, argv, { env, encoding: "utf8", timeout: CLIENT_TIMEOUT_MS, input, stdio, cwd });
  let json = null;
  try { json = JSON.parse(r.stdout); } catch { json = null; }
  if (r.status === 0 && json) return { json };
  return { code: json?.error?.code, why: json?.error?.message || r.error?.message || String(r.stderr || "").trim() || `aweb answered ${r.status ?? r.signal}` };
}

const nativeClient = () => realpathSync(join(PKG_ROOT, "..", "aweb"));

/** The running pair's own aweb client, as a start records it in aweb.messaging's host settings:
 *  `{ client_path, client_sha256 }`, or `{ missing }` (why there is none) when the pair has no
 *  client it can read. A `--members` upgrade moves an agent's client to it (lib/instance-upgrade.mjs). */
export function runningClient() {
  try {
    const path = nativeClient();
    return { client_path: path, client_sha256: digest(path) };
  } catch (e) {
    return { missing: `${join(PKG_ROOT, "..", "aweb")}: ${e.code || e.message}` };
  }
}
const stateDir = () => join(realpathSync(homedir()), ".config", "aw");

const PERMANENT_BINDING_FIELDS = ["organization", "team_id", "name", "soul", "owner_did_aw",
  "address", "did_aw", "definition_commit", "registry_url", "service_url"];

/** Prepare against the native executable in the verified release layout. A verified
 *  relocated launcher does not identify the executable at its new location. → `{ binding, client }`,
 *  `{ why }` with the client's refusal, or null. */
export function preparePermanentAgent(declaration) {
  if (process.env.AWEB_WAKE_FRAMEWORK_BIN) return null;
  const path = nativeClient();
  const sha256 = digest(path);
  const request = {
    organization: declaration.organization,
    team_id: declaration.teamID,
    name: declaration.name,
    soul: declaration.soul,
    owner_did_aw: declaration.owner,
  };
  const { json, why } = ask(path, ["id", "permanent-run", "prepare", "--request-json", "-", "--json"],
    JSON.stringify(request) + "\n");
  if (why) return { why };
  const binding = json?.binding;
  if (!binding || Object.keys(json).length !== 1 || Object.keys(binding).length !== PERMANENT_BINDING_FIELDS.length ||
      !PERMANENT_BINDING_FIELDS.every((key) => Object.hasOwn(binding, key) && typeof binding[key] === "string" && binding[key] !== "") ||
      digest(path) !== sha256) return null;
  return { binding, client: { path, sha256 } };
}

/** End the grant of the permanent agent whose working home `home` was stopped: a stopped agent holds none. The
 *  grant's own key asks, so nobody has to be signed in. → what the person is told when it still stands, or null. */
export function endPermanentRun(home) {
  let meta; try { meta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8")); } catch { return null; }
  const run = meta?.capabilityMeta?.[MESSAGING];
  // (A home from before 0.1.11 has no hook that makes a new grant at its start: its retire ends the one it has.)
  if (!isFrameworkPair() || run?.kind !== "permanent-run" || run.v !== 2) return null;
  // Off the wake service first, which would hold on to the grant that ends.
  ask(nativeClient(), ["wake", "deregister", "--home", realpathSync(home), "--json"]);
  const { why } = ask(nativeClient(), ["id", "permanent-run", "end", "--runtime-home", realpathSync(home), "--json"]);
  return why ? `${meta.instance}: it is stopped, and its grant still stands: ${why}. Its next start ends that grant, and so does aweb retire ${meta.instance}.` : null;
}

/** The commit the organisation's signed record, as its registry holds it, was applied from: the pair's own
 *  aweb client's `aweb org applied --json`, run in the organisation's directory `dir` (it reads only that
 *  file's organization key, to find the record). → `{ organization, registry_url, definition_commit }`, or
 *  `{ why, code }`. */
export function appliedRecord(dir) {
  let client;
  try { client = nativeClient(); } catch (e) { return { why: `no aweb client beside the framework (${e.code || e.message})` }; }
  const { json, why, code } = ask(client, ["org", "applied", "--json"], undefined, dir);
  if (why) return { why, code };
  return json;
}

/** The person's own current certificate in `team`, read at its registry and kept by its bytes: `{ person, alias, kept,
 *  sha256 }`, or `{ why, code }`. With `ownerAct`, the file of a start a machine's owner asked for with nobody
 *  signed in (`aweb spawn --owner-act`), the person is that act's owner: the client proves the act and the
 *  owner's membership itself, and this trusts its answer exactly as it trusts the one about a person signed in. */
function memberIn(team, ownerAct) {
  const memberships = join(stateDir(), "memberships");
  mkdirSync(memberships, { recursive: true, mode: 0o700 });
  const exported = join(memberships, `${randomUUID()}.part`);
  const [name, namespace] = team.split(":");
  const { json, why, code } = ask(nativeClient(), ["id", "team", "fetch-cert", "--team", name, "--namespace", namespace, "--export", exported, ...(ownerAct ? ["--owner-act", ownerAct] : []), "--json"]);
  if (why) return { why, code };
  const sha256 = digest(exported), kept = join(memberships, `${sha256}.json`);
  renameSync(exported, kept);
  return { person: json.person, alias: json.alias, kept, sha256 };
}

/** Each member `team` has or has had, read as `person`, whom nothing here asks to be at a terminal: `{ members }`,
 *  or `{ why, code }`. */
export function membersOf(team, person) {
  const { json, why, code } = ask(nativeClient(), ["id", "team", "members", "--team-id", team, "--include-revoked", "--human", person.did_aw, "--human-domain", person.domain, "--json"]);
  return why ? { why, code } : { members: json.members };
}

/** The name of each member `team` has or has had. A member's who left is kept by the team's service, and its mail
 *  with it, so it is nobody else's. */
export function namesIn(team, person) {
  const { members, why } = membersOf(team, person);
  if (why) throw fail("E_TEAM_MEMBERSHIP", `the names taken in ${team} could not be read: ${why}`);
  return members.map((m) => m.alias);
}

/** Which apps `team` has installed, by their IDs: `{ ids }`, or `{ why }` when that could not be read, which stops
 *  no start. Asked as `person`, or without one as the team's member who is signed in here. A start by its owner's
 *  signed act has nobody to ask as: the act gives the machine no right to read the team. */
export function appsOf(team, { person, ownerAct } = {}) {
  if (ownerAct) return { why: "a start on its owner's signed act may not read them" };
  let answer;
  try {
    const member = person ? { person } : memberIn(team);
    if (member.why) return { why: member.why };
    answer = ask(nativeClient(), ["plugin", "installed", "--team-id", team, "--human", member.person.did_aw, "--human-domain", member.person.domain, "--json"]);
  } catch (e) { return { why: e.message }; }
  const { team_id, apps } = answer.json ?? {};
  return team_id === team && Array.isArray(apps) && apps.every((id) => typeof id === "string") ? { ids: apps } : { why: answer.why ?? "aweb gave no list" };
}

/** Whether `resolution` has a default that is there only if the team has its app. What the soul names itself stays
 *  whatever the team has. */
export const hasAppDefault = (resolution) => resolution.modules.some((m) => m.manifest.requiresApp !== undefined && resolution.capabilitiesFrom[m.name] === "workspace");
/** What a start of `resolution` in `team` reads of the team's apps (appsOf), for resolveSoul's `spawn.apps`: nothing
 *  without such a default, nor for a preview, which asks nobody and says so. */
export function startApps(resolution, team, { preview = false, ...caller } = {}) {
  return preview || !hasAppDefault(resolution) ? undefined : appsOf(team, caller);
}

/** The client's code for a person who holds no membership of the team. */
export const NO_MEMBERSHIP = "team_membership_missing";
/** What a start that names no team joins, of the teams that offer its soul: the one the person is a member of.
 *  `asked` is `[{ label, member }]`, each memberIn's answer; an answer that does not say whether they are one
 *  chooses nothing. */
export function chooseTeam(asked) {
  const own = asked.filter((t) => !t.member.why);
  const unread = asked.find((t) => t.member.why && t.member.code !== NO_MEMBERSHIP);
  if (unread) throw fail("E_TEAM_MEMBERSHIP", `aweb could not tell whether you are in ${unread.label}: ${unread.member.why}${own.length ? `. To start it in a team you are in, add --team ${own[0].label}` : ""}`);
  if (own.length === 1) return own[0];
  if (own.length) throw fail("E_BAD_ARGS", `you are in ${own.map((t) => t.label).join(" and ")}: name the one this agent joins with --team`);
  throw fail("E_TEAM_MEMBERSHIP", `you are in none of the teams that offer this soul: ${asked.map((t) => t.label).join(", ")}`);
}
/** chooseTeam over `teams` (a resolution's). */
export const ownTeam = (teams) => chooseTeam(teams.map(({ label, team }) => ({ label, member: memberIn(team) })));

/** How an organisation start's team admits the agent: by the person's founder home on this machine, by its
 *  hosted service's invitation, or by the key holder on its founder's computer. A founder home here admits
 *  locally: this fork keeps that for now, where upstream (1915daa8) sends every own-domain start to the key
 *  holder, also on the founder's machine, which needs a holder that answers there (docs/aweb-messaging.md).
 *  It moves to upstream's way in a step of its own; the tests that wait for it are skipped with that reason. */
export function admissionSettings(person, state) {
  if (person.founder_home) return { team_founder_home: person.founder_home };
  if (!person.hosted_team) return { team_key_holder: true };
  const invitations = join(state, "invitations");
  mkdirSync(invitations, { recursive: true, mode: 0o700 });
  return { hosted_invitation_file: join(invitations, randomUUID()) };
}

/** Whether `owner`, an automation's in aweb-org.yaml, is the person `member` is of: their did:aw, or the name
 *  they have in the team. */
export const namesPerson = (owner, member) => owner === member.person.did_aw || owner === member.alias;

/** aweb.messaging's settings for a start of `resolution` (lib/instance-resolution.mjs), and the person they are
 *  for, or null when the soul takes no messaging. `member` is the person's membership, when ownTeam has read it. */
export function seatSettings(resolution, member, ownerAct, answersTo) {
  if (resolution.slots.messaging !== MESSAGING) return null;
  const team = resolution.defaultTeam?.team;
  if (!team) throw fail("E_TEAM_NOT_ELIGIBLE", "no team offers this soul: list it under a team other than admin in aweb-org.yaml");
  if (!isFrameworkPair()) throw fail("E_BAD_ARGS", "an agent joins its team through aweb: start it with aweb spawn");
  const client = nativeClient(), state = stateDir();

  // Who: the person's own current certificate in the team.
  member ??= memberIn(team, ownerAct);
  if (member.why) throw fail("E_TEAM_MEMBERSHIP", `you cannot start an agent in ${team}: ${member.why}`);
  const { person } = member;
  // Where: this machine is one that person added.
  const machine = join(state, "machine");
  const enrollment = join(machine, "id-chain.json");
  if (!existsSync(enrollment)) throw fail("E_MACHINE_NOT_ADDED", "this machine is not yours yet: add it with aweb machine add");
  const who = ask(client, ["--identity-home", machine, "who"]);
  if (who.why) throw fail("E_MACHINE_NOT_ADDED", `this machine's id could not be checked: ${who.why}`);
  if (who.json.outcome !== "nearest_human" || who.json.human_id !== person.did_aw) {
    throw fail("E_MACHINE_NOT_ADDED", who.json.human_id ? `this machine was added by ${who.json.human_id}, not by you (${person.did_aw})` : `this machine's id does not answer to a person (${who.json.reason || who.json.outcome})`);
  }
  // After the machine: a person who did not add it would otherwise be told to become the owner.
  if (answersTo !== undefined && !namesPerson(answersTo, member)) {
    throw fail("E_AUTOMATION_OWNER", `this automation answers to ${answersTo}, and an agent started here answers to ${member.alias} (${person.did_aw}). Run it on a machine that ${answersTo} added, or make ${member.alias} its owner in aweb-org.yaml.`);
  }
  const settings = {
    enrollment_identity_home: machine, enrollment_id: who.json.id, enrollment_domain: who.json.domain,
    enrollment_registry_url: person.registry_url, enrollment_person: person.did_aw,
    enrollment_result: enrollment, enrollment_result_sha256: digest(enrollment),
    client_path: client, client_sha256: digest(client),
    membership_handback: member.kept, membership_handback_sha256: member.sha256,
    ...admissionSettings(person, state),
    // Nobody is signed in to read the team's server record as a member: the machine reads it.
    ...(ownerAct ? { team_reader_home: machine, owner_act_file: ownerAct } : {}),
  };
  return { settings, person };
}
