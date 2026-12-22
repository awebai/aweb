/** What a start in an organisation's directory tells aweb.messaging (its host settings), from the
 *  person's selected id, their membership of the team and this machine: the who and where of the
 *  start's three checks (product spec section 14). The what, that the team offers the soul, is the
 *  resolution's (lib/teams.mjs). Every answer is the pair's own aweb client's. */
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";
import { MESSAGING } from "./organisation.mjs";
import { permanentForegroundFD } from "./permanent-run-foreground.mjs";
import { PKG_ROOT } from "./version.mjs";

const fail = (code, message) => Object.assign(new Error(message), { code });
const CLIENT_TIMEOUT_MS = 60_000;
// The client selects its home only from its arguments, never from these.
const SELECTORS = ["AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME"];
const digest = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

/** The client's one JSON answer, or why it gave none and that answer's code. */
function ask(client, argv, input, ownerFD = null, cwd = undefined) {
  const env = { ...process.env };
  for (const k of SELECTORS) delete env[k];
  const stdio = [input === undefined ? "ignore" : "pipe", "pipe", "pipe"];
  if (ownerFD !== null) stdio.push(ownerFD);
  const r = spawnSync(client, argv, { env, encoding: "utf8", timeout: CLIENT_TIMEOUT_MS, input, stdio, cwd });
  let json = null;
  try { json = JSON.parse(r.stdout); } catch { json = null; }
  if (r.status === 0 && json) return { json };
  return { code: json?.error?.code, why: json?.error?.message || r.error?.message || String(r.stderr || "").trim() || `aweb answered ${r.status ?? r.signal}` };
}

const nativeClient = () => realpathSync(join(PKG_ROOT, "..", "aweb"));
const stateDir = () => join(realpathSync(homedir()), ".config", "aw");

const PERMANENT_BINDING_FIELDS = ["organization", "team_id", "name", "soul", "owner_did_aw",
  "address", "did_aw", "definition_commit", "registry_url", "service_url"];

/** Prepare against the native executable in the verified release layout. A verified
 *  relocated launcher does not identify the executable at its new location. */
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
  const { json } = ask(path, ["id", "permanent-run", "prepare", "--request-json", "-", "--json"],
    JSON.stringify(request) + "\n", permanentForegroundFD());
  const binding = json?.binding;
  if (!binding || Object.keys(json).length !== 1 || Object.keys(binding).length !== PERMANENT_BINDING_FIELDS.length ||
      !PERMANENT_BINDING_FIELDS.every((key) => Object.hasOwn(binding, key) && typeof binding[key] === "string" && binding[key] !== "") ||
      digest(path) !== sha256) return null;
  return { binding, client: { path, sha256 } };
}

/** The commit the organisation's signed record, as its registry holds it, was applied from: the pair's own
 *  aweb client's `aweb org applied --json`, run in the organisation's directory `dir` (it reads only that
 *  file's organization key, to find the record). → `{ organization, registry_url, definition_commit }`, or
 *  `{ why, code }`. */
export function appliedRecord(dir) {
  let client;
  try { client = nativeClient(); } catch (e) { return { why: `no aweb client beside the framework (${e.code || e.message})` }; }
  const { json, why, code } = ask(client, ["org", "applied", "--json"], undefined, null, dir);
  if (why) return { why, code };
  return json;
}

/** The person's own current certificate in `team`, read at its registry and kept by its bytes: `{ person, kept,
 *  sha256 }`, or `{ why, code }`. */
function memberIn(team) {
  const memberships = join(stateDir(), "memberships");
  mkdirSync(memberships, { recursive: true, mode: 0o700 });
  const exported = join(memberships, `${randomUUID()}.part`);
  const [name, namespace] = team.split(":");
  const { json, why, code } = ask(nativeClient(), ["id", "team", "fetch-cert", "--team", name, "--namespace", namespace, "--export", exported, "--json"]);
  if (why) return { why, code };
  const sha256 = digest(exported), kept = join(memberships, `${sha256}.json`);
  renameSync(exported, kept);
  return { person: json.person, kept, sha256 };
}

/** The name of each member `team` has or has had, read as `reader`, seatSettings's: the person, whom nothing
 *  here asks to be at a terminal, or, for a helper, its starter's seat with its own key.
 *  A member's who left is kept by the team's service, and its mail with it, so it is nobody else's. */
export function namesIn(team, reader) {
  const as = reader.home ? ["--identity-home", reader.home] : [];
  const human = reader.home ? [] : ["--human", reader.person.did_aw, "--human-domain", reader.person.domain];
  const { json, why } = ask(nativeClient(), [...as, "id", "team", "members", "--team-id", team, "--include-revoked", ...human, "--json"]);
  if (why) throw fail("E_TEAM_MEMBERSHIP", `the names taken in ${team} could not be read: ${why}`);
  return json.members.map((m) => m.alias);
}

/** The client's code for a person who holds no membership of the team. */
const NO_MEMBERSHIP = "team_membership_missing";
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

/** Organisation starts leave admission to the hosted service or the team's delegated holder. */
export function admissionSettings(person, state) {
  if (!person.hosted_team) return { team_key_holder: true };
  const invitations = join(state, "invitations");
  mkdirSync(invitations, { recursive: true, mode: 0o700 });
  return { hosted_invitation_file: join(invitations, randomUUID()) };
}

/** The settings of a helper that the agent whose seat is `starter` starts from its session, with nothing of its
 *  person's (product spec sections 13 and 14; Protocol's ruling on adyx.25.7). First, the starter is a current,
 *  verified seat of this machine, whose nearest human is the machine's person; any other is refused before
 *  anything is read for it. The machine then signs the helper's seat, as it does every seat it holds. The helper
 *  joins the starter's team, on this machine. The person's membership is the starter's proof, kept by its start,
 *  whose standing the client decides live again before the machine signs. The team is read as the starter's seat,
 *  and the binding records the starter as the agent that asked: its attribution, not its authority. */
function helperSettings(team, starter, client, state) {
  const machine = join(state, "machine");
  const enrollment = join(machine, "id-chain.json");
  const seat = ask(client, ["--identity-home", starter, "who"]);
  if (seat.why) throw fail("E_TEAM_MEMBERSHIP", `the agent starting this one (${starter}) is not a seat of this machine: ${seat.why}`);
  if (!existsSync(enrollment)) throw fail("E_MACHINE_NOT_ADDED", "this machine is not yours yet: add it with aweb machine add");
  const who = ask(client, ["--identity-home", machine, "who"]);
  if (who.why) throw fail("E_MACHINE_NOT_ADDED", `this machine's id could not be checked: ${who.why}`);
  // Its chain, root first: the person, this machine, then the seat.
  const [parent, leaf] = (seat.json.chain ?? []).slice(-2);
  if (seat.json.outcome !== "nearest_human" || seat.json.identity_valid !== true || leaf?.id !== seat.json.id || leaf.kind !== "agent" ||
      parent?.id !== who.json.id || seat.json.human_id !== who.json.human_id) {
    throw fail("E_TEAM_MEMBERSHIP", `the agent starting this one (${starter}) is not a seat of this machine that answers to its person`);
  }
  // The starter's own start: its binding, which the client checked, and the person's membership proof it kept.
  let kept;
  try { kept = JSON.parse(readFileSync(join(dirname(starter), ".aweb-seat-binding-v1", "binding-before_create.json"), "utf8")); } catch (e) {
    throw fail("E_TEAM_MEMBERSHIP", `the agent starting this one (${starter}) has no start of its own here: ${e.code || e.message}`);
  }
  const b = kept?.binding, membership = kept?.membership;
  if (b?.seat_home !== realpathSync(starter) || b.issuer?.id !== who.json.id || b.person !== who.json.human_id || typeof membership?.path !== "string") {
    throw fail("E_TEAM_MEMBERSHIP", `the agent starting this one (${starter}) was not started here as a seat of this machine`);
  }
  if (b.team.id !== team) throw fail("E_TEAM_MEMBERSHIP", `an agent starts helpers only in its own team, ${b.team.id}, not ${team}`);
  const person = { did_aw: b.person, registry_url: b.issuer.registry_url, hosted_team: b.team.admission === "hosted" };
  const settings = {
    enrollment_identity_home: machine, enrollment_id: who.json.id, enrollment_domain: who.json.domain,
    enrollment_registry_url: person.registry_url, enrollment_person: person.did_aw,
    enrollment_result: enrollment, enrollment_result_sha256: digest(enrollment),
    client_path: client, client_sha256: digest(client),
    membership_handback: membership.path, membership_handback_sha256: digest(membership.path),
    team_reader_home: starter, requested_by: starter,
    ...admissionSettings(person, state),
  };
  return { settings, person, reader: { home: starter } };
}

/** aweb.messaging's settings for a start of `resolution` (lib/instance-resolution.mjs), the person they are for,
 *  and the reader of the team's names (namesIn), or null when the soul takes no messaging. `member` is the
 *  person's membership, when ownTeam has read it. A start from inside an agent's session, whose seat it names in
 *  AWEB_STANDING_IDENTITY_HOME, is that agent's helper (helperSettings). */
export function seatSettings(resolution, member) {
  if (resolution.slots.messaging !== MESSAGING) return null;
  const team = resolution.defaultTeam?.team;
  if (!team) throw fail("E_TEAM_NOT_ELIGIBLE", "no team offers this soul: list it under a team other than admin in aweb-org.yaml");
  if (!isFrameworkPair()) throw fail("E_BAD_ARGS", "an agent joins its team through aweb: start it with aweb spawn");
  const client = nativeClient(), state = stateDir();
  const starter = process.env.AWEB_STANDING_IDENTITY_HOME;
  if (starter) return helperSettings(team, starter, client, state);

  // Who: the person's own current certificate in the team.
  member ??= memberIn(team);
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
  const settings = {
    enrollment_identity_home: machine, enrollment_id: who.json.id, enrollment_domain: who.json.domain,
    enrollment_registry_url: person.registry_url, enrollment_person: person.did_aw,
    enrollment_result: enrollment, enrollment_result_sha256: digest(enrollment),
    client_path: client, client_sha256: digest(client),
    membership_handback: member.kept, membership_handback_sha256: member.sha256,
    ...admissionSettings(person, state),
  };
  return { settings, person, reader: { person } };
}
