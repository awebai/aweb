/**
 * lib/programs.mjs — the seat of a program that is no agent, such as a script on a timer (`aweb program add|list|remove`;
 * the repository's docs/program-seats.md): a key of its own that this machine admits to a team, and that only sends mail
 * to the person who added the machine. The client keeps that limit (cli/go/aweb/cmd/aweb/program_seat.go), by the mark
 * that is written here.
 *
 * It is made by the code that makes an agent's seat (aweb-messaging, lib/seat-start.mjs) and ended by the code that ends
 * one (lib/seat-retire.mjs). It has no soul, no harness, no task, no session and no instance record, so no command for
 * agents finds it, and nothing here starts anything.
 *
 *   <organisation>/programs/<name>/seat.json                          the receipt of its steps, and its settings
 *   <organisation>/programs/<name>/.aweb-standing-seat/               its identity home, with its key
 *   <organisation>/programs/<name>/.aweb-standing-seat/program.json   the mark: making, ready or removing
 *   <organisation>/programs/.<name>.ended.json                        the public keys of the name's ended seats
 *   <organisation>/programs/.<name>.deleted/                          an ended seat's folder, while it is deleted
 *
 * The receipt is written before each step, as the kernel writes an agent's, so a run that is killed at any point leaves
 * what the next `add` or `remove` of the name needs to undo it.
 */
import { randomInt } from "node:crypto";
import { chmodSync, closeSync, fchmodSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { callerInstance } from "./caller-instance.mjs";
import { explicitInstanceName, slug } from "./core.mjs";
import { canonicalDeploymentPath } from "./deployment-path.mjs";
import { withDirLock } from "./dir-lock.mjs";
import { oatsError } from "./errors.mjs";
import { ADMIN, MESSAGING, readOrganisation } from "./organisation.mjs";
import { NO_MEMBERSHIP, membersOf, runningClient, seatSettings } from "./seat-settings.mjs";
import { loadLocal } from "./workspace.mjs";

const messaging = (name) => import(new URL(`../oats-package/capabilities/aweb-messaging/lib/${name}.mjs`, import.meta.url).href);
const [{ SEAT_HOME, artifactRefs }, { runNative }, { startSeat }, { retireSeat }] = await Promise.all(["receipt", "native", "seat-start", "seat-retire"].map(messaging));

const PROGRAMS = "programs";
const RECORD = "seat.json";
const MARK = "program.json";
/** The label of the seat in its team. The client sends it, for a home that has the mark. */
const LABEL = "program";
const IGNORE = "# aweb keeps the seats of programs here (aweb program add). Their keys never go into Git.\n*\n";
const VERSION = 1;

/** Write `value` at `path`, for this user alone, whole or not at all. The client passes over the temporary name in an
 *  identity home (standinghome.IsStagingFile). */
function writeRecord(path, value) {
  const dir = dirname(path), tmp = join(dir, `.tmp.${randomInt(1, 2 ** 47)}`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`);
    fsyncSync(fd);
  } finally { closeSync(fd); }
  renameSync(tmp, path);
  const parent = openSync(dir, "r");
  try { fsyncSync(parent); } finally { closeSync(parent); }
}

const readJson = (path) => {
  try { return JSON.parse(readFileSync(path, "utf8")); }
  catch (e) { if (e.code === "ENOENT") return undefined; return null; }
};
const inside = (path) => { const st = lstatSync(path, { throwIfNoEntry: false }); return st === undefined ? null : st; };

/** The organisation that `dir` is in: its file, and the folder of its programs, beside its agents'. */
function organisationAt(dir) {
  const { path, local } = loadLocal(dir);
  if (!local.organisation) throw oatsError("E_LOCAL_MISSING", `${dirname(path)} is not an organisation's directory: go to the one that holds aweb-org.yaml`);
  return { file: path, programs: join(realpathSync(dirname(canonicalDeploymentPath(join(dirname(path), "agents")))), PROGRAMS) };
}

const teamsIn = (file) => readOrganisation(readFileSync(file), file).teams;

/** The team called `label` in the organisation's `file`; the only one when no label is given. */
function teamOf(file, label) {
  if (label === ADMIN) throw oatsError("E_TEAM_NOT_ELIGIBLE", `a program does not join ${ADMIN}, the team of the people who administer the organisation: name another with --team`);
  const teams = teamsIn(file).filter((team) => team.name !== ADMIN);
  const names = teams.map((team) => team.name).join(", ");
  if (!teams.length) throw oatsError("E_TEAM_NOT_ELIGIBLE", `${file} has no team but ${ADMIN}, which a program does not join`);
  if (label === undefined) {
    if (teams.length === 1) return teams[0];
    throw oatsError("E_BAD_ARGS", `name the program's team with --team: ${names}`);
  }
  const team = teams.find((other) => other.name === label);
  if (!team) throw oatsError("E_TEAM_UNKNOWN", `aweb-org.yaml names no team ${JSON.stringify(label)}: ${names}`);
  return team;
}

/** Make the folder of the programs, which Git never sees, or check that the one there is aweb's: a folder of the same
 *  name that holds other files is somebody's own. */
function ensurePrograms(programs) {
  if (!inside(programs)) mkdirSync(programs, { mode: 0o700 });
  if (!inside(programs).isDirectory()) throw oatsError("E_PROGRAMS_FOLDER", `${programs} is not a directory: aweb keeps the seats of programs there. Move it away`);
  const ignore = join(programs, ".gitignore");
  let kept;
  try { kept = readFileSync(ignore, "utf8"); } catch (e) { if (e.code !== "ENOENT") throw e; }
  if (kept === IGNORE) return;
  // A run that was killed, or one beside this one, can have left the folder with a temporary file or a lock alone.
  const others = readdirSync(programs).filter((name) => !name.startsWith("."));
  if (kept !== undefined || others.length) throw oatsError("E_PROGRAMS_FOLDER", `${programs} holds files that are not aweb's (${[...(kept === undefined ? [] : [".gitignore"]), ...others].slice(0, 3).join(", ")}): aweb keeps the seats of programs there. Move them away`);
  const tmp = join(programs, `.tmp.${randomInt(1, 2 ** 47)}`);
  writeFileSync(tmp, IGNORE, { flag: "wx", mode: 0o600 });
  renameSync(tmp, ignore);
}

/** Run `fn` as the only `add` or `remove` of `name`. */
const alone = (programs, name, what, fn) => withDirLock(join(programs, `.${name}.lock`), `aweb program ${what} ${name}`, fn, {
  busy: (why) => oatsError("E_PROGRAM_BUSY", `another aweb program command works on ${name} (${why}); run this again when it is done`),
});

/** The program's seat at `home`: `{ home, record, state }`, or null when nothing is there. `state` is the mark's; a seat
 *  that has no mark yet is `making`. A home whose record cannot be read is refused: what it is cannot be told. */
function programAt(home) {
  const st = inside(home);
  if (!st) return null;
  const unknown = (why) => oatsError("E_PROGRAM_HALF_MADE", `${home} is not a program's seat that aweb can read (${why}). Look at it, and move it away`);
  if (!st.isDirectory()) throw unknown("it is not a directory");
  const record = readJson(join(home, RECORD));
  // The record is the first thing in the home: with none, a run was killed before its first step.
  if (record === undefined && readdirSync(home).every((name) => /^\.tmp\.[0-9]+$/.test(name))) return { home, record: null, state: "making" };
  if (record?.v !== VERSION || typeof record.name !== "string" || !record.receipt || !record.settings) throw unknown(record === undefined ? `it has no ${RECORD}` : `its ${RECORD} cannot be read`);
  const mark = readJson(join(home, SEAT_HOME, MARK));
  return { home, record, state: ["making", "ready", "removing"].includes(mark?.state) ? mark.state : "making" };
}

const writeMark = (home, { name, team, person }, state) => writeRecord(join(home, SEAT_HOME, MARK), { v: VERSION, name, team: team.id, person, state });

/** What the commands answer of a seat. `key` is where its key is: nothing prints the key. */
const shown = ({ home, record: { name, team, person, added_by_agent: agent = null } }) => ({
  name, team: team.name, team_id: team.id, person, agent_type: LABEL, added_by_agent: agent, home,
  identity_home: join(home, SEAT_HOME), key: join(home, SEAT_HOME, "signing.key"),
});

const deletedFolder = (home) => join(dirname(home), `.${basename(home)}.deleted`);
/** Delete what a run that was killed left of a folder that deleteFolder took away. */
const deleteRest = (home) => rmSync(deletedFolder(home), { recursive: true, force: true });

/** Delete the folder `home`, whose seat has ended. It first gets a name that is no program's, so a run that is killed
 *  while it deletes leaves no half of a seat under the name. */
function deleteFolder(home) {
  deleteRest(home);
  renameSync(home, deletedFolder(home));
  deleteRest(home);
}

const endedFile = (home) => join(dirname(home), `.${basename(home)}.ended.json`);
const endedKeys = (home) => { const keys = readJson(endedFile(home))?.keys; return Array.isArray(keys) ? keys : []; };

/** Keep the public key of the seat at `home`, whose folder goes: by it the next `add` of the name knows that a member
 *  who left was this program. A seat that asked for no admission was no member, and has none to keep. */
function keepEndedKey(home) {
  const key = readJson(artifactRefs(home).intent("admit"))?.seat?.did_key;
  if (typeof key === "string") writeRecord(endedFile(home), { v: VERSION, keys: [...new Set([...endedKeys(home), key])] });
}

/** The client's codes for a person who is not in a team, and for one who left a private team. */
const NOT_THEIRS = new Set([NO_MEMBERSHIP, "team_private"]);

const taken = (name, why) => oatsError("E_INSTANCE_NAME_TAKEN", `${name} ${why}, and a program's mail must not read as somebody else's: choose another name`);
/** Whether `name` is `other`, or starts with it and a dash. */
const startsAs = (name, other) => name === slug(other) || name.startsWith(`${slug(other)}-`);

/** Refuse a name that reads as an agent's: an agent is named by its soul, `<soul>-<purpose>`, and a permanent agent by
 *  the organisation's `file`. */
function ensureNoAgentsName(file, name) {
  for (const { name: label, souls, permanentAgents } of teamsIn(file)) {
    const agent = [...souls.map((soul) => soul.split("/").pop()), ...permanentAgents.map((row) => row.name)].find((other) => startsAs(name, other));
    if (agent) throw taken(name, `reads as the name of an agent: ${label} lists ${agent} in ${basename(file)}`);
  }
}

/** Refuse the name of the program at `home` when it is, or was, the name of a person or an agent in a team of `file` that
 *  the person is in, or starts with the person's own name. The program's own ended seats do not count. */
function ensureOwnName({ file, home, team, person }) {
  const name = basename(home), own = endedKeys(home);
  for (const { name: label, teamId } of teamsIn(file)) {
    const { members, why, code } = membersOf(teamId, person);
    if (NOT_THEIRS.has(code) && teamId !== team.teamId) continue; // No mail of that team comes to them.
    if (why) throw oatsError("E_TEAM_MEMBERSHIP", `the names taken in ${label} could not be read: ${why}`);
    for (const member of members) {
      const names = [member.alias, member.member_address?.split("/").pop()].filter(Boolean);
      if (member.member_did_aw === person.did_aw && names.some((other) => startsAs(name, other))) throw taken(name, `is your own name in ${label}, or starts with it`);
      if (member.revoked_at && own.includes(member.member_did_key)) continue;
      if (names.some((other) => slug(other) === name)) throw taken(name, `${member.revoked_at ? "was" : "is"} the name of a member of ${label}`);
    }
  }
}

/** The name of the agent that runs this command, or null for none: by its session's environment or the working
 *  directory, as the kernel tells it, or by the identity that the environment selects. It is a record for a person to
 *  read, and no proof: who runs the command can hide it. */
function runningAgent() {
  const caller = callerInstance(), identity = process.env.AWEB_STANDING_IDENTITY_HOME;
  if (!caller && !identity) return null;
  const home = caller?.home ?? (identity && dirname(identity));
  return (home && readJson(join(home, "instance.json"))?.instance) || process.env.OATS_INSTANCE || identity || "an agent with no name";
}

/** End the seat at `home` and delete its folder: null, or why it could not be ended, and then the folder stays, and the
 *  seat sends nothing. It may run again, and goes on where it stopped. */
function undo({ home, record }) {
  if (record) {
    if (inside(join(home, SEAT_HOME, MARK))) writeMark(home, record, "removing");
    const { missing, ...client } = runningClient();
    void missing;
    const settings = { ...record.settings, ...client };
    const { meta, warning } = retireSeat({ OATS_SETTINGS: JSON.stringify(settings), OATS_INSTANCE_HOME: home, OATS_META: JSON.stringify(record.receipt) }, runNative, { program: true });
    if (!meta.retired && meta.reason !== "nothing-to-delete") return String(warning ?? meta.reason).replace(/^aweb\.messaging: /, "");
    // The service's invitation, which the seat had not spent, is a bearer token outside the home.
    if (settings.hosted_invitation_file) rmSync(settings.hosted_invitation_file, { force: true });
    keepEndedKey(home);
  }
  deleteFolder(home);
  return null;
}

/** `aweb program add <name>`: the seat of the program `name` in the team called `team`, for the person who is signed in
 *  and added this machine. A seat that is there already is answered as it is, and none is made. */
export function addProgram({ dir, name, team: label }) {
  explicitInstanceName(name);
  const { file, programs } = organisationAt(dir);
  const home = join(programs, name);
  const asked = label === undefined ? undefined : teamOf(file, label);
  // A name with no seat needs its team: refused before anything is written.
  if (!asked && !inside(home)) teamOf(file);
  ensurePrograms(programs);
  return alone(programs, name, "add", () => {
    deleteRest(home);
    const found = programAt(home);
    if (found?.state === "ready") {
      if (asked && asked.teamId !== found.record.team.id) throw oatsError("E_INSTANCE_NAME_TAKEN", `${name} is a program of the team ${found.record.team.name} here: choose another name, or remove it with aweb program remove ${name}`);
      return { status: "exists", ...shown(found) };
    }
    const team = asked ?? teamOf(file);
    if (found) {
      const why = undo(found);
      if (why) throw oatsError("E_PROGRAM_HALF_MADE", `an earlier run left the seat of ${name} half made, and it could not be undone: ${why}. Nothing new was made. Run aweb program remove ${name}`);
    }
    ensureNoAgentsName(file, name);
    // Who, where and how the team admits: the same three checks as a start of an agent.
    const { settings, person } = seatSettings({ slots: { messaging: MESSAGING }, defaultTeam: { team: team.teamId } });
    ensureOwnName({ file, home, team, person });

    const record = { v: VERSION, name, team: { name: team.name, id: team.teamId }, person: person.did_aw, added_by_agent: runningAgent(), settings, receipt: {} };
    const keep = (receipt) => { record.receipt = receipt; writeRecord(join(home, RECORD), record); };
    mkdirSync(home, { mode: 0o700 });
    chmodSync(home, 0o700);
    keep({});
    const made = start({ home, record, keep });
    if (made.ok) {
      writeMark(home, record, "ready");
      return { status: "added", ...shown({ home, record }) };
    }
    const why = undo({ home, record });
    if (why) throw oatsError("E_PROGRAM_HALF_MADE", `the seat of ${name} was not made: ${made.message}. It could not be undone either: ${why}. It sends nothing. Run aweb program remove ${name}`);
    throw oatsError("E_PROGRAM_ADD_FAILED", `the seat of ${name} was not made, and nothing of it is left: ${made.message}`);
  });
}

/** Run the steps of the seat (startSeat): its answer, or `{ ok: false, message }` for one that threw. */
function start({ home, record, keep }) {
  const { name, team, settings } = record;
  const env = {
    OATS_SETTINGS: JSON.stringify(settings),
    OATS_SETTINGS_ORIGINS: JSON.stringify(Object.fromEntries(Object.keys(settings).map((key) => [`/${key}`, { kind: "host" }]))),
    OATS_DEFAULT_TEAM_ID: team.id, OATS_INSTANCE: name, OATS_INSTANCE_HOME: home,
  };
  try { return startSeat({ env, run: runNative, publish: keep, program: { created: () => writeMark(home, record, "making") } }); }
  catch (e) { return { ok: false, message: e.message }; }
}

/** `aweb program list`: every program's seat of the organisation, by name. */
export function listPrograms({ dir }) {
  const { programs } = organisationAt(dir);
  if (!inside(programs)?.isDirectory()) return { programs: [] };
  const rows = readdirSync(programs, { withFileTypes: true }).filter((entry) => entry.isDirectory() && !entry.name.startsWith(".")).map(({ name }) => {
    const home = join(programs, name);
    let found;
    try { found = programAt(home); } catch (e) { return { name, state: "unreadable", home, why: e.message }; }
    if (!found.record) return { name, state: found.state, home };
    const { team, team_id, person, added_by_agent } = shown(found);
    return { name, team, team_id, person, added_by_agent, state: found.state, home };
  });
  return { programs: rows.sort((a, b) => (a.name < b.name ? -1 : 1)) };
}

/** `aweb program remove <name>`: end the seat's membership, then delete its folder with its key. */
export function removeProgram({ dir, name }) {
  explicitInstanceName(name);
  const { programs } = organisationAt(dir);
  const home = join(programs, name);
  const none = () => oatsError("E_PROGRAM_UNKNOWN", `there is no program ${name} here: aweb program list names them`);
  if (!inside(home) && !inside(deletedFolder(home))) throw none();
  return alone(programs, name, "remove", () => {
    const rest = inside(deletedFolder(home));
    deleteRest(home);
    const found = programAt(home);
    if (!found && !rest) throw none();
    // An earlier remove ended the seat, and was killed while it deleted the folder.
    if (!found) return { status: "removed", name, home };
    const why = undo(found);
    if (why) throw oatsError("E_PROGRAM_REMOVE_FAILED", `${name} is not removed yet: ${why}. It sends nothing. Run aweb program remove ${name} again: it goes on`);
    return { status: "removed", name, home };
  });
}
