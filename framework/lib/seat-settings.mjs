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

/** The client's one JSON answer, or why it gave none. */
function ask(client, argv) {
  const env = { ...process.env };
  for (const k of SELECTORS) delete env[k];
  const r = spawnSync(client, argv, { env, encoding: "utf8", timeout: CLIENT_TIMEOUT_MS, stdio: ["ignore", "pipe", "pipe"] });
  let json = null;
  try { json = JSON.parse(r.stdout); } catch { json = null; }
  if (r.status === 0 && json) return { json };
  return { why: json?.error?.message || r.error?.message || String(r.stderr || "").trim() || `aweb answered ${r.status ?? r.signal}` };
}

/** aweb.messaging's settings for a start of `resolution` (lib/instance-resolution.mjs), or null when the
 *  soul takes no messaging. */
export function seatSettings(resolution) {
  if (resolution.slots.messaging !== MESSAGING) return null;
  const team = resolution.defaultTeam?.team;
  if (!team) throw fail("E_BAD_ARGS", "name the team this agent joins: --team <team>");
  if (!isFrameworkPair()) throw fail("E_BAD_ARGS", "an agent joins its team through aweb: start it with aweb spawn");
  const client = realpathSync(join(PKG_ROOT, "..", "aweb"));
  const state = join(realpathSync(homedir()), ".config", "aw");

  // Who: the person's own current certificate in the team, read at its registry, and kept by its bytes.
  const memberships = join(state, "memberships");
  mkdirSync(memberships, { recursive: true, mode: 0o700 });
  const exported = join(memberships, `${randomUUID()}.part`);
  const [name, namespace] = team.split(":");
  const member = ask(client, ["id", "team", "fetch-cert", "--team", name, "--namespace", namespace, "--export", exported, "--json"]);
  if (member.why) throw fail("E_TEAM_MEMBERSHIP", `you cannot start an agent in ${team}: ${member.why}`);
  const { person } = member.json;
  const membership = digest(exported), kept = join(memberships, `${membership}.json`);
  renameSync(exported, kept);

  // Where: this machine is one that person added.
  const machine = join(state, "machine");
  const enrollment = join(machine, "id-chain.json");
  if (!existsSync(enrollment)) throw fail("E_MACHINE_NOT_ADDED", "this machine is not yours yet: add it with aweb machine add");
  const who = ask(client, ["--identity-home", machine, "who"]);
  if (who.why) throw fail("E_MACHINE_NOT_ADDED", `this machine's id could not be checked: ${who.why}`);
  if (who.json.outcome !== "nearest_human" || who.json.human_id !== person.did_aw) {
    throw fail("E_MACHINE_NOT_ADDED", who.json.human_id ? `this machine was added by ${who.json.human_id}, not by you (${person.did_aw})` : `this machine's id does not answer to a person (${who.json.reason || who.json.outcome})`);
  }
  // How the team admits the agent: by its founder's home, or by its hosted service's invitation.
  let admission;
  if (person.founder_home) admission = { team_founder_home: person.founder_home };
  else if (person.hosted_team) {
    const invitations = join(state, "invitations");
    mkdirSync(invitations, { recursive: true, mode: 0o700 });
    admission = { hosted_invitation_file: join(invitations, randomUUID()) };
  } else throw fail("E_TEAM_ADMISSION", `you cannot start an agent in ${team} here: its key is on its founder's computer, so ask its founder to start the agent there`);
  return {
    enrollment_identity_home: machine, enrollment_id: who.json.id, enrollment_domain: who.json.domain,
    enrollment_registry_url: person.registry_url, enrollment_person: person.did_aw,
    enrollment_result: enrollment, enrollment_result_sha256: digest(enrollment),
    client_path: client, client_sha256: digest(client),
    membership_handback: kept, membership_handback_sha256: membership,
    ...admission,
  };
}
