/**
 * lib/org-souls.mjs — what `aweb org check` reads of an organisation's souls, after its aweb-org.yaml is valid
 * (feature top-level-threads, lib/top-level-threads.mjs): for each team that lists souls, whether one of the souls
 * it offers may hold top-level threads with a person (`threads.topLevel: true`).
 *
 * The read is the kernel's discovery of the directory, from THIS HOST'S CACHE ONLY (the one OATS_REMOTE_CACHE
 * names, as for every command): an offline, read-only session (lib/remote.mjs READ-ONLY), so it never reaches a
 * remote and changes nothing under the cache root. A repository is read at the head this host last observed.
 * A repository or a package this host has not read is not there, and a team that may take a soul from it is
 * not known: the answer says so, and never guesses false. The launcher's private `org-souls` command prints
 * the answer as one JSON line; the check prints it, and warns without failing.
 *
 * The answer: { teams: [{ team, topLevelThreads, unread? }] } in the file's order, for each team but ADMIN
 * that lists a soul. `topLevelThreads` is true when a soul the team offers holds the key, false when every
 * place a soul of the team may come from was read and none holds it, and null when not known: then `unread`
<<<<<<< HEAD
 * names each place not read ("<repository key> (<reason>)" or "package <id> (<reason>)"). A team whose
 * file names a warm coordinator (`warm-coordinator:`) also has `warmCoordinator: { soul, topLevelThreads,
 * unread? }`, the same three answers for that one soul. When the directory cannot be discovered at all:
 * { teams: null, error: { code, message } }.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { discoverOrStandalone, deploymentLock } from "./member-clone.mjs";
import { ORG_FILE } from "./deployment-path.mjs";
import { readOrganisation } from "./organisation.mjs";
=======
 * names each place not read ("<repository key> (<reason>)" or "package <id> (<reason>)"). When the
 * directory cannot be discovered at all: { teams: null, error: { code, message } }.
 */
import { discoverOrStandalone, deploymentLock } from "./member-clone.mjs";
>>>>>>> origin/one-organisation
import { createReadSession, remoteCacheDirOf } from "./remote.mjs";
import { teamSouls } from "./team-souls.mjs";
import { loadLocal } from "./workspace.mjs";

export async function orgSouls(dir) {
  const session = createReadSession({ offline: true, readOnly: true });
<<<<<<< HEAD
  let discovery, warm;
  try {
    const { local } = loadLocal(dir);
    if (typeof local.organisation !== "string") return unknown("E_ORG_INVALID", `${dir} holds no aweb-org.yaml`);
    const path = join(local.organisation, ORG_FILE);
    warm = new Map(readOrganisation(readFileSync(path), path).teams.map((team) => [team.name, team.warmCoordinator]));
=======
  let discovery;
  try {
    const { local } = loadLocal(dir);
    if (typeof local.organisation !== "string") return unknown("E_ORG_INVALID", `${dir} holds no aweb-org.yaml`);
>>>>>>> origin/one-organisation
    discovery = await discoverOrStandalone(local, { lock: deploymentLock(local.organisation), remoteOptions: { session, cacheDir: remoteCacheDirOf(process.env) } });
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return unknown(e.code, e.message);
    throw e;
  } finally { await session.close(); }
<<<<<<< HEAD
  return { teams: teamsOf(discovery, warm) };
=======
  return { teams: teamsOf(discovery) };
>>>>>>> origin/one-organisation
}

const unknown = (code, message) => ({ teams: null, error: { code, message } });

/** Each team's answer, from the workspace's `souls:` (lib/organisation.mjs organisationWorkspace: each key
 *  `<repository name | package id>/<soul>`, with the teams that offer it) and what the discovery read
<<<<<<< HEAD
 *  (lib/team-souls.mjs teamSouls). `warm`: each team's warm coordinator's soul, as the file names it, or null. */
function teamsOf(discovery, warm) {
  const answer = teamSouls(discovery);
  return Object.keys(discovery.workspace.teams || {}).filter((team) => answer.has(team)).map((team) => {
    const { holders, unread, offers } = answer.get(team);
    const row = { team, ...known(holders.size > 0, unread) }, soul = warm.get(team);
    return soul ? { ...row, warmCoordinator: { soul, ...soulOf(offers, soul) } } : row;
  });
}

/** `{ topLevelThreads: true }` when `holds`, `{ topLevelThreads: null, unread }` when a place was not read, else false. */
const known = (holds, unread) => (holds ? { topLevelThreads: true }
  : unread.size ? { topLevelThreads: null, unread: [...unread].sort() } : { topLevelThreads: false });

/** What `offers` (a team's) say of `soul`, the name its `souls:` lists: a plain name may come from any place. The
 *  one that was read answers alone: a start refuses a plain name that two places have. */
function soulOf(offers, soul) {
  const from = [...offers].filter(([key]) => key === soul || (!soul.includes("/") && key.endsWith(`/${soul}`))).map(([, offer]) => offer);
  const read = from.filter((offer) => "holds" in offer);
  return known(read.some((offer) => offer.holds), new Set(read.length ? [] : from.flatMap((offer) => offer.unread ?? [])));
}
=======
 *  (lib/team-souls.mjs teamSouls). */
function teamsOf(discovery) {
  const answer = teamSouls(discovery);
  return Object.keys(discovery.workspace.teams || {}).filter((team) => answer.has(team)).map((team) => {
    const { holders, unread } = answer.get(team);
    if (holders.size) return { team, topLevelThreads: true };
    return unread.size ? { team, topLevelThreads: null, unread: [...unread].sort() } : { team, topLevelThreads: false };
  });
}
>>>>>>> origin/one-organisation
