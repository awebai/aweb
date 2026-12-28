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
 * names each place not read ("<repository key> (<reason>)" or "package <id> (<reason>)"). A team whose
 * file names warm coordinators (`warm-coordinator:`) also has `warmCoordinators: [{ soul, topLevelThreads,
 * unread? }]`, the same three answers for each of those souls, in the file's order, and `warmCoordinator`, the
 * first of them. When the directory cannot be discovered at all:
 * { teams: null, error: { code, message } }.
 *
 * An organisation that lists no repository also gets `defaults: { withoutRepository, unread }`: its default
 * capabilities that a soul from a package starts without (manifest `requiresRepository`, lib/resolve.mjs), and
 * those whose manifest this host has not read, each named with the reason.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { discoverOrStandalone, deploymentLock } from "./member-clone.mjs";
import { ORG_FILE } from "./deployment-path.mjs";
import { readOrganisation } from "./organisation.mjs";
import { createReadSession, remoteCacheDirOf } from "./remote.mjs";
import { packageDefaultManifest } from "./resolve.mjs";
import { teamSouls } from "./team-souls.mjs";
import { loadLocal } from "./workspace.mjs";

export async function orgSouls(dir) {
  const session = createReadSession({ offline: true, readOnly: true });
  let discovery, warm, defaults;
  try {
    const { local } = loadLocal(dir);
    if (typeof local.organisation !== "string") return unknown("E_ORG_INVALID", `${dir} holds no aweb-org.yaml`);
    const path = join(local.organisation, ORG_FILE);
    warm = new Map(readOrganisation(readFileSync(path), path).teams.map((team) => [team.name, team.warmCoordinators]));
    const lock = deploymentLock(local.organisation), remoteOptions = { session, cacheDir: remoteCacheDirOf(process.env) };
    discovery = await discoverOrStandalone(local, { lock, remoteOptions });
    defaults = await defaultsOf(discovery, { lock, remoteOptions });
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return unknown(e.code, e.message);
    throw e;
  } finally { await session.close(); }
  return { teams: teamsOf(discovery, warm), ...(defaults ? { defaults } : {}) };
}

async function defaultsOf(discovery, options) {
  const names = Object.keys(discovery.workspace.defaults.capabilities);
  if (discovery.workspace.repository !== null || !names.length) return null;
  const withoutRepository = [], unread = [];
  for (const name of names) {
    try { if ((await packageDefaultManifest(discovery, name, options)).requiresRepository === true) withoutRepository.push(name); }
    catch (e) {
      if (typeof e?.code !== "string" || !e.code.startsWith("E_")) throw e;
      unread.push(`${name} (${e.code})`);
    }
  }
  return { withoutRepository, unread };
}

const unknown = (code, message) => ({ teams: null, error: { code, message } });

/** Each team's answer, from the workspace's `souls:` (lib/organisation.mjs organisationWorkspace: each key
 *  `<repository name | package id>/<soul>`, with the teams that offer it) and what the discovery read
 *  (lib/team-souls.mjs teamSouls). `warm`: the souls of each team's warm coordinators, as the file names them. */
function teamsOf(discovery, warm) {
  const answer = teamSouls(discovery);
  return Object.keys(discovery.workspace.teams || {}).filter((team) => answer.has(team)).map((team) => {
    const { holders, unread, offers } = answer.get(team);
    const row = { team, ...known(holders.size > 0, unread) };
    const warmCoordinators = (warm.get(team) ?? []).map((soul) => ({ soul, ...soulOf(offers, soul) }));
    return warmCoordinators.length ? { ...row, warmCoordinator: warmCoordinators[0], warmCoordinators } : row;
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
