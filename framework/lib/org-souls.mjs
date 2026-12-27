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
 * names each place not read ("<repository key> (<reason>)" or "package <id> (<reason>)"). When the
 * directory cannot be discovered at all: { teams: null, error: { code, message } }.
 *
 * With `missing`, when there is one: each listed soul that is not where a start looks for it (lib/missing-souls.mjs), as
 * `{ team, soul, pointer, line, message }`: the check fails for one. A soul in a place not read is in none.
 *
 * An organisation that lists no repository also gets `defaults: { withoutRepository, unread }`: its default
 * capabilities that a soul from a package starts without (manifest `requiresRepository`, lib/resolve.mjs), and
 * those whose manifest this host has not read, each named with the reason.
 */
import { readFileSync } from "node:fs";
import { discoverOrStandalone, deploymentLock } from "./member-clone.mjs";
import { decodeUtf8, lineAt } from "./canonical-json.mjs";
import { parseConfigData } from "./config-data.mjs";
import { missingSoulLine, missingSouls } from "./missing-souls.mjs";
import { createReadSession, remoteCacheDirOf } from "./remote.mjs";
import { packageDefaultManifest } from "./resolve.mjs";
import { teamSouls } from "./team-souls.mjs";
import { loadLocal } from "./workspace.mjs";

export async function orgSouls(dir) {
  const session = createReadSession({ offline: true, readOnly: true });
  let discovery, defaults, missing;
  try {
    const { local, path } = loadLocal(dir);
    if (typeof local.organisation !== "string") return unknown("E_ORG_INVALID", `${dir} holds no aweb-org.yaml`);
    const lock = deploymentLock(local.organisation), remoteOptions = { session, cacheDir: remoteCacheDirOf(process.env) };
    discovery = await discoverOrStandalone(local, { lock, remoteOptions });
    defaults = await defaultsOf(discovery, { lock, remoteOptions });
    missing = inFile((await missingSouls(discovery, { remoteOptions })).filter((m) => m.state !== "unread"), readFileSync(path));
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return unknown(e.code, e.message);
    throw e;
  } finally { await session.close(); }
  return { teams: teamsOf(discovery), ...(missing.length ? { missing } : {}), ...(defaults ? { defaults } : {}) };
}

/** Each soul of `missing`, at its place in the file `bytes`. */
function inFile(missing, bytes) {
  const { value, origins } = parseConfigData(bytes, { format: "yaml" }), source = decodeUtf8(bytes);
  return missing.map((m) => {
    const index = value.teams[m.team].souls.findIndex((soul) => soul.split("/").pop() === m.soul);
    const pointer = `/teams/${m.team}/souls/${index}`, span = origins[pointer]?.span;
    return { team: m.team, soul: m.soul, pointer, line: span ? lineAt(source, span.start) : null, message: missingSoulLine(m) };
  });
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
 *  (lib/team-souls.mjs teamSouls). */
function teamsOf(discovery) {
  const answer = teamSouls(discovery);
  return Object.keys(discovery.workspace.teams || {}).filter((team) => answer.has(team)).map((team) => {
    const { holders, unread } = answer.get(team);
    if (holders.size) return { team, topLevelThreads: true };
    return unread.size ? { team, topLevelThreads: null, unread: [...unread].sort() } : { team, topLevelThreads: false };
  });
}
