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
 */
import { discoverOrStandalone, deploymentLock } from "./member-clone.mjs";
import { ADMIN } from "./organisation.mjs";
import { createReadSession, remoteCacheDirOf } from "./remote.mjs";
import { memberNameOf, teamKeyOf } from "./teams.mjs";
import { soulHoldsTopLevelThreads } from "./top-level-threads.mjs";
import { loadLocal } from "./workspace.mjs";

export async function orgSouls(dir) {
  const session = createReadSession({ offline: true, readOnly: true });
  let discovery;
  try {
    const { local } = loadLocal(dir);
    if (typeof local.organisation !== "string") return unknown("E_ORG_INVALID", `${dir} holds no aweb-org.yaml`);
    discovery = await discoverOrStandalone(local, { lock: deploymentLock(local.organisation), remoteOptions: { session, cacheDir: remoteCacheDirOf(process.env) } });
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return unknown(e.code, e.message);
    throw e;
  } finally { await session.close(); }
  return { teams: teamsOf(discovery) };
}

const unknown = (code, message) => ({ teams: null, error: { code, message } });

/** Each team's answer, from the workspace's `souls:` (lib/organisation.mjs organisationWorkspace: each key
 *  `<repository name | package id>/<soul>`, with the teams that offer it) and what the discovery read. */
function teamsOf(discovery) {
  const workspace = discovery.workspace;
  const found = new Map();
  for (const m of discovery.members || []) if (m.confirmed) for (const s of m.souls || []) found.set(teamKeyOf({ ...s, repoKey: m.key }), s);
  for (const s of discovery.packageSouls || []) found.set(teamKeyOf(s), s);
  // Why a place a soul may come from was not read: a member not confirmed, or one with a soul skipped; a
  // package the lock does not hold, or one with a soul skipped.
  const unreadFrom = new Map();
  const skippedMembers = new Set(discovery.soulsUnread?.members || []);
  for (const m of discovery.members || []) {
    if (!m.confirmed) unreadFrom.set(memberNameOf(m.key), `${m.key} (${m.reason ?? "not confirmed"}${m.detail ? `: ${m.detail}` : ""})`);
    else if (skippedMembers.has(m.key)) unreadFrom.set(memberNameOf(m.key), `${m.key} (a soul.yaml there is not valid)`);
  }
  for (const id of discovery.soulsUnread?.unlocked || []) unreadFrom.set(id, `package ${id} (not locked here)`);
  for (const id of discovery.soulsUnread?.packages || []) unreadFrom.set(id, `package ${id} (not in this host's cache)`);
  const answer = new Map();
  for (const [key, offer] of Object.entries(workspace.souls || {})) {
    const from = key.slice(0, key.lastIndexOf("/"));
    for (const team of offer.teams || []) {
      if (team === ADMIN) continue;
      const row = answer.get(team) ?? { holds: false, unread: new Set() };
      answer.set(team, row);
      const soul = found.get(key);
      if (soul && soulHoldsTopLevelThreads(soul.definition)) row.holds = true;
      else if (!soul && unreadFrom.has(from)) row.unread.add(unreadFrom.get(from));
    }
  }
  return Object.keys(workspace.teams || {}).filter((team) => answer.has(team)).map((team) => {
    const { holds, unread } = answer.get(team);
    if (holds) return { team, topLevelThreads: true };
    return unread.size ? { team, topLevelThreads: null, unread: [...unread].sort() } : { team, topLevelThreads: false };
  });
}
