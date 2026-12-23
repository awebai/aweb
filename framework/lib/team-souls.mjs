/** lib/team-souls.mjs — feature top-level-threads, by team: which souls each team of an organisation offers
 *  may hold top-level threads with the person (`threads.topLevel: true`), from one discovery of the
 *  organisation's directory (its aweb-org.yaml as the workspace value, lib/organisation.mjs), and what of it
 *  was not read. `aweb org check` reads it from this host's cache (lib/org-souls.mjs); a spawn records the
<<<<<<< HEAD
 *  agent's team's (`teamTopLevelThreads` in instance.json), and `oats instance upgrade --members`
 *  (`aweb refresh`) writes it again whenever it changed (lib/instance-upgrade.mjs).
=======
 *  agent's team's (`teamTopLevelThreads` in instance.json). Only the spawn writes it: `oats instance
 *  upgrade --members` (`aweb refresh`) leaves it as it is.
>>>>>>> origin/one-organisation
 *
 *  The aweb client reads `teamTopLevelThreads` beside `topLevelThreads` from the agent's own instance.json:
 *  it refuses a new thread with the person that names no parent only for an agent whose soul says `false`
 *  while its team has a soul that says `true`. No discovery, network or file is touched here: the caller
 *  hands in the discovery it made. */
import { ADMIN } from "./organisation.mjs";
import { memberNameOf, teamKeyOf } from "./teams.mjs";
import { soulHoldsTopLevelThreads } from "./top-level-threads.mjs";

/** For each team but ADMIN that offers a soul, in the order of the workspace's `souls:`:
<<<<<<< HEAD
 *  `{ holders: Set<soul name>, unread: Set<what was not read>, offers: Map<key, what is known of it> }`,
 *  each offer (`<repository name | package id>/<soul>`) with `{ holds }`, whether its soul, which was read, holds
 *  top-level threads, `{ unread }`, the place it may come from that was not read, or `{}`, a place that was read
 *  and has no such soul. A soul of the team that was read and
=======
 *  `{ holders: Set<soul name>, unread: Set<what was not read> }`. A soul of the team that was read and
>>>>>>> origin/one-organisation
 *  says `threads.topLevel: true` is a holder; a place a soul of the team may come from that was not read
 *  (a member not confirmed, or one with a soul skipped; a package the lock does not hold, or one with a
 *  soul skipped) is named in `unread`, as "<repository key> (<reason>)" or "package <id> (<reason>)". */
export function teamSouls(discovery) {
  const workspace = discovery?.workspace ?? {};
  const found = new Map();
  for (const m of discovery?.members || []) if (m.confirmed) for (const s of m.souls || []) found.set(teamKeyOf({ ...s, repoKey: m.key }), s);
  for (const s of discovery?.packageSouls || []) found.set(teamKeyOf(s), s);
  const unreadFrom = new Map();
  const skippedMembers = new Set(discovery?.soulsUnread?.members || []);
  for (const m of discovery?.members || []) {
    if (!m.confirmed) unreadFrom.set(memberNameOf(m.key), `${m.key} (${m.reason ?? "not confirmed"}${m.detail ? `: ${m.detail}` : ""})`);
    else if (skippedMembers.has(m.key)) unreadFrom.set(memberNameOf(m.key), `${m.key} (a soul.yaml there is not valid)`);
  }
  for (const id of discovery?.soulsUnread?.unlocked || []) unreadFrom.set(id, `package ${id} (not locked here)`);
  for (const id of discovery?.soulsUnread?.packages || []) unreadFrom.set(id, `package ${id} (not in this host's cache)`);
  const answer = new Map();
  for (const [key, offer] of Object.entries(workspace.souls || {})) {
    const from = key.slice(0, key.lastIndexOf("/"));
    for (const team of offer?.teams || []) {
      if (team === ADMIN) continue;
<<<<<<< HEAD
      const row = answer.get(team) ?? { holders: new Set(), unread: new Set(), offers: new Map() };
=======
      const row = answer.get(team) ?? { holders: new Set(), unread: new Set() };
>>>>>>> origin/one-organisation
      answer.set(team, row);
      const soul = found.get(key);
      if (soul && soulHoldsTopLevelThreads(soul.definition)) row.holders.add(soul.name);
      else if (!soul && unreadFrom.has(from)) row.unread.add(unreadFrom.get(from));
<<<<<<< HEAD
      row.offers.set(key, soul ? { holds: soulHoldsTopLevelThreads(soul.definition) } : unreadFrom.has(from) ? { unread: unreadFrom.get(from) } : {});
=======
>>>>>>> origin/one-organisation
    }
  }
  return answer;
}

/** The names of the souls team `team` offers whose `threads.topLevel` is `true`, sorted, from `discovery`
 *  of an organisation's directory: `[]` when none of them says so. null when it is not known: the directory
 *  is no organisation's, the file lists no team `team`, or a place a soul of the team may come from was not
 *  read (a list read in part would be a guess). */
export function teamTopLevelThreadsOf(discovery, team) {
  const workspace = discovery?.workspace;
  if (!workspace?.organisation || typeof team !== "string" || !Object.hasOwn(workspace.teams || {}, team) || team === ADMIN) return null;
  const row = teamSouls(discovery).get(team);
  if (!row) return [];
  if (row.unread.size) return null;
  return [...row.holders].sort();
}

/** The record's list (instance.json `teamTopLevelThreads`): an array of soul names, or null when the home
 *  records none or one that is not such an array. */
export const recordedTeamTopLevelThreads = (meta) => (Array.isArray(meta?.teamTopLevelThreads) && meta.teamTopLevelThreads.every((n) => typeof n === "string" && n.length > 0) ? meta.teamTopLevelThreads : null);

/** The record `meta` holding `souls`: an array sets it, null takes it away. */
export function withTeamTopLevelThreads(meta, souls) {
  const { teamTopLevelThreads: _recorded, ...rest } = meta;
  return souls === null ? rest : { ...rest, teamTopLevelThreads: [...souls] };
}

/** Whether two values of the record (arrays, or null for none) say the same. */
export const sameTeamTopLevelThreads = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
