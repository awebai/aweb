/** lib/top-level-threads.mjs — feature top-level-threads: whether an agent may hold top-level threads
 *  with the person (threads with no parent thread: its team's coordinator does). It is a fact of the
 *  agent's soul, `threads: { topLevel: true | false }` in its soul.yaml (docs/soul.schema.json refuses any
 *  other value, and any other key under `threads:`). A soul with no `threads.topLevel` says nothing: not
 *  known, never false, so an app falls back to its own rule.
 *
 *  The kernel records the soul's value in the home's instance.json, `topLevelThreads: true | false`, and
<<<<<<< HEAD
 *  only when the soul's file has the key: at spawn, from the soul it spawned, and at `oats instance upgrade
 *  --members` (`aweb refresh`), from the soul the home then records, whenever the record is not that value:
 *  also when the soul did not move, so a refresh is how a home spawned before the feature gets it, and a
 *  soul that drops the key takes the record away (lib/instance-upgrade.mjs). An `oats status --json`
=======
 *  only when the soul's file has the key: at spawn, from the soul it spawned. An `oats status --json`
>>>>>>> origin/one-organisation
 *  instance row says the record's value, and leaves the field out for a home without a record: not known,
 *  which a client must not read as false (lib/instance-listing.mjs). The kernel enforces nothing by it:
 *  like the colour it is a record in the agent's own home. The aweb client reads it there beside
 *  `teamTopLevelThreads` (lib/team-souls.mjs), and refuses a new thread with the person that names no
 *  parent (`thread_needs_parent`) for an agent whose soul says false while its team has a soul that says
 *  true. A leaf: status loads it. */
export const TOP_LEVEL_THREADS_FEATURE = "top-level-threads";

/** Whether a soul definition (a soul.yaml value) says its agents may hold top-level threads. */
export const soulHoldsTopLevelThreads = (definition) => definition?.threads?.topLevel === true;

/** What a soul definition says: true or false when its file has `threads.topLevel`, else null (not known). */
export const declaredTopLevelThreads = (definition) => (typeof definition?.threads?.topLevel === "boolean" ? definition.threads.topLevel : null);

/** The instance record's (instance.json) value: true or false, or null when it records none (a home
 *  spawned before the feature, or a value that is not a boolean). */
export const recordedTopLevelThreads = (meta) => (typeof meta?.topLevelThreads === "boolean" ? meta.topLevelThreads : null);

/** A status row's field for the record `meta`: `{ topLevelThreads }` when it records a value, else nothing. */
export function topLevelThreadsRow(meta) {
  const value = recordedTopLevelThreads(meta);
  return value === null ? {} : { topLevelThreads: value };
}

/** The record `meta` holding `value`: true or false sets it, null takes it away. */
export function withTopLevelThreads(meta, value) {
  const { topLevelThreads: _recorded, ...rest } = meta;
  return value === null ? rest : { ...rest, topLevelThreads: value };
}
