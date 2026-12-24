/** lib/top-level-threads.mjs — feature top-level-threads: whether an agent may hold top-level threads
 *  with the person (threads with no parent thread: its team's coordinator does). It is a fact of the
 *  agent's soul, `threads: { topLevel: true | false }` in its soul.yaml (docs/soul.schema.json refuses any
 *  other value, and any other key under `threads:`). A soul with no `threads.topLevel` says nothing: not
 *  known, never false, so an app falls back to its own rule.
 *
 *  The kernel records the soul's value in the home's instance.json, `topLevelThreads: true | false`, and
 *  only when the soul's file has the key: at spawn, from the soul it spawned, and at `oats instance upgrade
 *  --members` (`aweb refresh`), from the soul the home then records, whenever the record is not that value:
 *  also when the soul did not move, so a refresh is how a home spawned before the feature gets it, and a
 *  soul that drops the key takes the record away (lib/instance-upgrade.mjs). An `oats status --json`
 *  instance row says the record's value, and leaves the field out for a home without a record: not known,
 *  which a client must not read as false (lib/instance-listing.mjs). The kernel enforces nothing by it:
 *  like the colour it is a record in the agent's own home. The aweb client reads it there beside
 *  `teamTopLevelThreads` (lib/team-souls.mjs), and refuses a new thread with the person that names no
 *  parent (`thread_needs_parent`) for an agent whose soul says false while its team has a soul that says
 *  true. A leaf: status loads it.
 *
 *  Feature thread-stays: `threads: { stays: true | false }`, in the same file, says whether an app keeps one
 *  thread of the agent with the person in its list when nothing is owed in it. The kernel records it as
 *  `threadStays` by the same rules, and enforces nothing by it. Without a record it is off (threadStays). */
export const TOP_LEVEL_THREADS_FEATURE = "top-level-threads";
export const THREAD_STAYS_FEATURE = "thread-stays";

/** `threads.stays` of a soul, and its record `threadStays` in a home: each true or false, or null for a soul
 *  without the key and a home without the record; `row`, the field of a status row; and `with`, the record
 *  `meta` holding `value` (null takes it away). */
export const threadStays = {
  declared: (definition) => (typeof definition?.threads?.stays === "boolean" ? definition.threads.stays : null),
  recorded: (meta) => (typeof meta?.threadStays === "boolean" ? meta.threadStays : null),
  row: (meta) => (threadStays.recorded(meta) === null ? {} : { threadStays: meta.threadStays }),
  with: ({ threadStays: _recorded, ...rest }, value) => (value === null ? rest : { ...rest, threadStays: value }),
};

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
