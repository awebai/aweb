/**
 * Write verbs for `awork`. `<person>` is a slug (`per-ben`) or its short form (`ben`).
 *
 * On a Task or a Project that is there, only the key of its holder writes (`assertHolder`). What
 * everybody may do: `add`, `note`, `propose-next`, `propose`, `confirm`, `refuse`, `decide`, `idea`,
 * `goal`, `pause` and `resume` of an Area, and `set --owner --by-decision`. One write reaches the
 * Tasks of other persons on purpose: when a thing closes, each Task that waited only for it stops
 * to wait (`setFreeWaitingTasks`).
 *
 *   awork project add --area <area> "<name>" [--owner <person>] [--outcome "<what done looks like>"] [--hosted] [--body "<text>" | --body-file <file|->]
 *   awork pause <project|area> --why "<words>"
 *   awork resume <project|area> [--why "<words>"]
 *   awork add (--project <project> | --area <area>) "<what>" [--area <area>] [--owner <person>] [--for <person>|agent] [--kind <kind>] [--due <YYYY-MM-DD>] [--remind-at <ISO datetime>] [--hosted] [--from <note> [--at "<place>"]] [--urgent --said "<words>" [--on <YYYY-MM-DD>]] [--body "<text>" | --body-file <file|->]
 *     (held by the person of the key, or by --owner)
 *   awork next <task>
 *   awork propose-next <task>    (everybody else)
 *   awork start <task> [--take-over]   (only once; --take-over: another agent of the same person
 *     takes a Task that is started and not done)
 *   awork note <task> "<one line>"     (on a Task of any person; its text does not change)
 *   awork done <task> --proof <link> [--proof <link> ...]
 *     (refused while the Task's plan has open lines, `- [ ]` or `- [~]`)
 *   awork done <project>
 *   awork wait <task> --on <task|project|person> [--on ...] --why "<words>"
 *   awork wait <project> --on <project> [--on ...] --why "<words>"
 *   awork free <task|project> [--on <thing>]
 *   awork set <task> [--due <YYYY-MM-DD>|none] [--remind-at <ISO datetime>|none] [--kind <kind>] [--for <person>|agent] [--project <project>|none] [--from <note> [--at "<place>"]]
 *   awork set <task|project> --owner <person>    (its holder hands it over)
 *   awork set <task|project> --owner <person> --by-decision <decision>
 *     (the holder is away: any person moves it, with a decision of two persons that gives exactly
 *     it to exactly that person)
 *   awork set <task|project> --hosted yes|no
 *     (it belongs to the hosted service: the mark of the person who holds that service, on what they
 *     hold. A Task in such a Project belongs to it too. No decision moves it: its holder hands it
 *     over, to a person who holds that service, or after the mark is off. `--hosted` with `add` and
 *     `project add` sets the mark from the start)
 *   awork propose --part <product|hosted> [--standing] --about <project|area|task> [--move-to <person>] [--replaces <decision>] --date <YYYY-MM-DD> --words "<words>" --means "<one line>" --source "<source>" [--body "<text>" | --body-file <file|->]
 *     (a proposal with the first yes: that of the person of the key; the text says what the second
 *     person needs to answer: Why, Plan, With a no. --move-to, only for the part product: the
 *     decision gives that Task or Project to that person. --replaces: a yes also ends that decision)
 *   awork confirm <proposal> [--said "<words>"] [--where "<where>"]
 *     (the yes of another person; it is a decision when the part's rule is met)
 *   awork refuse <proposal> --said "<words>" [--where "<where>"]
 *   awork decide --part <hosted|team> [--standing] --about <project|area|task> --date <YYYY-MM-DD> --words "<words>" --means "<one line>" --source "<source>" [--body "<text>" | --body-file <file|->] [--replaces <decision>]
 *     (in one step, only where the yes of one person is enough. The part team: about an Area, or
 *     about a Task or a Project that the person holds, or a Task that they added)
 *   awork drop <task|project> --why "<words>"
 *   awork text <task|project> [--name "<what>"] [--outcome "<what done looks like>"] [--body "<text>" | --body-file <file|->] [--mark <mark>]
 *     (works on a done Task too: it changes the text, never the status)
 *   awork step <task> "<title>" [--about "<description>"] [--under "<step title>"]
 *     (adds one open step to the Task's plan, `plan.ts`; every other word of the text stays)
 *   awork urgent <task|project> --said "<words>" [--on <YYYY-MM-DD>]
 *   awork urgent <task|project> --off --said "<words>"
 *   awork idea add (--project <project> | --area <area>) "<the idea>" --where "<where>" [--by <person>|<ag-agent>] [--on <YYYY-MM-DD>] [--body "<more>" | --body-file <file|->]
 *   awork goal add "<name>" --area <area> --said "<words>" --where "<where>" [--on <YYYY-MM-DD>] [--project <p> ...] [--task <t> ...]
 *   awork goal link <goal> (--project <p> | --task <t>) [...]
 *   awork goal unlink <goal> (--project <p> | --task <t>) [...]
 *   awork goal drop <goal> --said "<words>" [--on <YYYY-MM-DD>]
 *
 * Every write goes to `main` through stored mutation queries, with the key of a person. The
 * server says whose key it is (`WorkClient.me`), and no flag can say another.
 *
 * Other persons write at the same moment from other machines. So a write that rests on a read
 * goes through `WorkClient.atOnce`.
 */
import { readFileSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { dayOf } from './day.ts';
import { RefusedWithWays, WorkClient, WorkError, UsageError, normalizeIso, utcIso, type Params, type PersonRow } from './client.ts';
import type { CommandOutput } from './commands.ts';
import { defaultEnvFile } from './env.ts';
import { detectAgent, detectRole } from './log.ts';
import { notPlain } from './plain.ts';
import {
  addPlanStep,
  checkStepAbout,
  checkStepTitle,
  lostOpenSteps,
  textMark,
  type NewStep,
  type PlanChange,
} from './plan.ts';
import { EXIT_OK } from './verbs.ts';
import { dateFromProposalSlug, extractAreaMovedInto, normalizeAreaInput } from './work.ts';

export const WORK_WRITE_VERBS = [
  'project',
  'idea',
  'goal',
  'pause',
  'resume',
  'start',
  'done',
  'wait',
  'free',
  'add',
  'set',
  'next',
  'propose-next',
  'note',
  'decide',
  'propose',
  'confirm',
  'refuse',
  'drop',
  'text',
  'step',
  'urgent',
] as const;

export type WorkWriteVerb = (typeof WORK_WRITE_VERBS)[number];

const WRITE_VERB_SET: ReadonlySet<string> = new Set(WORK_WRITE_VERBS);

export function isWorkWriteVerb(word: string | undefined): word is WorkWriteVerb {
  return word !== undefined && WRITE_VERB_SET.has(word);
}

/** Task `kind` enum values from `graph/schema.pg` of the base. */
export const TASK_KINDS = [
  'action',
  'research',
  'decision',
  'reminder',
  'admin',
  'errand',
  'conversation',
  'chore',
  'activity',
] as const;
export type TaskKind = (typeof TASK_KINDS)[number];
const TASK_KIND_SET: ReadonlySet<string> = new Set(TASK_KINDS);

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_TZ_RE =
  /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?(Z|([+-])(\d{2}):(\d{2}))$/;
const ISO_DATETIME_NO_TZ_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;

export function isValidIsoDate(value: string): boolean {
  if (!ISO_DATE_RE.test(value)) return false;
  const [yStr, mStr, dStr] = value.split('-');
  const y = Number(yStr);
  const m = Number(mStr);
  const d = Number(dStr);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

/**
 * Validate an ISO-8601 DateTime that includes an explicit timezone offset or `Z`,
 * and normalize missing seconds (`HH:MM` -> `HH:MM:00`) for Omnigraph DateTime.
 */
export function parseIsoDateTimeWithTz(verbLabel: string, value: string): string {
  const prefix = `awork ${verbLabel}`;
  if (ISO_DATETIME_NO_TZ_RE.test(value)) {
    throw new UsageError(
      `${prefix}: --remind-at requires a time zone offset (e.g. +00:00) or Z (got "${value}").`,
    );
  }
  const m = ISO_DATETIME_TZ_RE.exec(value);
  if (!m) {
    throw new UsageError(
      `${prefix}: --remind-at must be an ISO datetime with a time zone offset or Z (got "${value}").`,
    );
  }
  const datePart = m[1]!;
  const hour = Number(m[2]);
  const minute = Number(m[3]);
  const second = m[4] !== undefined ? Number(m[4]) : 0;
  const frac = m[5];
  const tz = m[6]!;
  if (!isValidIsoDate(datePart) || hour > 23 || minute > 59 || second > 59) {
    throw new UsageError(`${prefix}: invalid --remind-at datetime "${value}".`);
  }
  if (tz !== 'Z') {
    const offH = Number(m[8]);
    const offM = Number(m[9]);
    if (offH > 23 || offM > 59) {
      throw new UsageError(`${prefix}: invalid --remind-at timezone offset "${value}".`);
    }
  }
  if (Number.isNaN(Date.parse(value))) {
    throw new UsageError(`${prefix}: invalid --remind-at datetime "${value}".`);
  }
  const secStr = m[4] ?? '00';
  const fracStr = frac !== undefined ? `.${frac}` : '';
  return `${datePart}T${m[2]}:${m[3]}:${secStr}${fracStr}${tz}`;
}

export function appendBodyLine(existing: unknown, line: string): string {
  const base =
    typeof existing === 'string' && existing.trim().length > 0
      ? existing.replace(/\r?\n+$/, '')
      : '';
  return base ? `${base}\n${line}` : line;
}

export function hasPathInGraph(adj: ReadonlyMap<string, readonly string[]>, start: string, target: string): boolean {
  if (start === target) return true;
  const visited = new Set<string>([start]);
  const queue: string[] = [start];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const next of adj.get(cur) ?? []) {
      if (next === target) return true;
      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
      }
    }
  }
  return false;
}

export interface RawAreaRow {
  slug: string;
  name: string;
  kind?: string;
  status?: string;
  repos?: string[];
  brief?: string;
  body?: string;
}

export interface RawTaskRow {
  slug: string;
  name: string;
  status: string;
  doer?: string;
  kind?: string;
  due?: unknown;
  original_due?: unknown;
  remind_at?: unknown;
  completed_on?: unknown;
  hosted?: boolean;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  waiting_on?: string;
  produced?: string[];
  part?: string;
  standing?: boolean;
  /** On a proposed decision: the person that its Task or Project goes to. */
  move_to?: string;
  /** On a proposed decision: the decision that ends when this one is made. */
  replaces?: string;
  /** The agent that started it. While the Task is open, that agent holds it, also in a wait. */
  started_by?: string;
  brief?: string;
  body?: string;
}

export interface RawProjectRow {
  slug: string;
  name: string;
  status: string;
  outcome?: string;
  finished?: unknown;
  hosted?: boolean;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  brief?: string;
  body?: string;
}

export interface RawGoalRow {
  slug: string;
  name: string;
  status: string;
  why?: string;
  target?: string;
  due?: unknown;
  achieved_on?: unknown;
  said_words?: string;
  said_on?: unknown;
  said_where?: string;
  said_via?: string;
  brief?: string;
  body?: string;
}

// ── Persons, who writes, paused Areas, slug generation ───────────────────────

const OTHER_KIND = /^(?:area|goal|proj|task|nt|ag)-/;

/** The person's slug that a word gives (`ben`, `per-ben`), or null when it names another kind of thing. */
export function personSlugOf(raw: string): string | null {
  const word = raw.trim().toLowerCase();
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(word) || OTHER_KIND.test(word)) return null;
  return word.startsWith('per-') ? word : `per-${word}`;
}

async function findPerson(client: WorkClient, raw: string): Promise<PersonRow | null> {
  const slug = personSlugOf(raw);
  return slug ? ((await client.storedRows<PersonRow>('person', { slug }))[0] ?? null) : null;
}

export async function personOrRefuse(client: WorkClient, label: string, raw: string): Promise<PersonRow> {
  const person = await findPerson(client, raw);
  if (person) return person;
  const all = await client.storedRows<PersonRow>('work_persons');
  throw new WorkError(`${label}: no person "${raw}" in the base. Persons: ${all.map((p) => p.slug).join(', ')}`);
}

/** The kinds that one person holds. */
type HeldKind = 'task' | 'project';

/** The person who holds a Task or a Project: every write that makes or moves one gives it exactly one. */
async function holderOf(client: WorkClient, label: string, kind: HeldKind, slug: string): Promise<PersonRow> {
  const [row] = await client.storedRows<{ person: string; person_name: string }>(`work_${kind}_holder`, { [kind]: slug });
  if (!row) throw new WorkError(`${label}: ${slug} has no holder in the base, so nobody can write on it. The admin of the base repairs that.`);
  return { slug: row.person, name: row.person_name };
}

/** The refusal of a write with another person's key: what this person can do instead, one way in a line. */
function notTheHolder(kind: HeldKind, slug: string, holder: PersonRow): string[] {
  const head = `${slug} is held by ${named(holder)}. Only the holder's key writes on it. What you can do:`;
  if (slug.startsWith(PROPOSAL)) {
    return [head, `  awork note ${slug} "<one line>"          add a line for the holder`, `  awork confirm ${slug}   or   awork refuse ${slug} --said "<words>"`];
  }
  const own =
    kind === 'task'
      ? [`  awork note ${slug} "<one line>"          add a line for the holder`, `  awork propose-next ${slug}               propose that it is next`]
      : [`  awork add --project ${slug} "<what>" --owner ${holder.slug}   add a Task for the holder`];
  return [
    head,
    ...own,
    `  the holder hands it over:               awork set ${slug} --owner <person>`,
    '  the holder is away: a decision of two moves it:',
    `    awork propose --part product --about ${slug} --move-to <person> ...   then a second person's   awork confirm <proposal>`,
    `    awork set ${slug} --owner <person> --by-decision <decision>`,
  ];
}

/**
 * The one guard of every verb that writes on a Task or a Project: the key must be its holder's.
 * A verb that writes through `atOnce` calls it in there, so a hand-over in between is seen.
 */
async function assertHolder(ctx: Pick<WorkWriteContext, 'client' | 'me'>, label: string, kind: HeldKind, slug: string): Promise<PersonRow> {
  const holder = await holderOf(ctx.client, label, kind, slug);
  if (holder.slug !== ctx.me.slug) throw new RefusedWithWays(notTheHolder(kind, slug, holder));
  return holder;
}

/** The one person whose yes decides for the part `hosted`: `Person.holds_hosted` in the base. */
async function hostedHolder(client: WorkClient, label: string): Promise<PersonRow> {
  const holders = (await client.storedRows<PersonRow>('work_persons')).filter((p) => p.holds_hosted === true);
  if (holders.length !== 1) {
    throw new WorkError(`${label}: the base must name one person who holds the hosted service (Person.holds_hosted); it names ${holders.length}.`);
  }
  return holders[0]!;
}

/**
 * What makes a thing one of the hosted service: its own mark (then its own slug), or the mark of a
 * Project that a Task is in. Null when it is none.
 */
async function hostedBy(client: WorkClient, kind: HeldKind, slug: string): Promise<string | null> {
  const [thing] = await client.storedRows<{ hosted?: boolean }>(kind, { slug });
  if (thing?.hosted === true) return slug;
  if (kind === 'project') return null;
  const projects = await client.storedRows<{ slug: string; hosted?: boolean }>('work_task_projects', { task: slug });
  return projects.find((p) => p.hosted === true)?.slug ?? null;
}

/** Puts a Task into a Project. The Project's mark is read in the same step: it can be a new one. */
async function joinProject(client: WorkClient, label: string, task: string, project: string, holder: () => Promise<PersonRow>): Promise<void> {
  await client.atOnce(async (at) => {
    const { slug } = await holder();
    if ((await hostedBy(client, 'project', project)) !== null) await assertHoldsHosted(client, label, project, await personOrRefuse(client, label, slug));
    await client.invokeMutation('link_task_for_project', { task, project }, at);
  });
}

/** A decision moves nothing of the hosted service: the person who holds it hands it over. */
async function assertMovable(client: WorkClient, label: string, kind: HeldKind, slug: string): Promise<void> {
  if ((await hostedBy(client, kind, slug)) === null) return;
  const holder = await holderOf(client, label, kind, slug);
  throw new WorkError(`${label}: refused: ${slug} belongs to the hosted service: only ${named(holder)} hands it over.`);
}

/** What belongs to the hosted service is held by the person who holds that service. */
async function assertHoldsHosted(client: WorkClient, label: string, what: string, holder: PersonRow): Promise<void> {
  if (holder.holds_hosted === true) return;
  const wanted = await hostedHolder(client, label);
  throw new WorkError(`${label}: refused: ${what} belongs to the hosted service, so ${named(wanted)} holds it, not ${named(holder)}: --owner ${wanted.slug}`);
}

const named = (p: PersonRow): string => `${p.name} (${p.slug})`;

/** Who wrote a line: the person of the key, and the agent that wrote for them, if one did. */
export function byLabel(ctx: Pick<WorkWriteContext, 'me' | 'env' | 'secretTokens'>): string {
  const agent = callerAgentIdentity(ctx.env, ctx.secretTokens);
  return agent ? `${ctx.me.slug} through ${agent.name}` : ctx.me.slug;
}

/**
 * For a verb that writes more than one time: each of its writes lands only while the key is the
 * holder's. A hand-over between two of them stops the rest, and what is written stays: `awork wait`
 * on two things can leave one of the two links. The new holder sees it and can `awork free` it.
 */
function holderWrites(ctx: WorkWriteContext, label: string, kind: HeldKind, slug: string): (name: string, params: Params) => Promise<void> {
  return (name, params) =>
    ctx.client.atOnce(async (at) => {
      await assertHolder(ctx, label, kind, slug);
      await ctx.client.invokeMutation(name, params, at);
    });
}

/** What a decision with `move_to` does, in the words that a proposal shows. */
export const movesLine = (slug: string, person: string): string => `moves ${slug} to ${person}`;
/** The same for a decision that ends another one. */
export const replacesLine = (decision: string): string => `replaces ${decision}`;

/** The name that a started Task keeps: the agent's, or the person's when no agent calls. */
function starterName(ctx: WorkWriteContext): string {
  return detectAgent(ctx.env, ctx.secretTokens) ?? ctx.me.slug;
}

/** How the slug of a proposed decision starts. */
const PROPOSAL = 'task-proposal-';

/** A proposal opens and closes only by a yes or a no: no other verb may move it. */
function assertNotProposal(verb: string, slug: string): void {
  if (slug.startsWith(PROPOSAL)) {
    throw new WorkError(`awork ${verb}: refused: ${slug} is a decision proposal; it waits for a yes or a no: awork confirm | awork refuse.`);
  }
}

/** What to do instead of a write that is refused: a new Task only when no open one holds the thing. */
function searchFirst(whenOneHoldsIt: string, home: string): string {
  return `Search first: awork find "<words>" --open. When a Task holds it, ${whenOneHoldsIt}; only when none does, make one: awork add ${home} "<what>"`;
}

/** Refuse `awork start` and `awork next` on a Task whose Area is paused. */
async function assertTaskNotInPausedArea(
  client: WorkClient,
  targetAreas: readonly string[],
): Promise<void> {
  if (targetAreas.length === 0) return;
  const areas = await client.storedRows<RawAreaRow>('work_product_areas');
  const paused = areas.find((a) => targetAreas.includes(a.slug) && a.status === 'paused');
  if (paused) {
    throw new WorkError(`Area ${paused.slug} is paused; resume it first.`);
  }
}

/**
 * The Agent `ag-<role>` of the agent that calls, from the variables that `log.ts` names: for the
 * record, never a right.
 */
export function callerAgentIdentity(
  env: NodeJS.ProcessEnv,
  secretTokens?: readonly (string | undefined)[],
): { slug: string; name: string } | null {
  const role = detectRole(env, secretTokens);
  const clean = role?.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
  return role && clean ? { slug: `ag-${clean}`, name: role } : null;
}

async function unknownOrArchivedAreaError(
  client: WorkClient,
  verbLabel: string,
  areaInput: string,
  normalized: string,
  allAreas: readonly RawAreaRow[],
): Promise<WorkError> {
  const direct = (await client.storedRows<RawAreaRow>('work_area', { slug: normalized }))[0];
  if (direct && direct.status === 'archived') {
    const movedInto = extractAreaMovedInto(direct.body);
    if (movedInto) {
      return new WorkError(
        `awork ${verbLabel}: ${direct.name} (${direct.slug}) is archived; moved into ${movedInto} (use --area ${movedInto.replace(/^area-/, '')}).`,
      );
    }
    return new WorkError(`awork ${verbLabel}: ${direct.name} (${direct.slug}) is archived.`);
  }
  const available = allAreas.map((a) => a.slug.replace(/^area-/, '')).join(', ');
  return new WorkError(`awork ${verbLabel}: unknown Area "${areaInput}". Areas: ${available}`);
}

/** Run one step of a multi-mutation verb; on error, report every step that already landed. */
export async function runStep(completed: string[], label: string, fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
    completed.push(label);
  } catch (err) {
    const base = err instanceof Error ? err.message : String(err);
    const donePart = completed.length > 0 ? ` (completed before failure: ${completed.join(', ')})` : '';
    throw new WorkError(`${base}${donePart}`);
  }
}

export async function ensureAgent(client: WorkClient, agent: { slug: string; name: string }): Promise<void> {
  const existing = await client.storedRows<{ slug: string }>('work_agent', { slug: agent.slug });
  if (existing.length > 0) return;
  await client.invokeMutation('add_agent', { slug: agent.slug, name: agent.name });
}

export function slugifyWords(text: string, maxWords = 5): string {
  const words = text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, maxWords);
  return words.length > 0 ? words.join('-') : 'item';
}

export function nextTaskSlug(projectSlug: string, existingTaskSlugs: readonly string[]): string {
  const prefixMatch = /^proj-([a-z]+\d+)(?:-|$)/i.exec(projectSlug);
  let prefix = prefixMatch ? `task-${prefixMatch[1]!.toLowerCase()}` : `task-${projectSlug.replace(/^proj-/, '')}`;

  let maxNum = 0;
  for (const s of existingTaskSlugs) {
    if (s.startsWith('task-proposal-') || s.startsWith('task-ask-')) continue;
    const m = /^(task-[a-z0-9-]+)-(\d+)$/.exec(s);
    if (!m) continue;
    if (prefixMatch) {
      if (m[1] === prefix) maxNum = Math.max(maxNum, Number(m[2]));
    } else {
      prefix = m[1]!;
      maxNum = Math.max(maxNum, Number(m[2]));
    }
  }
  const existing = new Set(existingTaskSlugs);
  let next = maxNum + 1;
  while (existing.has(`${prefix}-${String(next).padStart(2, '0')}`)) {
    next += 1;
  }
  return `${prefix}-${String(next).padStart(2, '0')}`;
}

/** The next number that no Task has: `next` gives it from the slugs that are known. */
export async function freeTaskSlug(client: WorkClient, known: string[], next: (known: readonly string[]) => string): Promise<string> {
  for (;;) {
    const candidate = next(known);
    if ((await client.storedRows<{ slug: string }>('task', { slug: candidate })).length === 0) return candidate;
    known.push(candidate);
  }
}

function nextStandaloneTaskSlug(prefix: string, existingTaskSlugs: readonly string[]): string {
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`^${escaped}-(\\d+)$`);
  let maxNum = 0;
  const existing = new Set<string>();
  for (const s of existingTaskSlugs) {
    existing.add(s);
    const m = re.exec(s);
    if (m) maxNum = Math.max(maxNum, Number(m[1]));
  }
  let next = maxNum + 1;
  while (existing.has(`${prefix}-${String(next).padStart(2, '0')}`)) {
    next += 1;
  }
  return `${prefix}-${String(next).padStart(2, '0')}`;
}

async function loadTaskAreasAndProjects(
  client: WorkClient,
  taskSlug: string,
): Promise<{ areas: string[]; projects: string[]; productProjects: string[] }> {
  const [directAreas, taskProjects] = await Promise.all([
    client.storedRows<{ area: string }>('work_task_area_slugs', { task: taskSlug }),
    client.storedRows<{ slug: string; name: string }>('work_task_projects', { task: taskSlug }),
  ]);
  const areaSet = new Set<string>(directAreas.map((r) => r.area));
  const projects = taskProjects.map((p) => p.slug);
  let productProjects: string[] = [];
  if (projects.length > 0) {
    const projAreaBatches = await Promise.all(
      projects.map((project) => client.storedRows<{ area: string }>('work_project_area_slugs', { project })),
    );
    for (const batch of projAreaBatches) {
      for (const r of batch) areaSet.add(r.area);
    }
    productProjects = projects.filter((_, i) => projAreaBatches[i]!.length > 0);
  }
  return { areas: [...areaSet], projects, productProjects };
}

/** The holder's Task waits for nobody any more: it is started, done or dropped. */
async function clearWaitingState(ctx: WorkWriteContext, label: string, task: RawTaskRow): Promise<void> {
  const write = holderWrites(ctx, label, 'task', task.slug);
  const waitsOn = await ctx.client.storedRows<{ person: string }>('work_task_waiting_persons', { task: task.slug });
  for (const { person } of waitsOn) {
    await write('remove_task_waiting_on', { task: task.slug, person });
  }
  if (typeof task.waiting_on === 'string' && task.waiting_on.trim().length > 0) {
    await write('set_task_waiting_on', { slug: task.slug, waiting_on: null });
  }
}

export function isoOrNull(value: unknown): string | null {
  const norm = normalizeIso(value);
  return typeof norm === 'string' && norm.trim().length > 0 ? norm.trim() : null;
}

const isClosed = (status: string): boolean => ['done', 'cancelled', 'completed', 'abandoned'].includes(status);

/**
 * End the wait of a Task that is `waiting` when nothing open holds it back any more, and return its
 * status. A Task that an agent started goes back to that agent (`in_progress`), any other to `next`;
 * never one from `inbox` or `someday`, because `next` is the holder's word. The links to blockers
 * that are closed stay. The look and the write are one step, so a wait that another person adds at
 * the same moment is not lost. `guard` is for a verb of the holder: it can refuse the write.
 */
async function endWaitWhenFree(client: WorkClient, slug: string, guard?: () => Promise<unknown>): Promise<string> {
  return client.atOnce(async (at) => {
    await guard?.();
    const task = await readTaskNow(client, 'awork', slug);
    const [taskDeps, projDeps, waitsOn] = await Promise.all([
      client.storedRows<{ status: string }>('task_dependencies', { slug }),
      client.storedRows<{ status: string }>('work_task_project_deps_for', { task: slug }),
      client.storedRows<{ person: string }>('work_task_waiting_persons', { task: slug }),
    ]);
    if (waitsOn.length > 0 || [...taskDeps, ...projDeps].some((d) => !isClosed(d.status))) return task.status;
    const status = task.status !== 'waiting' ? task.status : task.started_by ? 'in_progress' : 'next';
    if (status !== task.status || task.waiting_on?.trim()) {
      await client.invokeMutation('set_task_waiting', { slug, waiting_on: null, status }, at);
    }
    return status;
  });
}

/**
 * Build a unified dependency graph across open Task->Task, Task->Project,
 * Project->Project, and Project->(open Task) edges so cycle checks catch both
 * same-kind cycles and cross-kind deadlocks (e.g. T in P1 waits on P2 while P2 waits on P1).
 *
 * Note: backed by bounded stored queries (`work_task_deps`/`work_task_project_deps`/
 * `work_project_tasks` limit 1000, `work_project_deps` limit 500); if any hits its cap,
 * edges beyond the cap are not traversed.
 */
export async function buildWorkDependencyGraph(client: WorkClient): Promise<Map<string, string[]>> {
  const [taskDeps, taskProjDeps, projDeps, projTasks] = await Promise.all([
    client.storedRows<{ task: string; blocker: string; blocker_status?: string }>('work_task_deps'),
    client.storedRows<{ task: string; blocker: string; blocker_status?: string }>('work_task_project_deps'),
    client.storedRows<{ project: string; blocker: string; blocker_status?: string }>('work_project_deps'),
    client.storedRows<{ slug: string; project: string; status: string }>('work_project_tasks'),
  ]);
  const adj = new Map<string, string[]>();
  const addEdge = (from: string, to: string): void => {
    const list = adj.get(from) ?? [];
    list.push(to);
    adj.set(from, list);
  };
  for (const d of taskDeps) {
    if (d.blocker_status === 'done' || d.blocker_status === 'cancelled') continue;
    addEdge(d.task, d.blocker);
  }
  for (const d of taskProjDeps) {
    if (d.blocker_status === 'completed' || d.blocker_status === 'abandoned') continue;
    addEdge(d.task, d.blocker);
  }
  for (const d of projDeps) {
    if (d.blocker_status === 'completed' || d.blocker_status === 'abandoned') continue;
    addEdge(d.project, d.blocker);
  }
  for (const t of projTasks) {
    if (t.status === 'done' || t.status === 'cancelled') continue;
    addEdge(t.project, t.slug);
  }
  return adj;
}

/** End the wait of each Task, of any person, whose last open blocker just closed, and return those Tasks. */
export async function setFreeWaitingTasks(
  client: WorkClient,
  finishedKind: 'Task' | 'Project',
  finishedSlug: string,
): Promise<string[]> {
  const dependents =
    finishedKind === 'Task'
      ? await client.storedRows<{ slug: string; name: string; status: string }>('work_tasks_waiting_for_task', {
          blocker: finishedSlug,
        })
      : await client.storedRows<{ slug: string; name: string; status: string }>('work_tasks_waiting_for_project', {
          project: finishedSlug,
        });

  const freed: string[] = [];
  for (const dep of dependents) {
    if (dep.status === 'waiting' && (await endWaitWhenFree(client, dep.slug)) !== 'waiting') freed.push(dep.slug);
  }
  freed.sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
  return freed;
}

/** A Task's source is a decision or an idea of this base; any other source goes into its text. */
async function noteOrRefuse(client: WorkClient, verb: string, note: string): Promise<string> {
  if ((await client.storedRows<{ slug: string }>('note', { slug: note })).length === 0) {
    throw new WorkError(`awork ${verb}: --from takes a decision or an idea of this base (nt-...), not "${note}". Put another source into the text.`);
  }
  return note;
}

async function linkTaskFromNote(
  client: WorkClient,
  task: string,
  note: string,
  locator: string | null,
  write: (name: string, params: Params) => Promise<unknown> = (name, params) => client.invokeMutation(name, params),
): Promise<void> {
  if ((await client.storedRows<{ task: string }>('has_task_from_note', { task, note })).length > 0) return;
  await write('link_task_from_note', { task, note, source_locator: locator });
}

export interface CreateTaskRecordInput {
  /** The next slug that is free now. Asked again when another person took it first. */
  freeSlug: () => Promise<string>;
  name: string;
  status: 'inbox' | 'next' | 'someday';
  /** The person whose team holds the Task. */
  holder: PersonRow;
  /** The person who does the Task; null for an agent. */
  assignedTo: string | null;
  kind?: TaskKind | null;
  /** It belongs to the hosted service. */
  hosted?: boolean;
  urgent?: { on: string; words: string; via: string } | null;
  due?: string | null;
  remindAt?: string | null;
  body?: string | null;
  projectSlug?: string;
  areaSlug?: string;
  source?: { note: string; locator: string | null } | null;
}

const MAX_SLUG_TURNS = 40;

/**
 * The one way to make a Task. It goes with its holder and the person who adds it in one write, so
 * the base refuses a slug that another machine took since `freeSlug` looked (a Task has one person
 * who added it); then the next slug is tried.
 */
export async function createTaskRecord(
  ctx: Pick<WorkWriteContext, 'client' | 'me' | 'env' | 'secretTokens'>,
  input: CreateTaskRecordInput,
): Promise<string> {
  const completed: string[] = [];
  const due = input.due ?? null;
  let slug = '';
  await runStep(completed, 'add_work_item', async () => {
    for (let turn = 1; ; turn += 1) {
      slug = await input.freeSlug();
      try {
        await ctx.client.invokeMutation('add_work_item', {
          slug,
          name: input.name,
          status: input.status,
          doer: input.assignedTo ? 'person' : 'agent',
          kind: input.kind ?? null,
          hosted: input.hosted ? true : null,
          urgent: input.urgent ? true : null,
          urgent_on: input.urgent?.on ?? null,
          urgent_words: input.urgent?.words ?? null,
          urgent_via: input.urgent?.via ?? null,
          due,
          original_due: due,
          remind_at: input.remindAt ?? null,
          brief: null,
          body: input.body ?? null,
          completed_on: null,
          holder: input.holder.slug,
          raised_by: ctx.me.slug,
        });
        return;
      } catch (err) {
        if (!(err instanceof WorkError) || turn >= MAX_SLUG_TURNS) throw err;
        const taken = (await ctx.client.storedRows<{ slug: string }>('task', { slug })).length > 0;
        if (!taken) throw err;
      }
    }
  });
  // A later step that fails names the Task that stands.
  completed[0] = `add_work_item(${slug})`;
  if (input.areaSlug) {
    await runStep(completed, `link_task_for_area(${input.areaSlug})`, () =>
      ctx.client.invokeMutation('link_task_for_area', { task: slug, area: input.areaSlug }),
    );
  }
  // After the Area: when the Project does not take it, the Task still stands in a list.
  const project = input.projectSlug;
  if (project) {
    await runStep(completed, `link_task_for_project(${project})`, () =>
      joinProject(ctx.client, 'awork add', slug, project, async () => input.holder),
    );
  }
  if (input.assignedTo) {
    await runStep(completed, `link_task_assigned_to_person(${input.assignedTo})`, () =>
      ctx.client.invokeMutation('link_task_assigned_to_person', { task: slug, person: input.assignedTo }),
    );
  }
  if (input.source) {
    await runStep(completed, `link_task_from_note(${input.source.note})`, () =>
      linkTaskFromNote(ctx.client, slug, input.source!.note, input.source!.locator),
    );
  }
  await linkRaisedByAgent(ctx, completed, slug);
  return slug;
}

async function linkRaisedByAgent(
  ctx: Pick<WorkWriteContext, 'client' | 'env' | 'secretTokens'>,
  completed: string[],
  task: string,
): Promise<void> {
  const agent = callerAgentIdentity(ctx.env, ctx.secretTokens);
  if (!agent) return;
  await runStep(completed, `ensure_agent(${agent.slug})`, () => ensureAgent(ctx.client, agent));
  await runStep(completed, `link_task_raised_by_agent(${agent.slug})`, () =>
    ctx.client.invokeMutation('link_task_raised_by_agent', { task, agent: agent.slug }),
  );
}

// ── Secret check & Flag parser helpers ──────────────────────────────────

/** How the text of a private key starts, in the forms of openssl, ssh, pgp, age and PuTTY. */
const PRIVATE_KEY = /---- ?BEGIN [A-Z0-9 ]*PRIVATE KEY|AGE-SECRET-KEY-|PuTTY-User-Key-File-/i;

/** Refuse any write input that holds a private key, or the key of this program. */
export function assertNoSecret(
  verbLabel: string,
  texts: readonly (string | null | undefined)[],
  secretTokens: readonly (string | undefined)[],
): void {
  const tokens = secretTokens.filter((t): t is string => typeof t === 'string' && t.length > 0);
  for (const text of texts) {
    if (typeof text !== 'string' || text.length === 0) continue;
    if (PRIVATE_KEY.test(text)) throw new WorkError(`${verbLabel}: refused: this text looks like a private key.`);
    for (const token of tokens) {
      if (text.includes(token)) {
        throw new WorkError(`${verbLabel}: refused: input contains a secret token.`);
      }
    }
  }
}

function isInsideDir(target: string, dir: string): boolean {
  return target === dir || target.startsWith(`${dir}${path.sep}`);
}

function resolveRealPath(p: string): string {
  const abs = path.resolve(p);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

/**
 * The file of a `--body-file`, with its links resolved. What an agent writes here, several persons
 * read. So the list of the places that a file may come from is short: the temporary folder, and
 * the agent's own folder (OATS_INSTANCE_HOME) with the `work` in it, which can be a link. Nothing
 * hidden in them: an agent's own keys are in such a folder. Any other text comes in on stdin.
 */
function bodyFile(verbLabel: string, filePath: string, env: NodeJS.ProcessEnv): string {
  const file = resolveRealPath(filePath);
  const user = resolveRealPath(env.HOME || os.homedir());
  // A folder that is the person's whole home, or above it, opens nothing: named by a setting, or by the link `work`.
  const real = (folder: string | undefined): string[] => {
    const at = folder?.trim() && path.isAbsolute(folder.trim()) ? resolveRealPath(folder.trim()) : null;
    return at === null || isInsideDir(user, at) ? [] : [at];
  };
  const own = real(env.OATS_INSTANCE_HOME);
  const folders = [...['/tmp', '/var/tmp'].map(resolveRealPath), ...real(env.TMPDIR), ...own, ...own.flatMap((folder) => real(path.join(folder, 'work')))];
  const allowed = folders.some((folder) => isInsideDir(file, folder) && !path.relative(folder, file).split(path.sep).some((name) => name.startsWith('.')));
  // The settings hold a key, wherever they are.
  if (allowed && file !== resolveRealPath(defaultEnvFile(env))) return file;
  throw new RefusedWithWays([
    `${verbLabel}: --body-file takes a file only from the temporary folder or from the agent's own folder, and no hidden one and no settings: several persons read this base.`,
    'Give any other text on standard input: --body-file -',
  ]);
}

export interface ParsedFlags {
  flags: Map<string, string[]>;
  bools: Set<string>;
  positionals: string[];
}

export function parseFlags(
  args: readonly string[],
  valueFlags: ReadonlySet<string>,
  boolFlags: ReadonlySet<string> = new Set(),
  cmdPrefix = 'awork',
): ParsedFlags {
  const flags = new Map<string, string[]>();
  const bools = new Set<string>();
  const positionals: string[] = [];
  const oneLine = (what: string, value: string): string => {
    const wrong = notPlain(value, 'one line');
    if (wrong) throw new UsageError(`${cmdPrefix}: ${what} ${wrong}.`);
    return value;
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const name = eq > 0 ? arg.slice(0, eq) : arg;
      if (boolFlags.has(name)) {
        if (eq > 0) {
          throw new UsageError(`${cmdPrefix}: option "${name}" does not take a value`);
        }
        bools.add(name);
        continue;
      }
      if (!valueFlags.has(name)) {
        throw new UsageError(`${cmdPrefix}: unknown option "${name}"`);
      }
      let val: string | undefined;
      if (eq > 0) {
        val = arg.slice(eq + 1);
      } else {
        val = args[i + 1];
        i += 1;
      }
      if (val === undefined || val === '') {
        throw new UsageError(`${cmdPrefix}: option "${name}" requires a value`);
      }
      const list = flags.get(name) ?? [];
      list.push(name === '--body' ? val : oneLine(name, val));
      flags.set(name, list);
    } else {
      positionals.push(oneLine('the text', arg));
    }
  }

  return { flags, bools, positionals };
}

export function oneFlag(flags: Map<string, string[]>, name: string, cmdPrefix = 'awork'): string | undefined {
  const list = flags.get(name);
  if (!list || list.length === 0) return undefined;
  if (list.length > 1) throw new UsageError(`${cmdPrefix}: option "${name}" may only be passed once`);
  return list[0];
}

export type ParsedBodySpec =
  | { kind: 'none' }
  | { kind: 'inline'; value: string }
  | { kind: 'file'; path: string };

function formatVerbLabel(verb: string): string {
  return `awork ${verb}`;
}

/** Validate `--body` / `--body-file` flags without touching disk or stdin yet. */
export function parseBodySpec(verb: string, flags: Map<string, string[]>): ParsedBodySpec {
  const label = formatVerbLabel(verb);
  const inlineRaw = oneFlag(flags, '--body', label);
  const fileRaw = oneFlag(flags, '--body-file', label)?.trim();
  if (inlineRaw !== undefined && fileRaw !== undefined) {
    throw new UsageError(`${label}: pass either --body or --body-file, not both.`);
  }
  if (inlineRaw !== undefined) {
    if (inlineRaw.trim().length === 0) {
      throw new UsageError(`${label}: option "--body" requires a non-empty value`);
    }
    return { kind: 'inline', value: inlineRaw };
  }
  if (fileRaw !== undefined) {
    if (!fileRaw) {
      throw new UsageError(`${label}: option "--body-file" requires a file path or "-"`);
    }
    return { kind: 'file', path: fileRaw };
  }
  return { kind: 'none' };
}

function assertPlain(label: string, body: string): void {
  const wrong = notPlain(body, 'more lines');
  if (wrong) throw new UsageError(`${label}: the text ${wrong}.`);
}

/** Resolve a parsed body spec, preserving Markdown and line breaks verbatim, and refusing a secret. */
export async function loadBodySpec(
  verb: string,
  spec: ParsedBodySpec,
  ctx: Pick<WorkWriteContext, 'readStdin' | 'secretTokens' | 'env'>,
): Promise<string | undefined> {
  const label = formatVerbLabel(verb);
  if (spec.kind === 'none') return undefined;
  if (spec.kind === 'inline') {
    assertPlain(label, spec.value);
    assertNoSecret(label, [spec.value], ctx.secretTokens);
    return spec.value;
  }
  let content: string;
  if (spec.path === '-') {
    try {
      content = await ctx.readStdin();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new WorkError(`${label}: cannot read stdin for --body-file -: ${msg}`);
    }
  } else {
    const file = bodyFile(label, spec.path, ctx.env);
    try {
      content = readFileSync(file, 'utf8');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new WorkError(`${label}: cannot read --body-file "${spec.path}": ${msg}`);
    }
  }
  if (content.trim().length === 0) {
    throw new UsageError(`${label}: --body-file content cannot be empty`);
  }
  assertPlain(label, content);
  assertNoSecret(label, [content], ctx.secretTokens);
  return content;
}

// ── Write verb dispatcher ────────────────────────────────────────────────────

export interface WorkWriteContext {
  client: WorkClient;
  /** The person of the key, as the server says it. */
  me: PersonRow;
  now: Date;
  env: NodeJS.ProcessEnv;
  secretTokens: readonly (string | undefined)[];
  readStdin: () => Promise<string>;
}

export async function dispatchWorkWrite(
  subverb: WorkWriteVerb,
  args: readonly string[],
  ctx: WorkWriteContext,
): Promise<CommandOutput> {
  assertNoSecret(`awork ${subverb}`, args, ctx.secretTokens);
  switch (subverb) {
    case 'project':
      return cmdWorkProject(args, ctx);
    case 'idea':
      return cmdWorkIdea(args, ctx);
    case 'goal':
      return cmdWorkGoal(args, ctx);
    case 'pause':
      return setPaused('pause', args, ctx);
    case 'resume':
      return setPaused('resume', args, ctx);
    case 'start':
      return cmdWorkStart(args, ctx);
    case 'done':
      return cmdWorkDone(args, ctx);
    case 'wait':
      return cmdWorkWait(args, ctx);
    case 'free':
      return cmdWorkFree(args, ctx);
    case 'add':
      return cmdWorkAdd(args, ctx);
    case 'set':
      return cmdWorkSet(args, ctx);
    case 'next':
      return cmdWorkNext(args, ctx);
    case 'propose-next':
      return cmdWorkProposeNext(args, ctx);
    case 'note':
      return cmdWorkNote(args, ctx);
    case 'decide':
      return cmdWorkDecide(args, ctx);
    case 'propose':
      return cmdWorkPropose(args, ctx);
    case 'confirm':
      return cmdWorkConfirm(args, ctx);
    case 'refuse':
      return cmdWorkRefuse(args, ctx);
    case 'drop':
      return cmdWorkDrop(args, ctx);
    case 'text':
      return cmdWorkText(args, ctx);
    case 'step':
      return cmdWorkStep(args, ctx);
    case 'urgent':
      return cmdWorkUrgent(args, ctx);
  }
}

// ── 1. awork start <task> ─────────────────────────────────────────────────

async function cmdWorkStart(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { bools, positionals } = parseFlags(args, new Set(), new Set(['--take-over']));
  if (positionals.length !== 1) throw new UsageError('usage: awork start <task> [--take-over]');
  const slug = positionals[0]!.trim();
  assertNotProposal('start', slug);
  const takeOver = bools.has('--take-over');
  const agent = starterName(ctx);
  // The first start holds the Task: of two at the same instant, the server takes one, and the
  // other reads again and is refused here.
  const before = await ctx.client.atOnce(async (at) => {
    const task = await readTaskNow(ctx.client, 'awork start', slug);
    if (isClosed(task.status)) throw new WorkError(`awork start: ${slug} is already ${task.status}.`);
    const holder = await assertHolder(ctx, 'awork start', 'task', slug);
    if (takeOver) {
      if (!task.started_by) throw new WorkError(`awork start: nobody started ${slug}, so there is nothing to take over: awork start ${slug}`);
      await ctx.client.invokeMutation('take_over_task', { slug, started_by: agent }, at);
      return task;
    }
    if (task.started_by) {
      throw new WorkError(
        `awork start: refused: ${slug} is already started (${task.status}) by the agent ${task.started_by} of ${named(holder)}. When that agent has ended: awork start ${slug} --take-over`,
      );
    }
    if (task.status === 'inbox' || task.status === 'someday') {
      throw new WorkError(`awork start: ${slug} is in ${task.status}; move it on first: awork next ${slug}`);
    }
    await assertTaskNotInPausedArea(ctx.client, (await loadTaskAreasAndProjects(ctx.client, slug)).areas);
    await ctx.client.invokeMutation('start_task', { slug, started_by: agent }, at);
    return task;
  });
  // A Task that is taken over keeps its status and its waits.
  if (!takeOver) await clearWaitingState(ctx, 'awork start', before);
  const status = takeOver ? before.status : 'in_progress';

  return {
    text: takeOver ? `took over ${slug} (${status}): from ${before.started_by} to ${agent}` : `started ${slug} (in_progress) by ${agent}`,
    json: { verb: 'start', slug, status, started_by: agent, ...(takeOver ? { taken_from: before.started_by } : {}) },
    exitCode: EXIT_OK,
    logTarget: `start:${slug}`,
  };
}

// ── 2. awork done <task> --proof <link> | awork done <project> ─────────

/**
 * An open line of a Task's plan, which is inside the Task's text: `- [ ]` (open) or `- [~]`
 * (in progress), after any spaces or tabs. A done Task keeps its text, so an open line would
 * show as open forever in a program that draws the plan: `awork done` refuses while any is left.
 *
 * The count is stricter than the plan of `plan.ts`, on purpose. It takes every indent, and also
 * a line inside a code fence: each one is open work to some reader, and the error says how many
 * to tick or take out.
 */
const OPEN_PLAN_LINE = /^[ \t]*- \[[ ~]\](?:[ \t]|$)/;

export function countOpenPlanLines(body: string | null | undefined): number {
  if (!body) return 0;
  let open = 0;
  for (const line of body.split(/\r\n?|\n/)) {
    if (OPEN_PLAN_LINE.test(line)) open += 1;
  }
  return open;
}

async function cmdWorkDone(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--proof']));
  if (positionals.length !== 1) {
    throw new UsageError('usage: awork done <task> --proof <link> [--proof <link> ...] | awork done <project>');
  }
  const slug = positionals[0]!.trim();
  assertNotProposal('done', slug);
  const proofs = (flags.get('--proof') ?? []).map((p) => p.trim()).filter(Boolean);
  const today = dayOf(ctx.now);

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<Record<string, unknown>>('project', { slug }),
  ]);

  if (taskRows.length > 0) {
    if (proofs.length === 0) {
      throw new UsageError('awork done: closing a Task requires at least one --proof <link>');
    }
    const task = taskRows[0]!;
    const refuseOpenLines = (body: string | null | undefined): void => {
      const open = countOpenPlanLines(body);
      if (open === 0) return;
      const count = open === 1 ? '1 open plan line' : `${open} open plan lines`;
      throw new WorkError(
        `awork done: ${slug} has ${count} (\`- [ ]\` or \`- [~]\`). Tick them (\`- [x]\`) or take them out with \`awork text ${slug} --body-file <file>\`, then run it again.`,
      );
    };
    if (task.status === 'cancelled') throw new WorkError(`awork done: ${slug} was dropped; add a new Task.`);
    // The check and the close are one step: a line that somebody adds in between is seen.
    const merged = await ctx.client.atOnce(async (at) => {
      const now = await readTaskNow(ctx.client, 'awork done', slug);
      await assertHolder(ctx, 'awork done', 'task', slug);
      refuseOpenLines(now.body);
      const existing = Array.isArray(now.produced) ? now.produced.filter((v): v is string => typeof v === 'string' && v.trim().length > 0) : [];
      const produced = [...new Set([...existing, ...proofs])];
      if (now.status === 'done') {
        await ctx.client.invokeMutation('add_task_proof', { slug, produced }, at);
      } else {
        await ctx.client.invokeMutation('close_task', { slug, completed_on: today, produced, person: ctx.me.slug }, at);
      }
      return produced;
    });
    await clearWaitingState(ctx, 'awork done', task);
    const freed = await setFreeWaitingTasks(ctx.client, 'Task', slug);

    const lines = [`done ${slug} (${today})  proof: ${merged.join(', ')}`];
    for (const f of freed) lines.push(`set free: ${f}`);
    const json: Record<string, unknown> = {
      verb: 'done',
      kind: 'Task',
      slug,
      status: 'done',
      completed_on: today,
      produced: merged,
    };
    if (freed.length > 0) json.freed = freed;

    return {
      text: lines.join('\n'),
      json,
      exitCode: EXIT_OK,
      logTarget: `done:${slug}`,
    };
  }

  if (projectRows.length > 0) {
    // The look at the open Tasks and the close are one step: a Task that somebody adds in between is seen.
    await ctx.client.atOnce(async (at) => {
      const { status } = await readProjectNow(ctx.client, 'awork done', slug);
      if (status === 'abandoned') throw new WorkError(`awork done: ${slug} was dropped; add a new Project.`);
      if (status === 'completed') throw new WorkError(`awork done: ${slug} is already completed.`);
      await assertHolder(ctx, 'awork done', 'project', slug);
      const openTasks = await ctx.client.storedRows<{ slug: string }>('work_project_open_tasks', { project: slug });
      if (openTasks.length > 0) {
        const names = openTasks.map((t) => t.slug).join(', ');
        throw new WorkError(`awork done: cannot close Project ${slug} while tasks are open: ${names}`);
      }
      await ctx.client.invokeMutation('update_project_status', { slug, status: 'completed', finished: today }, at);
    });
    const freed = await setFreeWaitingTasks(ctx.client, 'Project', slug);

    const lines = [`done ${slug} (completed ${today})`];
    for (const f of freed) lines.push(`set free: ${f}`);
    const json: Record<string, unknown> = {
      verb: 'done',
      kind: 'Project',
      slug,
      status: 'completed',
      finished: today,
    };
    if (freed.length > 0) json.freed = freed;

    return {
      text: lines.join('\n'),
      json,
      exitCode: EXIT_OK,
      logTarget: `done:${slug}`,
    };
  }

  throw new WorkError(`awork done: Task or Project not found: ${slug}`);
}

// ── 3. awork wait <task|project> --on <target> [--on ...] --why "<words>" ─

const WAIT_USAGE =
  'usage: awork wait <task> --on <task|project|person> [--on ...] --why "<words>" | awork wait <project> --on <project> [--on ...] --why "<words>"';

async function cmdWorkWait(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--on', '--why']));
  const rawOns = (flags.get('--on') ?? []).map((v) => v.trim()).filter(Boolean);
  const why = oneFlag(flags, '--why')?.trim();
  if (positionals.length !== 1 || rawOns.length === 0 || !why) {
    throw new UsageError(WAIT_USAGE);
  }
  const slug = positionals[0]!.trim();
  assertNotProposal('wait', slug);

  // Deduplicate repeated identical --on targets while preserving order.
  const onTargets = [...new Set(rawOns)];

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);

  if (taskRows.length > 0) {
    const task = taskRows[0]!;
    if (task.status === 'done' || task.status === 'cancelled') {
      throw new WorkError(`awork wait: ${slug} is already ${task.status}.`);
    }
    await assertHolder(ctx, 'awork wait', 'task', slug);
    const write = holderWrites(ctx, 'awork wait', 'task', slug);

    const meta = await loadTaskAreasAndProjects(ctx.client, slug);

    // Validate EVERY --on target before performing any mutation (refusal writes nothing).
    type ResolvedWaitTarget =
      | { kind: 'person'; slug: string }
      | { kind: 'task'; slug: string }
      | { kind: 'project'; slug: string };

    const resolved: ResolvedWaitTarget[] = [];

    for (const target of onTargets) {
      const person = await findPerson(ctx.client, target);
      if (person) {
        if (!resolved.some((r) => r.slug === person.slug)) resolved.push({ kind: 'person', slug: person.slug });
        continue;
      }
      if (target === slug) {
        throw new WorkError(`awork wait: ${slug} cannot wait on itself.`);
      }
      const [tRows, pRows] = await Promise.all([
        ctx.client.storedRows<RawTaskRow>('task', { slug: target }),
        ctx.client.storedRows<RawProjectRow>('project', { slug: target }),
      ]);
      if (tRows.length > 0) {
        const blocker = tRows[0]!;
        if (blocker.status === 'done' || blocker.status === 'cancelled') {
          throw new WorkError(`awork wait: ${target} is already ${blocker.status} (nothing to wait for).`);
        }
        resolved.push({ kind: 'task', slug: target });
      } else if (pRows.length > 0) {
        const blocker = pRows[0]!;
        if (blocker.status === 'completed' || blocker.status === 'abandoned') {
          throw new WorkError(`awork wait: ${target} is already ${blocker.status} (nothing to wait for).`);
        }
        if (meta.projects.includes(target)) {
          throw new WorkError(`awork wait: ${slug} cannot wait on its own Project ${target}.`);
        }
        resolved.push({ kind: 'project', slug: target });
      } else {
        throw new WorkError(`awork wait: no Task, Project or person to wait for: ${target}`);
      }
    }

    // Cycle check across the unified Task/Project dependency graph (catches both Task->Task
    // cycles and cross-kind deadlocks such as Task in P1 -> P2 -> P1).
    const depBlockerSlugs = resolved.filter((r) => r.kind !== 'person').map((r) => r.slug);
    if (depBlockerSlugs.length > 0) {
      const adj = await buildWorkDependencyGraph(ctx.client);
      for (const blockerSlug of depBlockerSlugs) {
        if (hasPathInGraph(adj, blockerSlug, slug)) {
          throw new WorkError(`awork wait: cycle detected (${blockerSlug} already waits for ${slug}).`);
        }
      }
    }

    for (const target of resolved) {
      if (target.kind === 'person') {
        const waitsOn = await ctx.client.storedRows<{ person: string }>('work_task_waiting_persons', { task: slug });
        if (!waitsOn.some((w) => w.person === target.slug)) {
          await write('link_task_waiting_on_person', { task: slug, person: target.slug });
        }
      } else if (target.kind === 'task') {
        const existingDep = await ctx.client.storedRows<{ blocker: string }>('work_task_has_dep', {
          task: slug,
          blocker: target.slug,
        });
        if (existingDep.length > 0) {
          await write('unlink_task_depends_on', { task: slug, blocker: target.slug });
        }
        await write('link_task_depends_on', {
          task: slug,
          blocker: target.slug,
          kind: 'blocked_by',
          reason: why,
        });
      } else {
        const existingProjDep = await ctx.client.storedRows<{ blocker: string }>('work_task_has_project_dep', {
          task: slug,
          blocker: target.slug,
        });
        if (existingProjDep.length > 0) {
          await write('unlink_task_depends_on_project', { task: slug, project: target.slug });
        }
        await write('link_task_depends_on_project', {
          task: slug,
          project: target.slug,
          reason: why,
        });
      }
    }

    // Inbox and someday keep their status; next/in_progress/waiting become waiting. A Task that
    // another person closed in the meantime stays closed.
    const nextStatus = await ctx.client.atOnce(async (at) => {
      const now = await readTaskNow(ctx.client, 'awork wait', slug);
      if (isClosed(now.status)) throw new WorkError(`awork wait: ${slug} is already ${now.status}.`);
      await assertHolder(ctx, 'awork wait', 'task', slug);
      const status = now.status === 'inbox' || now.status === 'someday' ? now.status : 'waiting';
      await ctx.client.invokeMutation('set_task_waiting', { slug, waiting_on: why, status }, at);
      return status;
    });

    const targetLabels = resolved.map((r) => r.slug);
    const json: Record<string, unknown> = {
      verb: 'wait',
      kind: 'Task',
      slug,
      status: nextStatus,
      on: targetLabels.length === 1 ? targetLabels[0] : targetLabels,
      targets: targetLabels,
      why,
    };
    return {
      text: `waiting ${slug} on ${targetLabels.join(', ')}: ${why}`,
      json,
      exitCode: EXIT_OK,
      logTarget: `wait:${slug}`,
    };
  }

  if (projectRows.length > 0) {
    const project = projectRows[0]!;
    if (project.status === 'completed' || project.status === 'abandoned') {
      throw new WorkError(`awork wait: ${slug} is already ${project.status}.`);
    }
    await assertHolder(ctx, 'awork wait', 'project', slug);
    const write = holderWrites(ctx, 'awork wait', 'project', slug);

    // Validate EVERY --on target before any mutation: Projects only, not self, open, no cycles.
    for (const target of onTargets) {
      if (target === slug) {
        throw new WorkError(`awork wait: ${slug} cannot wait on itself.`);
      }
      const pRows = await ctx.client.storedRows<RawProjectRow>('project', { slug: target });
      if (pRows.length === 0) {
        throw new WorkError(`awork wait: a Project waits on another Project only, and there is none: ${target}`);
      }
      const blocker = pRows[0]!;
      if (blocker.status === 'completed' || blocker.status === 'abandoned') {
        throw new WorkError(`awork wait: ${target} is already ${blocker.status} (nothing to wait for).`);
      }
    }

    const adj = await buildWorkDependencyGraph(ctx.client);
    for (const target of onTargets) {
      if (hasPathInGraph(adj, target, slug)) {
        throw new WorkError(`awork wait: cycle detected (${target} already waits for ${slug}).`);
      }
    }

    for (const target of onTargets) {
      const existing = await ctx.client.storedRows<{ blocker: string }>('work_project_has_dep', {
        project: slug,
        blocker: target,
      });
      if (existing.length > 0) {
        await write('unlink_project_depends_on', { project: slug, blocker: target });
      }
      await write('link_project_depends_on', {
        project: slug,
        blocker: target,
        reason: why,
      });
    }

    return {
      text: `waiting ${slug} on ${onTargets.join(', ')}: ${why}`,
      json: {
        verb: 'wait',
        kind: 'Project',
        slug,
        on: onTargets.length === 1 ? onTargets[0] : onTargets,
        targets: onTargets,
        why,
      },
      exitCode: EXIT_OK,
      logTarget: `wait:${slug}`,
    };
  }

  throw new WorkError(`awork wait: Task or Project not found: ${slug}`);
}

// ── 3b. awork free <task|project> [--on <thing>] ──────────────────────────

async function cmdWorkFree(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--on']));
  const rawOns = (flags.get('--on') ?? []).map((v) => v.trim()).filter(Boolean);
  if (positionals.length !== 1) {
    throw new UsageError('usage: awork free <task|project> [--on <thing>]');
  }
  const slug = positionals[0]!.trim();
  assertNotProposal('free', slug);

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);

  if (taskRows.length > 0) {
    const task = taskRows[0]!;
    if (task.status === 'done' || task.status === 'cancelled') {
      throw new WorkError(`awork free: ${slug} is already ${task.status}.`);
    }
    await assertHolder(ctx, 'awork free', 'task', slug);
    const write = holderWrites(ctx, 'awork free', 'task', slug);

    const [taskDeps, projDeps, waitsOn] = await Promise.all([
      ctx.client.storedRows<{ slug: string; status: string }>('task_dependencies', { slug }),
      ctx.client.storedRows<{ slug: string; status: string }>('work_task_project_deps_for', { task: slug }),
      ctx.client.storedRows<{ person: string }>('work_task_waiting_persons', { task: slug }),
    ]);

    const taskDepSet = new Set(taskDeps.map((d) => d.slug));
    const projDepSet = new Set(projDeps.map((d) => d.slug));
    const persons = waitsOn.map((w) => w.person);
    const hasWaitingText = typeof task.waiting_on === 'string' && task.waiting_on.trim().length > 0;

    const removedTaskDeps: string[] = [];
    const removedProjDeps: string[] = [];
    const removedPersons: string[] = [];

    if (rawOns.length > 0) {
      for (const raw of rawOns) {
        const person = personSlugOf(raw);
        if (person && persons.includes(person)) {
          if (!removedPersons.includes(person)) removedPersons.push(person);
        } else if (taskDepSet.has(raw) && !removedTaskDeps.includes(raw)) {
          removedTaskDeps.push(raw);
        } else if (projDepSet.has(raw) && !removedProjDeps.includes(raw)) {
          removedProjDeps.push(raw);
        }
      }
      if (removedTaskDeps.length === 0 && removedProjDeps.length === 0 && removedPersons.length === 0) {
        return {
          text: `${slug} has no matching wait to free (no change)`,
          json: { verb: 'free', kind: 'Task', slug, changed: false },
          exitCode: EXIT_OK,
          logTarget: `free:${slug}`,
        };
      }
    } else {
      // Without --on, remove only OPEN waits and preserve historical links to finished blockers.
      for (const d of taskDeps) {
        if (d.status !== 'done' && d.status !== 'cancelled' && !removedTaskDeps.includes(d.slug)) {
          removedTaskDeps.push(d.slug);
        }
      }
      for (const d of projDeps) {
        if (d.status !== 'completed' && d.status !== 'abandoned' && !removedProjDeps.includes(d.slug)) {
          removedProjDeps.push(d.slug);
        }
      }
      removedPersons.push(...persons);
      if (removedTaskDeps.length === 0 && removedProjDeps.length === 0 && removedPersons.length === 0 && !hasWaitingText) {
        return {
          text: `${slug} has nothing to free (no change)`,
          json: { verb: 'free', kind: 'Task', slug, changed: false },
          exitCode: EXIT_OK,
          logTarget: `free:${slug}`,
        };
      }
    }

    for (const b of removedTaskDeps) {
      await write('unlink_task_depends_on', { task: slug, blocker: b });
    }
    for (const p of removedProjDeps) {
      await write('unlink_task_depends_on_project', { task: slug, project: p });
    }
    for (const person of removedPersons) {
      await write('remove_task_waiting_on', { task: slug, person });
    }

    const nextStatus = await endWaitWhenFree(ctx.client, slug, () => assertHolder(ctx, 'awork free', 'task', slug));

    const removedAll = [...removedTaskDeps, ...removedProjDeps, ...removedPersons];
    const statusNote = nextStatus !== task.status ? ` -> ${nextStatus}` : '';
    return {
      text: `freed ${slug}${removedAll.length > 0 ? ` (removed: ${removedAll.join(', ')})` : ''}${statusNote}`,
      json: {
        verb: 'free',
        kind: 'Task',
        slug,
        changed: true,
        status: nextStatus,
        ...(removedAll.length > 0 ? { removed: removedAll } : {}),
      },
      exitCode: EXIT_OK,
      logTarget: `free:${slug}`,
    };
  }

  if (projectRows.length > 0) {
    const project = projectRows[0]!;
    if (project.status === 'completed' || project.status === 'abandoned') {
      throw new WorkError(`awork free: ${slug} is already ${project.status}.`);
    }
    await assertHolder(ctx, 'awork free', 'project', slug);
    const write = holderWrites(ctx, 'awork free', 'project', slug);

    const waits = await ctx.client.storedRows<{ slug: string; status: string }>('project_waits_for', { project: slug });

    const waitSet = new Set(waits.map((w) => w.slug));
    const openWaits = waits
      .filter((w) => w.status !== 'completed' && w.status !== 'abandoned')
      .map((w) => w.slug);
    const toRemove =
      rawOns.length > 0 ? rawOns.filter((x, idx) => waitSet.has(x) && rawOns.indexOf(x) === idx) : openWaits;
    if (toRemove.length === 0) {
      return {
        text: `${slug} has nothing to free (no change)`,
        json: { verb: 'free', kind: 'Project', slug, changed: false },
        exitCode: EXIT_OK,
        logTarget: `free:${slug}`,
      };
    }

    for (const blocker of toRemove) {
      await write('unlink_project_depends_on', { project: slug, blocker });
    }

    return {
      text: `freed ${slug} (removed: ${toRemove.join(', ')})`,
      json: { verb: 'free', kind: 'Project', slug, changed: true, removed: toRemove },
      exitCode: EXIT_OK,
      logTarget: `free:${slug}`,
    };
  }

  throw new WorkError(`awork free: Task or Project not found: ${slug}`);
}

// ── 4. awork add (--project <project> | --area <area>) "<what>" ... ───────

const ADD_USAGE =
  'usage: awork add (--project <project> | --area <area>) "<what>" [--area <area>] [--owner <person>] [--for <person>|agent] [--kind <kind>] [--due <YYYY-MM-DD>] [--remind-at <ISO datetime>] [--hosted] [--from <note> [--at "<place>"]] [--urgent --said "<words>" [--on <YYYY-MM-DD>]] [--body "<text>" | --body-file <file|->]';

async function cmdWorkAdd(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, bools, positionals } = parseFlags(
    args,
    new Set([
      '--project',
      '--area',
      '--owner',
      '--for',
      '--kind',
      '--due',
      '--remind-at',
      '--from',
      '--at',
      '--said',
      '--on',
      '--body',
      '--body-file',
    ]),
    new Set(['--urgent', '--hosted']),
  );
  const projectSlug = oneFlag(flags, '--project')?.trim();
  const areaOverride = oneFlag(flags, '--area')?.trim();
  const ownerRaw = oneFlag(flags, '--owner')?.trim();
  const forRaw = oneFlag(flags, '--for')?.trim();
  const kindRaw = oneFlag(flags, '--kind')?.trim();
  const dueRaw = oneFlag(flags, '--due')?.trim();
  const remindAtRaw = oneFlag(flags, '--remind-at')?.trim();
  const fromRaw = oneFlag(flags, '--from')?.trim();
  const atRaw = oneFlag(flags, '--at')?.trim();
  const isUrgent = bools.has('--urgent');
  const hosted = bools.has('--hosted');
  const saidRaw = oneFlag(flags, '--said');
  const onRaw = oneFlag(flags, '--on')?.trim();
  const bodySpec = parseBodySpec('add', flags);
  const what = positionals.join(' ').trim();

  if ((!projectSlug && !areaOverride) || !what) {
    throw new UsageError(ADD_USAGE);
  }
  if (atRaw !== undefined && !fromRaw) {
    throw new UsageError('awork add: --at requires --from <note>.');
  }

  let due: string | null = null;
  if (dueRaw !== undefined) {
    if (!isValidIsoDate(dueRaw)) {
      throw new UsageError(`awork add: --due must be a valid YYYY-MM-DD date (got "${dueRaw}").`);
    }
    due = dueRaw;
  }

  let remindAt: string | null = null;
  if (remindAtRaw !== undefined) {
    remindAt = parseIsoDateTimeWithTz('add', remindAtRaw);
  }

  let urgentOn: string | null = null;
  let urgentWords: string | null = null;
  let urgentVia: string | null = null;
  if (isUrgent) {
    const trimmedSaid = saidRaw?.trim();
    if (!trimmedSaid) {
      throw new UsageError('awork add: --urgent requires --said "<words>".');
    }
    if (onRaw !== undefined && !isValidIsoDate(onRaw)) {
      throw new UsageError(`awork add: --on must be a valid YYYY-MM-DD date (got "${onRaw}").`);
    }
    urgentOn = onRaw ?? dayOf(ctx.now);
    urgentWords = trimmedSaid;
    urgentVia = byLabel(ctx);
  } else if (saidRaw !== undefined || onRaw !== undefined) {
    throw new UsageError('awork add: --said and --on require --urgent.');
  }

  let kind: TaskKind | null = null;
  if (kindRaw !== undefined) {
    if (!TASK_KIND_SET.has(kindRaw)) {
      throw new UsageError(`awork add: invalid --kind "${kindRaw}". Allowed: ${TASK_KINDS.join(', ')}`);
    }
    kind = kindRaw as TaskKind;
  }

  const body = (await loadBodySpec('add', bodySpec, ctx)) ?? null;
  // Held by the person of the key, or by the person of another team that it is for.
  const holder = ownerRaw === undefined ? ctx.me : await personOrRefuse(ctx.client, 'awork add: --owner', ownerRaw);
  if (hosted) await assertHoldsHosted(ctx.client, 'awork add', 'it', holder);
  const assigned =
    forRaw === undefined || forRaw === 'agent' ? null : await personOrRefuse(ctx.client, 'awork add: --for', forRaw);
  const from = fromRaw ? await noteOrRefuse(ctx.client, 'add', fromRaw) : null;

  const allAreas = await ctx.client.storedRows<RawAreaRow>('work_product_areas');

  let validatedArea: string | undefined;
  if (areaOverride) {
    const normalized = normalizeAreaInput(areaOverride);
    if (!allAreas.some((a) => a.slug === normalized)) {
      throw await unknownOrArchivedAreaError(ctx.client, 'add', areaOverride, normalized, allAreas);
    }
    validatedArea = normalized;
  }

  let areaSlug: string | undefined = validatedArea;
  let freeSlug: () => Promise<string>;

  if (projectSlug) {
    const [projectRows, projAreas] = await Promise.all([
      ctx.client.storedRows<RawProjectRow>('project', { slug: projectSlug }),
      ctx.client.storedRows<{ area: string }>('work_project_area_slugs', { project: projectSlug }),
    ]);
    if (projectRows.length === 0) {
      throw new WorkError(`awork add: Project not found: ${projectSlug}`);
    }
    if (projectRows[0]!.hosted === true) await assertHoldsHosted(ctx.client, 'awork add', projectSlug, holder);

    if (!areaSlug) {
      areaSlug = projAreas[0]?.area;
    }
    if (!areaSlug) {
      throw new WorkError(`awork add: Project ${projectSlug} has no product Area; pass --area <area>.`);
    }

    const project = projectSlug;
    freeSlug = async () => {
      const known = await ctx.client.storedRows<{ slug: string }>('work_project_task_slugs', { project });
      return freeTaskSlug(ctx.client, known.map((t) => t.slug), (slugs) => nextTaskSlug(project, slugs));
    };
  } else {
    areaSlug = validatedArea!;

    const prefix = assigned ? 'task-ask' : `task-${areaSlug.replace(/^area-/, '')}`;
    freeSlug = async () => {
      const [areaTasks, askTasks] = await Promise.all([
        ctx.client.storedRows<{ slug: string }>('work_area_tasks'),
        assigned ? ctx.client.storedRows<{ task: string }>('work_tasks_assigned_person') : [],
      ]);
      const known = [...areaTasks.map((r) => r.slug), ...askTasks.map((r) => r.task)];
      return freeTaskSlug(ctx.client, known, (slugs) => nextStandaloneTaskSlug(prefix, slugs));
    };
  }

  const taskSlug = await createTaskRecord(ctx, {
    freeSlug,
    name: what,
    status: 'inbox',
    holder,
    assignedTo: assigned?.slug ?? null,
    kind,
    hosted,
    urgent: isUrgent && urgentOn && urgentWords && urgentVia ? { on: urgentOn, words: urgentWords, via: urgentVia } : null,
    due,
    remindAt,
    body,
    ...(projectSlug ? { projectSlug } : {}),
    areaSlug,
    source: from ? { note: from, locator: atRaw ?? null } : null,
  });

  const json: Record<string, unknown> = {
    verb: 'add',
    slug: taskSlug,
    status: 'inbox',
    holder: holder.slug,
    raised_by: ctx.me.slug,
    doer: assigned?.slug ?? 'agent',
    area: areaSlug,
    name: what,
  };
  if (kind) json.kind = kind;
  if (hosted) json.hosted = true;
  if (projectSlug) json.project = projectSlug;
  if (due) json.due = due;
  if (remindAt) json.remind_at = remindAt;
  if (from) {
    json.from = from;
    if (atRaw) json.at = atRaw;
  }
  if (isUrgent) {
    json.urgent = true;
    if (urgentOn) json.urgent_on = urgentOn;
    if (urgentWords) json.urgent_words = urgentWords;
    if (urgentVia) json.urgent_via = urgentVia;
  }

  const whereText = projectSlug ? `in ${projectSlug} (${areaSlug})` : `in ${areaSlug}`;
  const urgentTag = isUrgent ? ' URGENT' : '';
  return {
    text: `added ${taskSlug} [inbox]${urgentTag} ${whereText}, held by ${holder.slug}${hosted ? ', hosted service' : ''}${assigned ? `, for ${assigned.slug}` : ''}: ${what}`,
    json,
    exitCode: EXIT_OK,
    logTarget: `add:${taskSlug}`,
  };
}

// ── 5. awork next <task> ──────────────────────────────────────────────────

async function cmdWorkNext(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args.length !== 1 || args[0]!.startsWith('-')) {
    throw new UsageError('usage: awork next <task>');
  }
  const slug = args[0]!.trim();
  assertNotProposal('next', slug);
  await ctx.client.atOnce(async (at) => {
    const task = await readTaskNow(ctx.client, 'awork next', slug);
    if (task.status === 'done' || task.status === 'cancelled') {
      throw new WorkError(`awork next: ${slug} is already ${task.status}.`);
    }
    await assertHolder(ctx, 'awork next', 'task', slug);
    if (task.started_by) {
      throw new WorkError(`awork next: refused: ${slug} is already started by the agent ${task.started_by}, which holds it until it is done or dropped.`);
    }
    await assertTaskNotInPausedArea(ctx.client, (await loadTaskAreasAndProjects(ctx.client, slug)).areas);
    await ctx.client.invokeMutation('update_task_status', { slug, status: 'next' }, at);
  });
  const proposedBy = (await ctx.client.storedRows<{ person: string }>('work_task_next_proposed', { task: slug })).map((r) => r.person);
  return {
    text: `next ${slug}${proposedBy.length > 0 ? ` (proposed by ${proposedBy.join(', ')})` : ''}`,
    json: { verb: 'next', slug, status: 'next', ...(proposedBy.length > 0 ? { proposed_by: proposedBy } : {}) },
    exitCode: EXIT_OK,
    logTarget: `next:${slug}`,
  };
}

// ── 5b. awork propose-next <task> ─────────────────────────────────────────

async function cmdWorkProposeNext(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args.length !== 1 || args[0]!.startsWith('-')) {
    throw new UsageError('usage: awork propose-next <task>');
  }
  const slug = args[0]!.trim();
  const task = await readTaskNow(ctx.client, 'awork propose-next', slug);
  if (task.status !== 'inbox' && task.status !== 'someday') {
    throw new WorkError(`awork propose-next: ${slug} is ${task.status}; only a Task in inbox or someday can be proposed for next.`);
  }
  if (slug.startsWith('task-proposal-')) {
    throw new WorkError(`awork propose-next: ${slug} is a decision proposal; it waits for a yes: awork confirm ${slug}`);
  }
  const holder = await holderOf(ctx.client, 'awork propose-next', 'task', slug);
  if (holder.slug === ctx.me.slug) {
    throw new WorkError(`awork propose-next: you hold ${slug}; move it yourself: awork next ${slug}`);
  }
  const before = await ctx.client.storedRows<{ person: string }>('work_task_next_proposed', { task: slug });
  const changed = !before.some((r) => r.person === ctx.me.slug);
  if (changed) await ctx.client.invokeMutation('propose_task_next', { task: slug, person: ctx.me.slug });
  return {
    text: changed
      ? `proposed ${slug} for next, by ${ctx.me.slug}; ${named(holder)} holds it and moves it`
      : `${slug} is already proposed for next by ${ctx.me.slug} (no change)`,
    json: { verb: 'propose-next', slug, by: ctx.me.slug, holder: holder.slug, changed },
    exitCode: EXIT_OK,
    logTarget: `propose-next:${slug}`,
  };
}

// ── 5c. awork note <task> "<one line>" ────────────────────────────────────

const NOTE_LIMIT = 500;

/** A line on a Task of any person, as a row of its own: the Task and its text do not change. */
async function cmdWorkNote(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const usage = 'usage: awork note <task> "<one line>"';
  const { positionals } = parseFlags(args, new Set());
  const [task = '', ...words] = positionals.map((p) => p.trim());
  const line = words.join(' ').trim();
  if (!task || !line) throw new UsageError(usage);
  if (/[\r\n]/.test(line) || line.length > NOTE_LIMIT) {
    throw new UsageError(`awork note: one line of at most ${NOTE_LIMIT} characters. For more, add a Task or an idea and name it in the line.`);
  }
  await readTaskNow(ctx.client, 'awork note', task);
  // The same line of the same person on the same Task has the same name, so a second run adds nothing.
  const slug = `nt-remark-${task.replace(/^task-/, '')}-${textMark(`${ctx.me.slug}\n${line}`)}`;
  const changed = await ctx.client.atOnce(async (at) => {
    if ((await ctx.client.storedRows<{ slug: string }>('note', { slug })).length > 0) return false;
    await ctx.client.invokeMutation('add_remark', { slug, line, date: dayOf(ctx.now), task, person: ctx.me.slug }, at);
    return true;
  });
  return {
    text: changed ? `noted on ${task} by ${ctx.me.slug}: ${line}` : `${task} has this line of ${ctx.me.slug} already (no change)`,
    json: { verb: 'note', slug, task, by: ctx.me.slug, line, changed },
    exitCode: EXIT_OK,
    logTarget: `note:${task}`,
  };
}

// ── 6. Decisions: awork decide | propose | confirm | refuse ───────────────

const PARTS = ['product', 'hosted', 'team'] as const;
/**
 * `product` needs the yes of two persons, `hosted` the yes of the one who holds the hosted service.
 * `team` needs one yes: it is a choice inside the work of that person's own team, and it binds only
 * that team.
 */
type Part = (typeof PARTS)[number];

const isPart = (raw: unknown): raw is Part => (PARTS as readonly unknown[]).includes(raw);

const DECISION_FLAGS =
  '[--standing] --about <project|area|task> --date <YYYY-MM-DD> --words "<words>" --means "<one line>" --source "<source>" [--body "<text>" | --body-file <file|->]';
const DECIDE_USAGE = `usage: awork decide --part <hosted|team> ${DECISION_FLAGS} [--replaces <decision>]`;
const PROPOSE_USAGE = `usage: awork propose --part <product|hosted> [--move-to <person>] [--replaces <decision>] ${DECISION_FLAGS}`;
const CONFIRM_USAGE = 'usage: awork confirm <proposal> [--said "<words>"] [--where "<where>"]';
const REFUSE_USAGE = 'usage: awork refuse <proposal> --said "<words>" [--where "<where>"]';

/** What a decision or a proposal is about: one thing. The link travels in the write that makes it. */
interface About {
  kind: 'project' | 'area' | 'task';
  slug: string;
}

interface NewDecision {
  part: Part;
  /** true, or null: never false. */
  standing: true | null;
  about: About;
  /** The person that the Task or the Project goes to; null when the decision moves nothing. */
  moveTo: PersonRow | null;
  date: string;
  means: string;
  text: string;
  /** The decision that ends when this one is made. */
  replaces: string | null;
}

async function parseDecision(verb: 'decide' | 'propose', args: readonly string[], ctx: WorkWriteContext): Promise<NewDecision> {
  const usage = verb === 'decide' ? DECIDE_USAGE : PROPOSE_USAGE;
  const { flags, bools, positionals } = parseFlags(
    args,
    new Set(['--part', '--about', '--date', '--words', '--means', '--source', '--body', '--body-file', '--replaces', ...(verb === 'propose' ? ['--move-to'] : [])]),
    new Set(['--standing']),
  );
  const [part, about, date, words, means, source, replaces, moveTo] = ['--part', '--about', '--date', '--words', '--means', '--source', '--replaces', '--move-to']
    .map((name) => oneFlag(flags, name)?.trim());
  if (positionals.length > 0 || !part || !about || !date || !words || !means || !source) {
    throw new UsageError(`${usage}\n(no source, no write)`);
  }
  const bodySpec = parseBodySpec(verb, flags);
  if (!isPart(part)) throw new UsageError(`awork ${verb}: --part must be ${verb === 'decide' ? 'hosted or team' : 'product or hosted'} (got "${part}").`);
  if (!isValidIsoDate(date)) throw new UsageError(`awork ${verb}: --date must be YYYY-MM-DD (got "${date}").`);

  const [allAreas, projects, tasks] = await Promise.all([
    ctx.client.storedRows<RawAreaRow>('work_product_areas'),
    ctx.client.storedRows<{ slug: string }>('project', { slug: about }),
    ctx.client.storedRows<{ slug: string }>('task', { slug: about }),
  ]);
  const area = allAreas.find((a) => a.slug === normalizeAreaInput(about));
  const thing: About | undefined =
    projects.length > 0
      ? { kind: 'project', slug: about }
      : tasks.length > 0
        ? { kind: 'task', slug: about }
        : area && { kind: 'area', slug: area.slug };
  if (!thing) throw new WorkError(`awork ${verb}: no Project, Area or Task to decide about: ${about}`);
  if (about.startsWith('task-proposal-')) throw new WorkError(`awork ${verb}: ${about} is a proposal: awork confirm or awork refuse.`);
  if (moveTo !== undefined && (part !== 'product' || thing.kind === 'area')) {
    throw new UsageError('awork propose: --move-to is only for --part product, about a Task or a Project: the yes of two persons gives it to that person.');
  }
  if (replaces !== undefined) await assertReplaces(`awork ${verb}`, replaces, part, ctx);
  const more = (await loadBodySpec(verb, bodySpec, ctx))?.trim();
  return {
    part,
    standing: bools.has('--standing') ? true : null,
    about: thing,
    moveTo: moveTo === undefined ? null : await personOrRefuse(ctx.client, 'awork propose: --move-to', moveTo),
    date,
    means,
    text: `${words}${more ? `\n\n${more}\n` : ''}\nSource: ${source}`,
    replaces: replaces ?? null,
  };
}

/**
 * A decision ends only a decision of its own part that still binds, so that it has the same yes
 * behind it; and a choice of one person inside their team ends only a choice of that person.
 */
async function assertReplaces(label: string, replaces: string, part: Part, ctx: WorkWriteContext): Promise<void> {
  const [[note], yeses] = await Promise.all([
    ctx.client.storedRows<{ kind: string; part?: string; archived?: boolean }>('note', { slug: replaces }),
    ctx.client.storedRows<{ person: string }>('work_note_yeses', { note: replaces }),
  ]);
  const why =
    note?.kind !== 'decision'
      ? `no decision ${replaces} in the base`
      : note.archived === true
        ? `a newer decision replaced ${replaces} already`
        : note.part !== part
          ? `${replaces} is of the part ${note.part ?? '(none)'}, and this one is of the part ${part}`
          : part === 'team' && !yeses.some((r) => r.person === ctx.me.slug)
            ? `${replaces} is the choice of ${yeses.map((r) => r.person).join(', ') || 'nobody'}, for their team`
            : null;
  if (why !== null) throw new WorkError(`${label}: --replaces: refused: ${why}.`);
}

/** A choice inside one team's work is about an Area, or about work that this person holds or asked for. */
async function assertTeamsOwn(about: About, ctx: WorkWriteContext): Promise<void> {
  if (about.kind === 'area') return;
  const { slug, kind } = about;
  const holder = await holderOf(ctx.client, 'awork decide', kind, slug);
  if (holder.slug === ctx.me.slug) return;
  if (kind === 'task') {
    const raised = await ctx.client.storedRows<{ person: string }>('work_task_raised_by_person', { task: slug });
    if (raised.some((r) => r.person === ctx.me.slug)) return;
  }
  throw new WorkError(
    `awork decide: refused: ${named(holder)} holds ${slug}, so it is not a choice of your team alone. Propose it to all: awork propose --part product ... Or add a line for them: awork note ${kind === 'task' ? slug : '<task>'} "<one line>"`,
  );
}

/** The line that a yes leaves in the decision's text. The link (NoteYesByPerson) is what counts. */
function yesLine(ctx: WorkWriteContext, said?: string, where?: string): string {
  return `Yes: ${named(ctx.me)}, ${dayOf(ctx.now)}${said ? `: "${said}"` : ''}${where ? ` (${where})` : ''}, recorded by ${byLabel(ctx)}`;
}

/** The record of what a decision replaced. Its own write has ended that one already. */
async function linkReplaced(ctx: WorkWriteContext, completed: string[], note: string, replaces: string | null): Promise<void> {
  if (!replaces) return;
  await runStep(completed, `link_notes(${note}->${replaces})`, () => ctx.client.invokeMutation('link_notes', { note, other: replaces }));
}

/** What a proposal is about, or null when the base does not say it. */
export async function findAbout(client: WorkClient, proposal: string): Promise<About | null> {
  const [task] = await client.storedRows<{ slug: string }>('work_task_about_task', { task: proposal });
  if (task) return { kind: 'task', slug: task.slug };
  const { projects, areas } = await loadTaskAreasAndProjects(client, proposal);
  if (projects[0]) return { kind: 'project', slug: projects[0] };
  return areas[0] ? { kind: 'area', slug: areas[0] } : null;
}

/** The decision Note's slug, refused when the base has it. */
async function newDecisionSlug(client: WorkClient, verb: string, suffix: string): Promise<string> {
  const slug = `nt-dec-${suffix}`;
  if ((await client.storedRows<{ slug: string }>('note', { slug })).length > 0) {
    throw new WorkError(`awork ${verb}: decision Note already exists: ${slug}`);
  }
  return slug;
}

/** A decision in one step, by the one person whose yes is enough. The caller checked that. */
async function writeDecision(verb: 'decide' | 'propose', d: NewDecision, ctx: WorkWriteContext): Promise<CommandOutput> {
  const completed: string[] = [];
  let note = '';
  await runStep(completed, 'add_decision', () =>
    ctx.client.atOnce(async (at) => {
      if (d.replaces !== null) await assertReplaces(`awork ${verb}`, d.replaces, d.part, ctx);
      if (d.part === 'team') await assertTeamsOwn(d.about, ctx);
      note = await newDecisionSlug(ctx.client, verb, `${d.date}-${slugifyWords(d.means, 5)}`);
      const body = `${d.text}\n${yesLine(ctx)}`;
      await ctx.client.invokeMutation(
        `add_decision_about_${d.about.kind}`,
        { slug: note, name: d.means, part: d.part, standing: d.standing, date: d.date, body, yes: ctx.me.slug, about: d.about.slug, replaces: d.replaces },
        at,
      );
    }),
  );
  await linkReplaced(ctx, completed, note, d.replaces);
  return {
    text: `decided ${note} (about ${d.about.slug}, part ${d.part}${d.standing ? ', standing' : ''}, yes: ${ctx.me.slug})${d.replaces ? `; it ${replacesLine(d.replaces)}` : ''}`,
    json: { verb, note, about: d.about.slug, part: d.part, ...(d.standing ? { standing: true } : {}), date: d.date, name: d.means, yes: [ctx.me.slug], ...(d.replaces ? { replaces: d.replaces } : {}) },
    exitCode: EXIT_OK,
    logTarget: `${verb}:${note}`,
  };
}

async function cmdWorkDecide(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const d = await parseDecision('decide', args, ctx);
  if (d.part === 'product') {
    throw new WorkError('awork decide: refused: a decision of the part product needs the yes of two persons. Propose it: awork propose --part product ...');
  }
  if (d.part === 'team') return writeDecision('decide', d, ctx);
  const holder = await hostedHolder(ctx.client, 'awork decide');
  if (holder.slug !== ctx.me.slug) {
    throw new WorkError(
      `awork decide: refused: ${named(holder)} holds the hosted service, and only their yes decides for the part hosted (this key is ${ctx.me.slug}). Propose it: awork propose --part hosted ...`,
    );
  }
  return writeDecision('decide', d, ctx);
}

async function cmdWorkPropose(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const d = await parseDecision('propose', args, ctx);
  if (d.part === 'team') throw new WorkError('awork propose: a choice inside the work of your own team needs no second yes: awork decide --part team ...');
  const holder = d.part === 'hosted' ? await hostedHolder(ctx.client, 'awork propose') : null;
  if (holder?.slug === ctx.me.slug) return writeDecision('propose', d, ctx);

  const slug = `task-proposal-${d.date}-${slugifyWords(d.means, 5)}`;
  const completed: string[] = [];
  await runStep(completed, `add_proposal(${slug})`, () =>
    ctx.client.atOnce(async (at) => {
      if ((await ctx.client.storedRows<{ slug: string }>('task', { slug })).length > 0) {
        throw new WorkError(`awork propose: proposal already exists: ${slug}`);
      }
      if (d.moveTo && d.about.kind !== 'area') await assertMovable(ctx.client, 'awork propose: --move-to', d.about.kind, d.about.slug);
      const body = `${d.text}\n${yesLine(ctx)}`;
      await ctx.client.invokeMutation(
        `add_proposal_about_${d.about.kind}`,
        {
          slug,
          name: d.means,
          part: d.part,
          standing: d.standing,
          body,
          person: ctx.me.slug,
          about: d.about.slug,
          replaces: d.replaces,
          ...(d.about.kind === 'area' ? {} : { move_to: d.moveTo?.slug ?? null }),
        },
        at,
      );
    }),
  );
  await linkRaisedByAgent(ctx, completed, slug);

  const needs = holder ? `the yes of ${named(holder)}` : 'the yes of one other person';
  return {
    text: `proposed ${slug} (about ${d.about.slug}, part ${d.part}${d.standing ? ', standing' : ''}${d.moveTo ? `, ${movesLine(d.about.slug, d.moveTo.slug)}` : ''}${d.replaces ? `, ${replacesLine(d.replaces)}` : ''}, yes: ${ctx.me.slug}); it needs ${needs}: awork confirm ${slug}`,
    json: { verb: 'propose', slug, status: 'inbox', about: d.about.slug, part: d.part, ...(d.standing ? { standing: true } : {}), ...(d.moveTo ? { move_to: d.moveTo.slug } : {}), ...(d.replaces ? { replaces: d.replaces } : {}), date: d.date, name: d.means, yes: [ctx.me.slug] },
    exitCode: EXIT_OK,
    logTarget: `propose:${slug}`,
  };
}

/** The open proposal as it is now, for `confirm` and `refuse`. */
async function readProposal(ctx: WorkWriteContext, verb: 'confirm' | 'refuse', slug: string): Promise<RawTaskRow> {
  if (!slug.startsWith('task-proposal-')) {
    throw new WorkError(`awork ${verb}: "${slug}" is not a decision proposal (expected task-proposal-...).`);
  }
  const proposal = await readTaskNow(ctx.client, `awork ${verb}`, slug);
  if (proposal.status === 'done' || proposal.status === 'cancelled') {
    throw new WorkError(`awork ${verb}: proposal ${slug} is already ${proposal.status}.`);
  }
  return proposal;
}

async function cmdWorkConfirm(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--said', '--where']));
  const said = oneFlag(flags, '--said')?.trim();
  const where = oneFlag(flags, '--where')?.trim();
  if (positionals.length !== 1) throw new UsageError(CONFIRM_USAGE);
  const slug = positionals[0]!.trim();

  const today = dayOf(ctx.now);
  const completed: string[] = [];
  let done: { note: string | null; part: Part; yes: string[]; holder: PersonRow | null; replaces: string | null; move?: { kind: HeldKind; slug: string; to: string } } | undefined;
  await runStep(completed, `confirm(${slug})`, async () => {
    // Who said yes is read in the same step that writes the decision: two confirms at one
    // instant make one decision, and a yes that is there already is not counted again.
    done = await ctx.client.atOnce(async (at) => {
      const proposal = await readProposal(ctx, 'confirm', slug);
      const yes = (await ctx.client.storedRows<{ person: string }>('work_task_yeses', { task: slug })).map((r) => r.person);
      const { part } = proposal;
      if (!isPart(part) || yes.length === 0) throw new WorkError(`awork confirm: ${slug} has no part or no first yes; propose it again.`);
      const holder = part === 'hosted' ? await hostedHolder(ctx.client, 'awork confirm') : null;
      if (yes.includes(ctx.me.slug)) {
        const other = holder ? `it needs the yes of ${named(holder)}` : 'the second yes is another person\'s, with their own key';
        throw new WorkError(`awork confirm: refused: ${ctx.me.slug} already said yes to ${slug}; ${other}.`);
      }
      if (holder && holder.slug !== ctx.me.slug) {
        await ctx.client.invokeMutation('link_task_yes_by_person', { task: slug, person: ctx.me.slug }, at);
        return { note: null, part, yes: [...yes, ctx.me.slug], holder, replaces: null };
      }
      const note = await newDecisionSlug(ctx.client, 'confirm', slug.replace(/^task-proposal-/, ''));
      const about = await findAbout(ctx.client, slug);
      if (!about) throw new WorkError(`awork confirm: ${slug} is about nothing; propose it again.`);
      const replaces = proposal.replaces ?? null;
      if (replaces !== null) await assertReplaces('awork confirm', replaces, part, ctx);
      const decision = {
        proposal: slug,
        note,
        name: proposal.name,
        part,
        standing: proposal.standing === true ? true : null,
        about: about.slug,
        date: dateFromProposalSlug(slug) ?? today,
        body: appendBodyLine(proposal.body, yesLine(ctx, said, where)),
        completed_on: today,
        produced: [note],
        replaces,
      };
      if (holder) {
        await ctx.client.invokeMutation(`confirm_proposal_one_about_${about.kind}`, { ...decision, proposer: yes[0], yes: ctx.me.slug }, at);
      } else {
        const moveTo = about.kind === 'area' ? {} : { move_to: proposal.move_to ?? null };
        await ctx.client.invokeMutation(`confirm_proposal_two_about_${about.kind}`, { ...decision, ...moveTo, first: yes[0], second: ctx.me.slug }, at);
      }
      return { note, part, yes: [...yes, ctx.me.slug], holder, replaces, ...(proposal.move_to && about.kind !== 'area' ? { move: { kind: about.kind, slug: about.slug, to: proposal.move_to } } : {}) };
    });
  });
  const { note, part, yes, holder, replaces, move } = done!;

  if (note === null) {
    return {
      text: `yes of ${ctx.me.slug} recorded on ${slug}; it stays a proposal until ${named(holder!)} says yes`,
      json: { verb: 'confirm', proposal: slug, part, decided: false, yes, needs: holder!.slug },
      exitCode: EXIT_OK,
      logTarget: `confirm:${slug}`,
    };
  }
  if (holder) {
    for (const person of yes.filter((p) => p !== ctx.me.slug)) {
      await runStep(completed, `link_note_yes_by_person(${person})`, () =>
        ctx.client.invokeMutation('link_note_yes_by_person', { note, person }),
      );
    }
  }
  await linkReplaced(ctx, completed, note, replaces);
  const freed = await setFreeWaitingTasks(ctx.client, 'Task', slug);
  // The mark of the hosted service can be newer than the proposal.
  // The decision is written: when this read fails, the answer says so, and is no error.
  const stays = move === undefined ? false : await hostedBy(ctx.client, move.kind, move.slug).then((by) => by !== null, () => null);
  const moves = move && (stays === null
    ? `the decision stands. Whether it moves ${move.slug} now could not be read: awork ${move.slug}`
    : stays
      ? `it moves nothing now: ${move.slug} belongs to the hosted service, and only its holder hands it over`
      : `it ${movesLine(move.slug, move.to)}, with any person's key: awork set ${move.slug} --owner ${move.to} --by-decision ${note}`);
  return {
    text: [
      `confirmed ${slug} -> ${note} (part ${part}, yes: ${yes.join(', ')})`,
      ...(replaces ? [`it ${replacesLine(replaces)}`] : []),
      ...(moves ? [moves] : []),
      ...freed.map((f) => `set free: ${f}`),
    ].join('\n'),
    json: { verb: 'confirm', proposal: slug, part, decided: true, yes, note, ...(move ? { move_to: move.to, movable: stays === null ? null : !stays } : {}), completed_on: today, ...(replaces ? { replaces } : {}), ...(freed.length > 0 ? { freed } : {}) },
    exitCode: EXIT_OK,
    logTarget: `confirm:${note}`,
  };
}

async function cmdWorkRefuse(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--said', '--where']));
  const said = oneFlag(flags, '--said')?.trim();
  const where = oneFlag(flags, '--where')?.trim();
  if (positionals.length !== 1 || !said) throw new UsageError(REFUSE_USAGE);
  const slug = positionals[0]!.trim();
  const line = `Refused by ${named(ctx.me)}, ${dayOf(ctx.now)}: "${said}"${where ? ` (${where})` : ''}, recorded by ${byLabel(ctx)}`;
  await ctx.client.atOnce(async (at) => {
    const proposal = await readProposal(ctx, 'refuse', slug);
    await ctx.client.invokeMutation('cancel_task', { slug, body: appendBodyLine(proposal.body, line), person: ctx.me.slug }, at);
  });
  const freed = await setFreeWaitingTasks(ctx.client, 'Task', slug);
  return {
    text: [`refused ${slug} (cancelled)`, ...freed.map((f) => `set free: ${f}`)].join('\n'),
    json: { verb: 'refuse', proposal: slug, status: 'cancelled', by: ctx.me.slug, ...(freed.length > 0 ? { freed } : {}) },
    exitCode: EXIT_OK,
    logTarget: `refuse:${slug}`,
  };
}

// ── 9. awork drop <task|project> --why "<words>" ──────────────────────────

async function cmdWorkDrop(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--why']));
  const why = oneFlag(flags, '--why')?.trim();
  if (positionals.length !== 1 || !why) {
    throw new UsageError('usage: awork drop <task|project> --why "<words>"');
  }
  const slug = positionals[0]!.trim();
  if (slug.startsWith('task-proposal-')) {
    throw new WorkError(`awork drop: "${slug}" is a decision proposal; use awork refuse.`);
  }
  const by = byLabel(ctx);
  const today = dayOf(ctx.now);

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);
  const json: Record<string, unknown> = { verb: 'drop' };
  let lines: string[];
  let freed: string[];

  if (taskRows.length > 0) {
    const task = await ctx.client.atOnce(async (at) => {
      const now = await readTaskNow(ctx.client, 'awork drop', slug);
      if (now.status === 'done' || now.status === 'cancelled') {
        throw new WorkError(`awork drop: ${slug} is already ${now.status}.`);
      }
      await assertHolder(ctx, 'awork drop', 'task', slug);
      const body = appendBodyLine(now.body, `Dropped, ${today}: ${why} (by ${by})`);
      await ctx.client.invokeMutation('cancel_task', { slug, body, person: ctx.me.slug }, at);
      return now;
    });
    await clearWaitingState(ctx, 'awork drop', task);
    freed = await setFreeWaitingTasks(ctx.client, 'Task', slug);
    lines = [`dropped ${slug} (cancelled)`];
    Object.assign(json, { kind: 'Task', slug, status: 'cancelled', why, by });
  } else if (projectRows.length > 0) {
    await ctx.client.atOnce(async (at) => {
      const project = await readProjectNow(ctx.client, 'awork drop', slug);
      if (project.status === 'completed' || project.status === 'abandoned') {
        throw new WorkError(`awork drop: ${slug} is already ${project.status}.`);
      }
      await assertHolder(ctx, 'awork drop', 'project', slug);
      const openTasks = await ctx.client.storedRows<{ slug: string }>('work_project_open_tasks', { project: slug });
      if (openTasks.length > 0) {
        const names = openTasks.map((t) => t.slug).join(', ');
        throw new WorkError(`awork drop: cannot drop Project ${slug} while tasks are open: ${names}`);
      }
      const body = appendBodyLine(project.body, `Dropped on ${today}: ${why} (recorded by ${by}).`);
      await ctx.client.invokeMutation('update_project_status_and_body', { slug, status: 'abandoned', finished: today, body }, at);
    });
    freed = await setFreeWaitingTasks(ctx.client, 'Project', slug);
    lines = [`dropped ${slug} (abandoned)`];
    Object.assign(json, { kind: 'Project', slug, status: 'abandoned', finished: today, why, by });
  } else {
    throw new WorkError(`awork drop: Task or Project not found: ${slug}`);
  }

  for (const f of freed) lines.push(`set free: ${f}`);
  if (freed.length > 0) json.freed = freed;
  return { text: lines.join('\n'), json, exitCode: EXIT_OK, logTarget: `drop:${slug}` };
}

// ── 10. The text of a Task ───────────────────────────────────────────────────

async function readTaskNow(client: WorkClient, label: string, slug: string): Promise<RawTaskRow> {
  const rows = await client.storedRows<RawTaskRow>('task', { slug });
  if (rows.length === 0) throw new WorkError(`${label}: Task not found: ${slug}`);
  return rows[0]!;
}

async function readProjectNow(client: WorkClient, label: string, slug: string): Promise<RawProjectRow> {
  const [row] = await client.storedRows<RawProjectRow>('project', { slug });
  if (!row) throw new WorkError(`${label}: Project not found: ${slug}`);
  return row;
}

/**
 * The one way to write a Task's text (but for a verb whose own query also writes it), for its
 * holder only: `change` gets the Task as it is now, and what it gives is written. The name stays
 * when it gives none, and `null` writes nothing. Returns what `change` gave. The stored write
 * replaces the whole text, so it lands only when nothing was written since the read; else `change`
 * runs again on the new text, and no words are lost.
 */
export async function changeTaskText<T extends { name?: string; body: string | null }>(
  ctx: Pick<WorkWriteContext, 'client' | 'me'>,
  label: string,
  slug: string,
  change: (now: RawTaskRow) => T | null,
): Promise<T | null> {
  return ctx.client.atOnce(async (at) => {
    const now = await readTaskNow(ctx.client, label, slug);
    await assertHolder(ctx, label, 'task', slug);
    const next = change(now);
    if (next) {
      await ctx.client.invokeMutation(
        'update_task_text',
        { slug, name: next.name ?? now.name, brief: now.brief ?? null, body: next.body },
        at,
      );
    }
    return next;
  });
}

/** `changeTaskText` for a Project. */
async function changeProjectText(
  ctx: Pick<WorkWriteContext, 'client' | 'me'>,
  label: string,
  slug: string,
  change: (now: RawProjectRow) => { name?: string; outcome?: string; body?: string },
): Promise<RawProjectRow> {
  return ctx.client.atOnce(async (at) => {
    const now = await readProjectNow(ctx.client, label, slug);
    await assertHolder(ctx, label, 'project', slug);
    const next = { ...now, ...change(now) };
    await ctx.client.invokeMutation(
      'update_project_text',
      { slug, name: next.name, outcome: next.outcome ?? null, brief: next.brief ?? null, body: next.body ?? null },
      at,
    );
    return next;
  });
}

// ── 10a. awork text <task|project> [--name] [--outcome] [--body|--body-file] ─

const TEXT_USAGE =
  'usage: awork text <task|project> [--name "<what>"] [--outcome "<what done looks like>"] [--body "<text>" | --body-file <file|->] [--mark <mark>]';

async function cmdWorkText(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(
    args,
    new Set(['--name', '--outcome', '--body', '--body-file', '--mark']),
  );
  const mark = oneFlag(flags, '--mark')?.trim().toLowerCase();
  if (mark !== undefined && !/^[0-9a-f]{8}$/.test(mark)) {
    throw new UsageError('awork text: --mark takes the 8 characters that `awork <task>` prints as "mark".');
  }
  const nameRaw = oneFlag(flags, '--name');
  const outcomeRaw = oneFlag(flags, '--outcome');
  const bodySpec = parseBodySpec('text', flags);

  if (positionals.length !== 1 || (nameRaw === undefined && outcomeRaw === undefined && bodySpec.kind === 'none')) {
    throw new UsageError(TEXT_USAGE);
  }

  let newName: string | undefined;
  if (nameRaw !== undefined) {
    const trimmed = nameRaw.trim();
    if (!trimmed) {
      throw new UsageError('awork text: option "--name" requires a non-empty value');
    }
    newName = trimmed;
  }

  let newOutcome: string | undefined;
  if (outcomeRaw !== undefined) {
    const trimmed = outcomeRaw.trim();
    if (!trimmed) {
      throw new UsageError('awork text: option "--outcome" requires a non-empty value');
    }
    newOutcome = trimmed;
  }

  const slug = positionals[0]!.trim();
  if (slug.startsWith('task-proposal-')) {
    throw new WorkError(`awork text: "${slug}" is a decision proposal; a yes was given to its words, so they cannot be edited.`);
  }

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);

  if (taskRows.length > 0) {
    if (newOutcome !== undefined) {
      throw new UsageError('awork text: --outcome is only valid for a Project, not a Task.');
    }
    const task = taskRows[0]!;
    // A done Task's text can still change (its plan lines); its status never does here.
    const refuseDropped = ({ status }: RawTaskRow): void => {
      if (status === 'cancelled') throw new WorkError(`awork text: ${slug} is already ${status}.`);
    };
    refuseDropped(task);

    const newBody = await loadBodySpec('text', bodySpec, ctx);

    const written = (await changeTaskText(ctx, 'awork text', slug, (now) => {
      refuseDropped(now);
      if (mark !== undefined && mark !== textMark(now.body)) {
        throw new WorkError(
          `awork text: the text of ${slug} changed since mark ${mark}; nothing is written. Read it again (awork ${slug}), put your change into the new text, and write with the new mark.`,
        );
      }
      // What this call does not change is written back as it is now, not as it was read above.
      const body = newBody !== undefined ? newBody : (now.body ?? null);
      return {
        name: newName ?? now.name,
        body,
        // With a mark, the writer saw this text: a step that is gone is their choice.
        lost: newBody !== undefined && mark === undefined ? lostOpenSteps(now.body, newBody) : [],
      };
    }))!;

    const updatedFields: string[] = [];
    if (newName !== undefined) updatedFields.push('name');
    if (newBody !== undefined) updatedFields.push('body');

    const json: Record<string, unknown> = {
      verb: 'text',
      kind: 'Task',
      slug,
      name: written.name,
      updated: updatedFields,
      mark: textMark(written.body),
    };
    if (written.body !== null) json.body_length = written.body.length;
    if (written.lost.length > 0) json.open_steps_removed = written.lost;

    const lines = [`updated ${slug} (${updatedFields.join(', ')})  mark: ${textMark(written.body)}`];
    for (const step of written.lost) {
      const part = step.under !== undefined ? ` (a part of "${step.under}")` : '';
      lines.push(`this write took out an open step: "${step.title}"${part}${step.about ? `: ${step.about}` : ''}`);
    }
    if (written.lost.length > 0) {
      lines.push(`If that is a loss, add it again: awork step ${slug} "<title>" [--about "<description>"] [--under "<step title>"]`);
    }

    return {
      text: lines.join('\n'),
      json,
      exitCode: EXIT_OK,
      logTarget: `text:${slug}`,
    };
  }

  if (projectRows.length > 0) {
    if (mark !== undefined) throw new UsageError('awork text: --mark is only valid for a Task, not a Project.');
    const project = projectRows[0]!;
    if (project.status === 'completed' || project.status === 'abandoned') {
      throw new WorkError(`awork text: ${slug} is already ${project.status}.`);
    }

    const newBody = await loadBodySpec('text', bodySpec, ctx);

    // What this call does not change is written back as it is now, not as it was read above.
    const written = await changeProjectText(ctx, 'awork text', slug, () => ({
      ...(newName !== undefined ? { name: newName } : {}),
      ...(newOutcome !== undefined ? { outcome: newOutcome } : {}),
      ...(newBody !== undefined ? { body: newBody } : {}),
    }));

    const updatedFields: string[] = [];
    if (newName !== undefined) updatedFields.push('name');
    if (newOutcome !== undefined) updatedFields.push('outcome');
    if (newBody !== undefined) updatedFields.push('body');

    const json: Record<string, unknown> = {
      verb: 'text',
      kind: 'Project',
      slug,
      name: written.name,
      updated: updatedFields,
    };
    if (written.outcome !== undefined) json.outcome = written.outcome;
    if (written.body !== undefined) json.body_length = written.body.length;

    return {
      text: `updated ${slug} (${updatedFields.join(', ')})`,
      json,
      exitCode: EXIT_OK,
      logTarget: `text:${slug}`,
    };
  }

  throw new WorkError(`awork text: Task or Project not found: ${slug}`);
}

// ── 10b. awork step <task> "<title>" [--about] [--under] ──────────────────

const STEP_USAGE =
  'usage: awork step <task> "<title>" [--about "<description>"] [--under "<step title>"]';

async function cmdWorkStep(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--about', '--under']));
  const aboutRaw = oneFlag(flags, '--about');
  const under = oneFlag(flags, '--under')?.trim();
  if (positionals.length !== 2 || under === '') {
    throw new UsageError(STEP_USAGE);
  }
  const step: NewStep = {
    title: checkStepTitle(positionals[1]!),
    about: aboutRaw === undefined ? undefined : checkStepAbout(aboutRaw),
    under,
  };

  const slug = positionals[0]!.trim();
  if (slug.startsWith('task-proposal-')) {
    throw new WorkError(`awork step: "${slug}" is a decision proposal; a yes was given to its words, so they cannot be edited.`);
  }
  if (slug.startsWith('proj-')) {
    throw new WorkError(
      `awork step: ${slug} is a Project, and only a Task has a plan. Add a Task to it: awork add --project ${slug} "<what>"`,
    );
  }

  const meta = await loadTaskAreasAndProjects(ctx.client, slug);
  const home = meta.projects[0]
    ? `--project ${meta.projects[0]}`
    : `--area ${meta.areas[0]?.replace(/^area-/, '') ?? '<area>'}`;
  const where = under !== undefined ? `${slug}, under "${under}"` : slug;

  const changeOf = (task: RawTaskRow): PlanChange => {
    if (task.status === 'done' || task.status === 'cancelled') {
      throw new WorkError(
        `awork step: ${slug} is already ${task.status}, so nobody would do a new step in it. ${searchFirst('add the step there', home)}`,
      );
    }
    return addPlanStep(task.body, step);
  };

  const written = await changeTaskText(ctx, 'awork step', slug, (now) => {
    const { added, body } = changeOf(now);
    return added ? { body } : null;
  });
  return {
    text: written
      ? `added a step to ${where}: "${step.title}"`
      : `already an open step of ${where}: "${step.title}" (nothing changed)`,
    json: {
      verb: 'step',
      kind: 'Task',
      slug,
      title: step.title,
      ...(under !== undefined ? { under } : {}),
      added: written !== null,
    },
    exitCode: EXIT_OK,
    logTarget: `step:${slug}`,
  };
}

// ── 11. awork urgent <task|project> [--off] --said "<words>" [--on <date>] ─

const URGENT_USAGE =
  'usage: awork urgent <task|project> --said "<words>" [--on <YYYY-MM-DD>] | awork urgent <task|project> --off --said "<words>"';

async function cmdWorkUrgent(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, bools, positionals } = parseFlags(
    args,
    new Set(['--said', '--on']),
    new Set(['--off']),
  );
  const off = bools.has('--off');
  const said = oneFlag(flags, '--said')?.trim();
  const onRaw = oneFlag(flags, '--on')?.trim();

  if (positionals.length !== 1) {
    throw new UsageError(URGENT_USAGE);
  }
  if (!said) {
    throw new UsageError('awork urgent: --said "<words>" is required.');
  }
  if (off && onRaw !== undefined) {
    throw new UsageError('awork urgent: --on cannot be used with --off.');
  }
  if (onRaw !== undefined && !isValidIsoDate(onRaw)) {
    throw new UsageError(`awork urgent: --on must be a valid YYYY-MM-DD date (got "${onRaw}").`);
  }

  const slug = positionals[0]!.trim();
  if (!slug) {
    throw new UsageError(URGENT_USAGE);
  }
  assertNotProposal('urgent', slug);

  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);

  let kind: 'Task' | 'Project';
  let item: RawTaskRow | RawProjectRow;

  if (taskRows.length > 0) {
    kind = 'Task';
    item = taskRows[0]!;
    if (item.status === 'done' || item.status === 'cancelled') {
      throw new WorkError(`awork urgent: ${slug} is already ${item.status}.`);
    }
  } else if (projectRows.length > 0) {
    kind = 'Project';
    item = projectRows[0]!;
    if (item.status === 'completed' || item.status === 'abandoned') {
      throw new WorkError(`awork urgent: ${slug} is already ${item.status}.`);
    }
  } else {
    throw new WorkError(`awork urgent: Task or Project not found: ${slug}`);
  }
  const held: HeldKind = kind === 'Task' ? 'task' : 'project';
  await assertHolder(ctx, 'awork urgent', held, slug);
  const write = holderWrites(ctx, 'awork urgent', held, slug);

  const via = byLabel(ctx);

  if (off) {
    if (item.urgent !== true) {
      return {
        text: `${slug} is not urgent (no change)`,
        json: { verb: 'urgent', kind, slug, changed: false },
        exitCode: EXIT_OK,
        logTarget: `urgent:${slug}`,
      };
    }

    const today = dayOf(ctx.now);
    const prevOn = isoOrNull(item.urgent_on) ?? 'unknown';
    const prevWords = typeof item.urgent_words === 'string' && item.urgent_words.trim().length > 0 ? item.urgent_words.trim() : '';
    const traceLine = `Was urgent from ${prevOn} ("${prevWords}"). Mark removed on ${today}: "${said}" (${via}).`;
    await ctx.client.atOnce(async (at) => {
      const now = kind === 'Task' ? await readTaskNow(ctx.client, 'awork urgent', slug) : await readProjectNow(ctx.client, 'awork urgent', slug);
      await assertHolder(ctx, 'awork urgent', held, slug);
      await ctx.client.invokeMutation(
        kind === 'Task' ? 'clear_task_urgent' : 'clear_project_urgent',
        { slug, body: appendBodyLine(now.body, traceLine), urgent: null, urgent_on: null, urgent_words: null, urgent_via: null },
        at,
      );
    });

    return {
      text: `cleared urgent on ${slug}`,
      json: { verb: 'urgent', kind, slug, changed: true, removed_on: today, via },
      exitCode: EXIT_OK,
      logTarget: `urgent:${slug}`,
    };
  }

  const urgentOn = onRaw ?? dayOf(ctx.now);
  const mutation = kind === 'Task' ? 'set_task_urgent' : 'set_project_urgent';

  if (item.urgent === true) {
    const prevOn = isoOrNull(item.urgent_on) ?? 'unknown';
    const prevWords = typeof item.urgent_words === 'string' && item.urgent_words.trim().length > 0 ? item.urgent_words.trim() : '';
    const existingVia = typeof item.urgent_via === 'string' && item.urgent_via.trim().length > 0 ? item.urgent_via.trim() : via;

    if (prevOn === urgentOn && prevWords === said) {
      return {
        text: `${slug} is already urgent (${urgentOn}, "${said}", via ${existingVia}; no change)`,
        json: {
          verb: 'urgent',
          kind,
          slug,
          urgent: true,
          urgent_on: urgentOn,
          urgent_words: said,
          urgent_via: existingVia,
          changed: false,
        },
        exitCode: EXIT_OK,
        logTarget: `urgent:${slug}`,
      };
    }

    const traceLine = `Urgent again on ${urgentOn}: "${said}" (${via}); before: ${prevOn}, "${prevWords}".`;
    const completed: string[] = [];
    await runStep(completed, `text(${slug})`, () =>
      kind === 'Task'
        ? changeTaskText(ctx, 'awork urgent', slug, (now) => ({ body: appendBodyLine(now.body, traceLine) }))
        : changeProjectText(ctx, 'awork urgent', slug, (now) => ({ body: appendBodyLine(now.body, traceLine) })),
    );
    await runStep(completed, `${mutation}(${slug})`, () =>
      write(mutation, {
        slug,
        urgent_on: urgentOn,
        urgent_words: said,
        urgent_via: via,
      }),
    );

    return {
      text: `urgent ${slug} (${urgentOn}, "${said}", via ${via})`,
      json: {
        verb: 'urgent',
        kind,
        slug,
        urgent: true,
        urgent_on: urgentOn,
        urgent_words: said,
        urgent_via: via,
        changed: true,
      },
      exitCode: EXIT_OK,
      logTarget: `urgent:${slug}`,
    };
  }

  await write(mutation, {
    slug,
    urgent_on: urgentOn,
    urgent_words: said,
    urgent_via: via,
  });

  return {
    text: `urgent ${slug} (${urgentOn}, "${said}", via ${via})`,
    json: {
      verb: 'urgent',
      kind,
      slug,
      urgent: true,
      urgent_on: urgentOn,
      urgent_words: said,
      urgent_via: via,
    },
    exitCode: EXIT_OK,
    logTarget: `urgent:${slug}`,
  };
}

// ── 12. awork project add --area <area> "<name>" [--owner <person>] [--outcome] [--body] ─────

const PROJECT_ADD_USAGE =
  'usage: awork project add --area <area> "<name>" [--owner <person>] [--outcome "<what done looks like>"] [--hosted] [--body "<text>" | --body-file <file|->]';

function nextProjectSlugForArea(
  areaSlug: string,
  name: string,
  existingProjects: ReadonlyArray<{ slug: string; name: string }>,
): { slug: string; existing?: { slug: string; name: string } } {
  const wordsSlug = slugifyWords(name, 6);
  const normName = name.trim().toLowerCase();

  for (const p of existingProjects) {
    if (p.name.trim().toLowerCase() === normName) {
      return { slug: p.slug, existing: p };
    }
    const suffixMatch = /^proj-[a-z]+\d+-(.+)$/.exec(p.slug);
    if (suffixMatch && suffixMatch[1] === wordsSlug) {
      return { slug: p.slug, existing: p };
    }
  }

  let letter: string | undefined;
  let maxNum = 0;
  for (const p of existingProjects) {
    const m = /^proj-([a-z]+)(\d+)-/.exec(p.slug);
    if (!m) continue;
    if (!letter) letter = m[1]!;
    if (m[1] === letter) {
      maxNum = Math.max(maxNum, Number(m[2]));
    }
  }
  if (!letter) {
    const areaBase = areaSlug.replace(/^area-/, '').toLowerCase();
    const firstAlpha = /[a-z]/.exec(areaBase)?.[0];
    letter = firstAlpha ?? 'p';
  }
  return { slug: `proj-${letter}${maxNum + 1}-${wordsSlug}` };
}

async function cmdWorkProject(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args[0] !== 'add') {
    throw new UsageError(PROJECT_ADD_USAGE);
  }
  const { flags, bools, positionals } = parseFlags(
    args.slice(1),
    new Set(['--area', '--owner', '--outcome', '--body', '--body-file']),
    new Set(['--hosted']),
  );
  const hosted = bools.has('--hosted');
  const areaRaw = oneFlag(flags, '--area')?.trim();
  const ownerRaw = oneFlag(flags, '--owner')?.trim();
  const outcomeRaw = oneFlag(flags, '--outcome');
  const bodySpec = parseBodySpec('project add', flags);
  const name = positionals.join(' ').trim();

  if (!areaRaw || !name) {
    throw new UsageError(PROJECT_ADD_USAGE);
  }
  let outcome: string | null = null;
  if (outcomeRaw !== undefined) {
    const trimmed = outcomeRaw.trim();
    if (!trimmed) {
      throw new UsageError('awork project add: option "--outcome" requires a non-empty value');
    }
    outcome = trimmed;
  }

  const body = (await loadBodySpec('project add', bodySpec, ctx)) ?? null;

  const allAreas = await ctx.client.storedRows<RawAreaRow>('work_product_areas');
  const areaSlug = normalizeAreaInput(areaRaw);
  if (!allAreas.some((a) => a.slug === areaSlug)) {
    throw await unknownOrArchivedAreaError(ctx.client, 'project add', areaRaw, areaSlug, allAreas);
  }
  const holder = ownerRaw === undefined ? ctx.me : await personOrRefuse(ctx.client, 'awork project add: --owner', ownerRaw);
  if (hosted) await assertHoldsHosted(ctx.client, 'awork project add', 'it', holder);

  const today = dayOf(ctx.now);
  const { slug, existing } = await ctx.client.atOnce(async (at) => {
    const inArea = await ctx.client.storedRows<{ slug: string; name: string }>('work_area_all_projects', { area: areaSlug });
    const candidate = nextProjectSlugForArea(areaSlug, name, inArea);
    if (candidate.existing) return candidate;

    let next = candidate.slug;
    const [, letter = 'p', first = '1'] = /^proj-([a-z]+)(\d+)-/.exec(next) ?? [];
    for (let num = Number(first) + 1; (await ctx.client.storedRows<{ slug: string }>('project', { slug: next })).length > 0; num += 1) {
      next = `proj-${letter}${num}-${slugifyWords(name, 6)}`;
    }
    await ctx.client.invokeMutation(
      'add_project',
      { slug: next, name, status: 'active', started: today, outcome, hosted: hosted ? true : null, brief: null, body, area: areaSlug, holder: holder.slug },
      at,
    );
    return { slug: next, existing: undefined };
  });
  if (existing) {
    return {
      text: `already exists ${existing.slug} in ${areaSlug}: ${existing.name}`,
      json: { verb: 'project_add', slug: existing.slug, name: existing.name, area: areaSlug, changed: false },
      exitCode: EXIT_OK,
      logTarget: `project:${existing.slug}`,
    };
  }

  const json: Record<string, unknown> = {
    verb: 'project_add',
    slug,
    name,
    status: 'active',
    area: areaSlug,
    holder: holder.slug,
    started: today,
    changed: true,
  };
  if (outcome) json.outcome = outcome;
  if (hosted) json.hosted = true;

  return {
    text: `added ${slug} [active] in ${areaSlug}, held by ${holder.slug}${hosted ? ', hosted service' : ''}: ${name}`,
    json,
    exitCode: EXIT_OK,
    logTarget: `project:${slug}`,
  };
}

// ── 13. awork pause <project|area> --why "<words>" & awork resume ──────

const PAUSE_USAGE = 'usage: awork pause <project|area> --why "<words>"';
const RESUME_USAGE = 'usage: awork resume <project|area> [--why "<words>"]';

/**
 * `pause` and `resume` of a Project or an Area: the new status, and a line in its text with who and
 * why. A Project only with its holder's key. An Area has no holder: each person may pause it.
 */
async function setPaused(verb: 'pause' | 'resume', args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const usage = verb === 'pause' ? PAUSE_USAGE : RESUME_USAGE;
  const { flags, positionals } = parseFlags(args, new Set(['--why']));
  const why = oneFlag(flags, '--why')?.trim();
  if (positionals.length !== 1 || (verb === 'pause' && !why)) throw new UsageError(usage);
  const input = positionals[0]!.trim();
  const target = verb === 'pause' ? 'paused' : 'active';
  const via = byLabel(ctx);
  // `extractAreaPausedSince` reads this line back: keep the two together.
  const line = `${verb === 'pause' ? 'Paused' : 'Resumed'} on ${dayOf(ctx.now)}${why ? `: ${why}` : ''} (recorded by ${via}).`;

  const { kind, slug, changed } = await ctx.client.atOnce(async (at) => {
    const [[project], [area]] = await Promise.all([
      ctx.client.storedRows<RawProjectRow>('project', { slug: input }),
      ctx.client.storedRows<RawAreaRow>('work_area', { slug: normalizeAreaInput(input) }),
    ]);
    if (project) {
      const { slug, status } = project;
      if (status === 'completed' || status === 'abandoned') throw new WorkError(`awork ${verb}: ${slug} is already ${status}.`);
      await assertHolder(ctx, `awork ${verb}`, 'project', slug);
      if (status !== target) {
        const finished = isoOrNull(project.finished);
        await ctx.client.invokeMutation('update_project_status_and_body', { slug, status: target, finished, body: appendBodyLine(project.body, line) }, at);
      }
      return { kind: 'Project', slug, changed: status !== target };
    }
    if (area) {
      const { slug } = area;
      const status = area.status ?? 'active';
      if (status === 'archived') throw new WorkError(`awork ${verb}: ${slug} is already archived.`);
      if (status !== target) {
        await ctx.client.invokeMutation('update_area_status_and_body', { slug, status: target, body: appendBodyLine(area.body, line) }, at);
      }
      return { kind: 'Area', slug, changed: status !== target };
    }
    throw new WorkError(`awork ${verb}: Project or Area not found: ${input}`);
  });

  return {
    text: changed ? `${verb}d ${slug}${verb === 'resume' ? ' (active)' : ''}` : `${slug} is already ${target} (no change)`,
    json: { verb, kind, slug, status: target, changed, ...(changed ? { ...(why ? { why } : {}), via } : {}) },
    exitCode: EXIT_OK,
    logTarget: `${verb}:${slug}`,
  };
}

// ── 14. awork set <task> [--due] [--remind-at] [--kind] [--for] [--project] [--from [--at]] ─

const SET_USAGE =
  'usage: awork set <task> [--due <YYYY-MM-DD>|none] [--remind-at <ISO datetime>|none] [--kind <kind>] [--for <person>|agent] [--project <project>|none] [--from <note> [--at "<place>"]] | awork set <task|project> --owner <person> [--by-decision <decision>] | awork set <task|project> --hosted yes|no';

const OWNER_USAGE = 'usage: awork set <task|project> --owner <person> [--by-decision <decision>]';
const HOSTED_USAGE = 'usage: awork set <task|project> --hosted yes|no';

/** The slug of the line that a move by a decision leaves: one for each decision, so it moves one time. */
const moveSlug = (decision: string): string => `nt-remark-moved-by-${decision.replace(/^nt-dec-/, '')}`;

/**
 * Why a decision does not give `slug` to the person `to`, or null when it does: it is of the part
 * product, about exactly this thing, with the yes of two persons, and names exactly this person
 * (`move_to`). It still binds, it has moved nothing before, and the holder is the one whom the two
 * persons knew: nobody handed it over since.
 */
async function whyNoMove(client: WorkClient, decision: string, kind: HeldKind, slug: string, to: PersonRow): Promise<string | null> {
  if (decision.startsWith(PROPOSAL)) return `${decision} is a proposal. When a second person confirmed it, give the decision that this made (nt-dec-...).`;
  const [[note], tasks, projects, areas, yeses, moved, [former]] = await Promise.all([
    client.storedRows<{ kind: string; part?: string; archived?: boolean; move_to?: string; created_at: string }>('note', { slug: decision }),
    client.storedRows<{ slug: string }>('work_note_about_task', { note: decision }),
    client.storedRows<{ slug: string }>('work_note_about_project', { note: decision }),
    client.storedRows<{ slug: string }>('work_note_about_area', { note: decision }),
    client.storedRows<{ person: string }>('work_note_yeses', { note: decision }),
    client.storedRows<{ slug: string }>('note', { slug: moveSlug(decision) }),
    client.storedRows<{ until: string }>(`work_${kind}_former_holders`, { [kind]: slug }),
  ]);
  if (note?.kind !== 'decision') return `no decision ${decision} in the base.`;
  if (note.archived === true) return `${decision} does not bind any more: a newer decision replaced it.`;
  if (note.part !== 'product') return `${decision} is of the part ${note.part ?? '(none)'}. Only a decision of the part product, with the yes of two persons, moves a holder.`;
  const about = [...tasks, ...projects, ...areas].map((r) => r.slug);
  if (about.length !== 1 || about[0] !== slug) return `${decision} is about ${about.join(', ') || 'nothing'}, not about ${slug} alone.`;
  const persons = [...new Set(yeses.map((r) => r.person))];
  if (persons.length < 2) return `${decision} has the yes of ${persons.join(', ') || 'nobody'} only. It needs the yes of two persons.`;
  if (!note.move_to) return `${decision} does not name a new holder, so it moves nothing. A decision names one with: awork propose ... --move-to <person>`;
  if (note.move_to !== to.slug) return `${decision} ${movesLine(slug, note.move_to)}, not to ${to.slug}.`;
  if (moved.length > 0) return `${decision} moved the holder of ${slug} already. A decision moves it one time: propose a new one.`;
  // The end of the last holder before is the start of the present one.
  if (former && Date.parse(utcIso(note.created_at)!) < Date.parse(utcIso(former.until)!)) return `${decision} is older than the present holder: propose a new one.`;
  return null;
}

/**
 * A Task or a Project goes to another person: its holder hands it over, or any person moves it by
 * a decision of two. The decision also moves a Task that an agent started: the agent of the old
 * holder loses it, it is `next` again when it was in progress, and its waits stay.
 */
async function handOver(slug: string, ownerRaw: string, decision: string | undefined, ctx: WorkWriteContext): Promise<CommandOutput> {
  const label = 'awork set --owner';
  const next = await personOrRefuse(ctx.client, label, ownerRaw);
  const kind: HeldKind = (await ctx.client.storedRows('task', { slug })).length > 0 ? 'task' : 'project';
  if (kind === 'project') await readProjectNow(ctx.client, label, slug);
  if (slug.startsWith(PROPOSAL)) throw new WorkError(`${label}: ${slug} is a decision proposal; it waits for a yes, not for an owner.`);
  const { from, startedBy, status } = await ctx.client.atOnce(async (at) => {
    const task = kind === 'task' ? await readTaskNow(ctx.client, label, slug) : undefined;
    if (task && isClosed(task.status)) throw new WorkError(`${label}: ${slug} is already ${task.status}.`);
    // The decision before the holder: when another person makes the same move in between, this one
    // then finds the new holder there, and not only a decision that has moved already.
    const whyNot = decision === undefined ? null : await whyNoMove(ctx.client, decision, kind, slug, next);
    const from = await holderOf(ctx.client, label, kind, slug);
    const startedBy = task?.started_by;
    if (from.slug === next.slug) return { from, startedBy, status: task?.status };
    if (decision === undefined) {
      await assertHolder(ctx, label, kind, slug);
      const hosted = next.holds_hosted === true ? null : await hostedBy(ctx.client, kind, slug);
      if (hosted !== null) {
        const first = hosted === slug ? `Take the mark off first: awork set ${slug} --hosted no` : `Take it out of ${hosted} first: awork set ${slug} --project none`;
        throw new WorkError(`${label}: refused: ${slug} belongs to the hosted service, and ${named(next)} does not hold that service. ${first}`);
      }
      if (startedBy) {
        throw new WorkError(`${label}: refused: ${slug} is started by the agent ${startedBy}, which holds it until it is done or dropped.`);
      }
      await ctx.client.invokeMutation(`hand_over_${kind}`, { [kind]: slug, from: from.slug, to: next.slug }, at);
      return { from, startedBy, status: task?.status };
    }
    await assertMovable(ctx.client, 'awork set --by-decision', kind, slug);
    if (whyNot !== null) throw new WorkError(`awork set --by-decision: refused: ${whyNot}`);
    // Not started: `next` is what a Task was before its start, and a wait is not lost.
    const status = task?.status === 'in_progress' ? 'next' : task?.status;
    const line = `Moved from ${named(from)} to ${named(next)} by the decision ${decision}${startedBy ? `; the agent ${startedBy} had started it` : ''}`;
    await ctx.client.invokeMutation(
      `move_${kind}_by_decision`,
      {
        [kind]: slug,
        from: from.slug,
        to: next.slug,
        by: ctx.me.slug,
        remark: moveSlug(decision),
        line,
        date: dayOf(ctx.now),
        ...(task ? { status, started_by: null, started_at: null } : {}),
      },
      at,
    );
    return { from, startedBy, status };
  });
  const json = { verb: 'set', slug, holder: next.slug };
  const logTarget = `set:${slug}`;
  if (from.slug === next.slug) {
    return { text: `${slug} is held by ${named(next)} already (no change)`, json: { ...json, changed: false }, exitCode: EXIT_OK, logTarget };
  }
  if (decision === undefined) {
    return { text: `handed ${slug} over to ${named(next)}`, json: { ...json, changed: true, from: from.slug }, exitCode: EXIT_OK, logTarget };
  }
  return {
    text: [
      `moved ${slug} from ${named(from)} to ${named(next)}, by the decision ${decision}`,
      ...(startedBy ? [`the agent ${startedBy} of ${named(from)} had started it: it is not started now [${status}]`] : []),
    ].join('\n'),
    json: {
      ...json,
      changed: true,
      from: from.slug,
      by_decision: decision,
      ...(status ? { status } : {}),
      ...(startedBy ? { was_started_by: startedBy } : {}),
    },
    exitCode: EXIT_OK,
    logTarget,
  };
}

/** The mark of the hosted service on a Task or a Project: only the person who holds both sets it. */
async function setHosted(slug: string, on: boolean, ctx: WorkWriteContext): Promise<CommandOutput> {
  const label = 'awork set --hosted';
  assertNotProposal('set', slug);
  const kind: HeldKind = (await ctx.client.storedRows('task', { slug })).length > 0 ? 'task' : 'project';
  const { changed, through } = await ctx.client.atOnce(async (at) => {
    const now = kind === 'task' ? await readTaskNow(ctx.client, label, slug) : await readProjectNow(ctx.client, label, slug);
    if (isClosed(now.status)) throw new WorkError(`${label}: ${slug} is already ${now.status}.`);
    await assertHolder(ctx, label, kind, slug);
    if (ctx.me.holds_hosted !== true) {
      throw new WorkError(`${label}: refused: only ${named(await hostedHolder(ctx.client, label))}, who holds the hosted service, sets this mark.`);
    }
    const changed = (now.hosted === true) !== on;
    if (changed) await ctx.client.invokeMutation(`set_${kind}_hosted`, { slug, hosted: on ? true : null }, at);
    // With its own mark off, a Task can still be one by its Project.
    const through = on || kind === 'project' ? null : ((await ctx.client.storedRows<{ slug: string; hosted?: boolean }>('work_task_projects', { task: slug })).find((p) => p.hosted === true)?.slug ?? null);
    return { changed, through };
  });
  const says = on ? `${slug} belongs to the hosted service` : through ? `${slug} has no mark of its own, and belongs to the hosted service by ${through}` : `${slug} does not belong to the hosted service`;
  return {
    text: `${says}${changed ? '' : ' (no change)'}`,
    json: { verb: 'set', slug, hosted: on || through !== null, changed },
    exitCode: EXIT_OK,
    logTarget: `set:${slug}`,
  };
}

async function cmdWorkSet(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(
    args,
    new Set(['--owner', '--by-decision', '--hosted', '--due', '--remind-at', '--kind', '--for', '--project', '--from', '--at']),
  );
  const ownerRaw = oneFlag(flags, '--owner')?.trim();
  const decision = oneFlag(flags, '--by-decision')?.trim();
  if (ownerRaw !== undefined || decision !== undefined) {
    const more = [...flags.keys()].some((name) => name !== '--owner' && name !== '--by-decision');
    if (more || !ownerRaw || decision === '' || positionals.length !== 1) throw new UsageError(OWNER_USAGE);
    return handOver(positionals[0]!.trim(), ownerRaw, decision, ctx);
  }
  const hostedRaw = oneFlag(flags, '--hosted')?.trim();
  if (hostedRaw !== undefined) {
    if (flags.size > 1 || positionals.length !== 1 || !['yes', 'no'].includes(hostedRaw)) throw new UsageError(HOSTED_USAGE);
    return setHosted(positionals[0]!.trim(), hostedRaw === 'yes', ctx);
  }
  const dueRaw = oneFlag(flags, '--due')?.trim();
  const remindAtRaw = oneFlag(flags, '--remind-at')?.trim();
  const kindRaw = oneFlag(flags, '--kind')?.trim();
  const forRaw = oneFlag(flags, '--for')?.trim();
  const projectRaw = oneFlag(flags, '--project')?.trim();
  const fromRaw = oneFlag(flags, '--from')?.trim();
  const atRaw = oneFlag(flags, '--at')?.trim();

  if (
    positionals.length !== 1 ||
    (dueRaw === undefined &&
      remindAtRaw === undefined &&
      kindRaw === undefined &&
      forRaw === undefined &&
      projectRaw === undefined &&
      fromRaw === undefined)
  ) {
    throw new UsageError(SET_USAGE);
  }
  if (atRaw !== undefined && !fromRaw) {
    throw new UsageError('awork set: --at requires --from <note>.');
  }

  // Validate syntax of all scalar flags before any read or write.
  let nextDueSpec: { set: false } | { set: true; value: string | null } = { set: false };
  if (dueRaw !== undefined) {
    if (dueRaw === 'none') {
      nextDueSpec = { set: true, value: null };
    } else if (!isValidIsoDate(dueRaw)) {
      throw new UsageError(`awork set: --due must be YYYY-MM-DD or "none" (got "${dueRaw}").`);
    } else {
      nextDueSpec = { set: true, value: dueRaw };
    }
  }

  let nextRemindSpec: { set: false } | { set: true; value: string | null } = { set: false };
  if (remindAtRaw !== undefined) {
    if (remindAtRaw === 'none') {
      nextRemindSpec = { set: true, value: null };
    } else {
      nextRemindSpec = { set: true, value: parseIsoDateTimeWithTz('set', remindAtRaw) };
    }
  }

  let nextKind: TaskKind | undefined;
  if (kindRaw !== undefined) {
    if (!TASK_KIND_SET.has(kindRaw)) {
      throw new UsageError(`awork set: invalid --kind "${kindRaw}". Allowed: ${TASK_KINDS.join(', ')}`);
    }
    nextKind = kindRaw as TaskKind;
  }

  /** The person who does the Task from now on; null for an agent, undefined for no change. */
  const nextPerson =
    forRaw === undefined ? undefined : forRaw === 'agent' ? null : (await personOrRefuse(ctx.client, 'awork set: --for', forRaw)).slug;
  const nextDoer = nextPerson === undefined ? undefined : nextPerson === null ? 'agent' : 'person';

  const slug = positionals[0]!.trim();
  assertNotProposal('set', slug);
  const [taskRows, projectRows] = await Promise.all([
    ctx.client.storedRows<RawTaskRow>('task', { slug }),
    ctx.client.storedRows<RawProjectRow>('project', { slug }),
  ]);

  if (taskRows.length > 0) {
    const task = taskRows[0]!;
    if (task.status === 'done' || task.status === 'cancelled') {
      throw new WorkError(`awork set: ${slug} is already ${task.status}.`);
    }
    await assertHolder(ctx, 'awork set', 'task', slug);
    const write = holderWrites(ctx, 'awork set', 'task', slug);

    const meta = await loadTaskAreasAndProjects(ctx.client, slug);

    // Validate --project and --from BEFORE any write.
    let targetProjectAreas: string[] = [];
    if (projectRaw !== undefined && projectRaw !== 'none') {
      const [pRows, pAreas] = await Promise.all([
        ctx.client.storedRows<RawProjectRow>('project', { slug: projectRaw }),
        ctx.client.storedRows<{ area: string }>('work_project_area_slugs', { project: projectRaw }),
      ]);
      if (pRows.length === 0) {
        throw new WorkError(`awork set: Project not found: ${projectRaw}`);
      }
      targetProjectAreas = pAreas.map((r) => r.area);
      if (targetProjectAreas.length === 0) {
        throw new WorkError(`awork set: Project ${projectRaw} has no product Area.`);
      }
      if (meta.areas.length > 0 && !targetProjectAreas.some((a) => meta.areas.includes(a))) {
        throw new WorkError(
          `awork set: Project ${projectRaw} belongs to ${targetProjectAreas.join(', ')}, not ${meta.areas.join(', ')}.`,
        );
      }
      if (!meta.projects.includes(projectRaw)) {
        if (pRows[0]!.hosted === true && ctx.me.holds_hosted !== true) {
          throw new WorkError(`awork set: refused: ${projectRaw} belongs to the hosted service, and ${named(ctx.me)}, who holds ${slug}, does not hold that service.`);
        }
        const adj = await buildWorkDependencyGraph(ctx.client);
        if (hasPathInGraph(adj, slug, projectRaw)) {
          throw new WorkError(
            `awork set: cycle detected (${slug} already waits for ${projectRaw}).`,
          );
        }
      }
    }

    const from = fromRaw ? await noteOrRefuse(ctx.client, 'set', fromRaw) : null;

    const updated: string[] = [];

    // 1. Scalar fields (due / original_due / remind_at / kind / doer). The stored write sets all of
    // them, so what a flag does not name is read in the same step: no other write is undone.
    const fieldsFrom = (now: RawTaskRow) => {
      const due = isoOrNull(now.due);
      const originalDue = isoOrNull(now.original_due);
      return {
        due: nextDueSpec.set ? nextDueSpec.value : due,
        // Postponements keep original_due; the first due sets it.
        original_due: nextDueSpec.set && nextDueSpec.value !== null ? (originalDue ?? due ?? nextDueSpec.value) : originalDue,
        remind_at: nextRemindSpec.set ? nextRemindSpec.value : isoOrNull(now.remind_at),
        kind: nextKind ?? now.kind ?? null,
        doer: nextDoer ?? now.doer ?? null,
      };
    };
    let fields = fieldsFrom(task);
    if (nextDueSpec.set || nextRemindSpec.set || nextKind !== undefined || nextDoer !== undefined) {
      fields = await ctx.client.atOnce(async (at) => {
        const now = await readTaskNow(ctx.client, 'awork set', slug);
        if (isClosed(now.status)) throw new WorkError(`awork set: ${slug} is already ${now.status}.`);
        await assertHolder(ctx, 'awork set', 'task', slug);
        const next = fieldsFrom(now);
        const changed =
          next.due !== isoOrNull(now.due) ||
          next.original_due !== isoOrNull(now.original_due) ||
          next.remind_at !== isoOrNull(now.remind_at) ||
          next.kind !== (now.kind ?? null) ||
          next.doer !== (now.doer ?? null);
        if (changed) await ctx.client.invokeMutation('set_task_fields', { slug, ...next }, at);
        return next;
      });

      if (nextPerson !== undefined) {
        const before = (await ctx.client.storedRows<{ person: string }>('work_task_assigned_person', { task: slug })).map((r) => r.person);
        for (const person of before.filter((p) => p !== nextPerson)) {
          await write('unlink_task_assigned_to_person', { task: slug, person });
        }
        if (nextPerson !== null && !before.includes(nextPerson)) {
          await write('link_task_assigned_to_person', { task: slug, person: nextPerson });
        }
      }

      if (nextDueSpec.set) updated.push('due');
      if (nextRemindSpec.set) updated.push('remind_at');
      if (nextKind !== undefined) updated.push('kind');
      if (nextDoer !== undefined) updated.push('doer');
    }

    // 2. --project move (within same Area, or out to Area-only).
    if (projectRaw !== undefined) {
      const directAreas = (
        await ctx.client.storedRows<{ area: string }>('work_task_area_slugs', { task: slug })
      ).map((r) => r.area);

      if (projectRaw === 'none') {
        // Ensure Task stays linked to its Area before removing TaskForProject!
        if (directAreas.length === 0) {
          for (const aSlug of meta.areas) {
            await write('link_task_for_area', { task: slug, area: aSlug });
          }
        }
        for (const oldProj of meta.projects) {
          await write('unlink_task_for_project', { task: slug, project: oldProj });
        }
      } else {
        // The new Project first: when it does not take the Task, the Task is where it was.
        if (!meta.projects.includes(projectRaw)) {
          await joinProject(ctx.client, 'awork set --project', slug, projectRaw, () => assertHolder(ctx, 'awork set', 'task', slug));
        }
        const primaryArea = targetProjectAreas[0];
        if (primaryArea && !directAreas.includes(primaryArea)) {
          await write('link_task_for_area', { task: slug, area: primaryArea });
        }
        for (const oldProj of meta.projects) {
          if (oldProj !== projectRaw) {
            await write('unlink_task_for_project', { task: slug, project: oldProj });
          }
        }
      }
      updated.push('project');
    }

    // 3. --from provenance link.
    if (from) {
      await linkTaskFromNote(ctx.client, slug, from, atRaw ?? null, write);
      updated.push('from');
    }

    const json: Record<string, unknown> = { verb: 'set', kind: 'Task', slug, updated };
    if (fields.due) json.due = fields.due;
    if (fields.original_due) json.original_due = fields.original_due;
    if (fields.remind_at) json.remind_at = fields.remind_at;
    if (fields.kind) json.task_kind = fields.kind;
    if (fields.doer) json.doer = nextPerson ?? fields.doer;
    if (projectRaw && projectRaw !== 'none') json.project = projectRaw;
    if (from) {
      json.from = from;
      if (atRaw) json.at = atRaw;
    }

    return {
      text: `updated ${slug} (${updated.join(', ')})`,
      json,
      exitCode: EXIT_OK,
      logTarget: `set:${slug}`,
    };
  }

  if (projectRows.length > 0) {
    throw new UsageError(`awork set: only a Task has these fields. For a Project: ${OWNER_USAGE} | awork set <project> --hosted yes|no`);
  }

  throw new WorkError(`awork set: Task not found: ${slug}`);
}

// ── 15. awork idea add (--project <p> | --area <a>) "<idea>" --by <who> --where "<where>" ─

const IDEA_ADD_USAGE =
  'usage: awork idea add (--project <project> | --area <area>) "<the idea>" --where "<where>" [--by <person>|<ag-agent>] [--on <YYYY-MM-DD>] [--body "<more>" | --body-file <file|->]';

/** Who had the idea: a person of the base, or an agent by its slug. */
async function parseIdeaAuthor(raw: string | undefined, ctx: WorkWriteContext): Promise<{ kind: 'person' | 'agent'; slug: string; name: string }> {
  if (raw === undefined) return { kind: 'person', slug: ctx.me.slug, name: ctx.me.name };
  const agent = /^ag-([a-z][a-z0-9]*(?:-[a-z0-9]+)*)$/.exec(raw);
  if (agent) return { kind: 'agent', slug: raw, name: agent[1]! };
  const { slug, name } = await personOrRefuse(ctx.client, 'awork idea add: --by (a person, or an agent as ag-<name>)', raw);
  return { kind: 'person', slug, name };
}

async function cmdWorkIdea(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args[0] !== 'add') {
    throw new UsageError(IDEA_ADD_USAGE);
  }

  const { flags, positionals } = parseFlags(
    args.slice(1),
    new Set(['--project', '--area', '--by', '--where', '--on', '--body', '--body-file']),
  );
  const projectRaw = oneFlag(flags, '--project')?.trim();
  const areaRaw = oneFlag(flags, '--area')?.trim();
  const byRaw = oneFlag(flags, '--by')?.trim();
  const whereRaw = oneFlag(flags, '--where')?.trim();
  const onRaw = oneFlag(flags, '--on')?.trim();
  const bodySpec = parseBodySpec('idea add', flags);
  const ideaText = positionals.join(' ').trim();

  if ((projectRaw !== undefined) === (areaRaw !== undefined)) {
    throw new UsageError(IDEA_ADD_USAGE);
  }
  if (!ideaText || !whereRaw) {
    throw new UsageError(IDEA_ADD_USAGE);
  }
  if (onRaw !== undefined && !isValidIsoDate(onRaw)) {
    throw new UsageError(`awork idea add: --on must be a valid YYYY-MM-DD date (got "${onRaw}").`);
  }

  const author = await parseIdeaAuthor(byRaw, ctx);
  const extraBody = await loadBodySpec('idea add', bodySpec, ctx);
  const date = onRaw ?? dayOf(ctx.now);
  const saidLine = `Said: ${whereRaw}`;
  const body = extraBody ? `${extraBody.replace(/\r?\n+$/, '')}\n${saidLine}` : saidLine;

  // Validate home (Project or Area) and optional source BEFORE any write.
  let homeKind: 'Project' | 'Area';
  let homeSlug: string;
  if (projectRaw !== undefined) {
    const pRows = await ctx.client.storedRows<RawProjectRow>('project', { slug: projectRaw });
    if (pRows.length === 0) {
      throw new WorkError(`awork idea add: Project not found: ${projectRaw}`);
    }
    homeKind = 'Project';
    homeSlug = pRows[0]!.slug;
  } else {
    const areas = await ctx.client.storedRows<RawAreaRow>('work_product_areas');
    const areaSlug = normalizeAreaInput(areaRaw!);
    if (!areas.some((a) => a.slug === areaSlug)) {
      throw await unknownOrArchivedAreaError(ctx.client, 'idea add', areaRaw!, areaSlug, areas);
    }
    homeKind = 'Area';
    homeSlug = areaSlug;
  }

  // Same name + date + home updates the existing idea and adds none.
  const normIdea = ideaText.toLowerCase();
  let existingMatch: { slug: string; name: string; date: string; body?: string } | undefined;
  if (homeKind === 'Project') {
    const existingIdeas = await ctx.client.storedRows<{
      slug: string;
      name: string;
      date: string;
      body?: string;
      project: string;
    }>('work_project_ideas');
    existingMatch = existingIdeas.find(
      (r) => r.project === homeSlug && isoOrNull(r.date) === date && r.name.trim().toLowerCase() === normIdea,
    );
  } else {
    const existingIdeas = await ctx.client.storedRows<{
      slug: string;
      name: string;
      date: string;
      body?: string;
      area: string;
    }>('work_area_ideas');
    existingMatch = existingIdeas.find(
      (r) => r.area === homeSlug && isoOrNull(r.date) === date && r.name.trim().toLowerCase() === normIdea,
    );
  }

  if (existingMatch) {
    const slug = existingMatch.slug;
    let changed = false;

    // On a duplicate match, only add — never overwrite earlier body/Said lines
    // and never unlink earlier authors.
    changed = await ctx.client.atOnce(async (at) => {
      const [note] = await ctx.client.storedRows<{ body?: string }>('note', { slug });
      const existingBody = note?.body?.trim() ? note.body.replace(/\r?\n+$/, '') : '';
      let nextBody = existingBody;
      const extra = extraBody?.replace(/\r?\n+$/, '');
      if (extra && !nextBody.includes(extra)) nextBody = nextBody ? `${nextBody}\n${extra}` : extra;
      if (!nextBody.split(/\r?\n/).includes(saidLine)) nextBody = nextBody ? `${nextBody}\n${saidLine}` : saidLine;
      if (nextBody === existingBody) return false;
      await ctx.client.invokeMutation('update_note_body', { slug, body: nextBody }, at);
      return true;
    });

    const [existingPersons, existingAgents] = await Promise.all([
      ctx.client.storedRows<{ person: string }>('work_note_authors_person', { note: slug }),
      ctx.client.storedRows<{ agent: string }>('work_note_authors_agent', { note: slug }),
    ]);

    if (author.kind === 'person') {
      if (!existingPersons.some((p) => p.person === author.slug)) {
        await ctx.client.invokeMutation('link_note_by_person', { note: slug, person: author.slug });
        changed = true;
      }
    } else {
      if (!existingAgents.some((ag) => ag.agent === author.slug)) {
        await ensureAgent(ctx.client, { slug: author.slug, name: author.name });
        await ctx.client.invokeMutation('link_note_by_agent', { note: slug, agent: author.slug });
        changed = true;
      }
    }


    const json: Record<string, unknown> = {
      verb: 'idea_add',
      slug,
      name: existingMatch.name,
      date,
      [homeKind === 'Project' ? 'project' : 'area']: homeSlug,
      by: author,
      where: whereRaw,
      created: false,
      changed,
    };

    return {
      text: changed
        ? `updated idea ${slug} (${homeSlug}, by ${author.name})`
        : `already exists idea ${slug} (${homeSlug}, by ${author.name}; no change)`,
      json,
      exitCode: EXIT_OK,
      logTarget: `idea:${slug}`,
    };
  }

  // New idea Note with deterministic slug (probe collisions from different homes).
  const baseSlug = `nt-idea-${date}-${slugifyWords(ideaText, 6)}`;
  let slug = baseSlug;
  const completed: string[] = [];
  await runStep(completed, `add_note(${baseSlug})`, () =>
    ctx.client.atOnce(async (at) => {
      slug = baseSlug;
      for (let suffix = 2; (await ctx.client.storedRows<{ slug: string }>('note', { slug })).length > 0; suffix += 1) {
        slug = `${baseSlug}-${suffix}`;
      }
      await ctx.client.invokeMutation('add_note', { slug, name: ideaText, kind: 'idea', date, body, brief: null }, at);
    }),
  );
  if (homeKind === 'Project') {
    await runStep(completed, `link_note_about_project(${homeSlug})`, () =>
      ctx.client.invokeMutation('link_note_about_project', { note: slug, project: homeSlug }),
    );
  } else {
    await runStep(completed, `link_note_about_area(${homeSlug})`, () =>
      ctx.client.invokeMutation('link_note_about_area', { note: slug, area: homeSlug }),
    );
  }
  if (author.kind === 'person') {
    await runStep(completed, `link_note_by_person(${author.slug})`, () =>
      ctx.client.invokeMutation('link_note_by_person', { note: slug, person: author.slug }),
    );
  } else {
    await runStep(completed, `ensure_agent(${author.slug})`, () =>
      ensureAgent(ctx.client, { slug: author.slug, name: author.name }),
    );
    await runStep(completed, `link_note_by_agent(${author.slug})`, () =>
      ctx.client.invokeMutation('link_note_by_agent', { note: slug, agent: author.slug }),
    );
  }

  const json: Record<string, unknown> = {
    verb: 'idea_add',
    slug,
    name: ideaText,
    date,
    [homeKind === 'Project' ? 'project' : 'area']: homeSlug,
    by: author,
    where: whereRaw,
    created: true,
    changed: true,
  };

  return {
    text: `added idea ${slug} (${homeSlug}, by ${author.name}): ${ideaText}`,
    json,
    exitCode: EXIT_OK,
    logTarget: `idea:${slug}`,
  };
}

// ── 17. awork goal add | link | unlink | drop ─────────────────────────────

const GOAL_ADD_USAGE =
  'usage: awork goal add "<name>" --area <area> --said "<words>" --where "<where>" [--on <YYYY-MM-DD>] [--project <p> ...] [--task <t> ...]';
const GOAL_LINK_USAGE = 'usage: awork goal link <goal> (--project <p> | --task <t>) [...]';
const GOAL_UNLINK_USAGE = 'usage: awork goal unlink <goal> (--project <p> | --task <t>) [...]';
const GOAL_DROP_USAGE = 'usage: awork goal drop <goal> --said "<words>" [--on <YYYY-MM-DD>]';
const GOAL_USAGE = [GOAL_ADD_USAGE, GOAL_LINK_USAGE, GOAL_UNLINK_USAGE, GOAL_DROP_USAGE].join('\n');

function dedupeTrimmedFlagValues(
  flags: Map<string, string[]>,
  flagName: string,
  verbLabel: string,
): string[] {
  const raw = flags.get(flagName) ?? [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const v of raw) {
    const trimmed = v.trim();
    if (!trimmed) {
      throw new UsageError(`${verbLabel}: option "${flagName}" requires a non-empty value`);
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

async function assertProjectsAndTasksExist(
  client: WorkClient,
  verbLabel: string,
  projects: readonly string[],
  tasks: readonly string[],
): Promise<void> {
  const [projChecks, taskChecks] = await Promise.all([
    Promise.all(
      projects.map(async (p) => ({
        slug: p,
        exists: (await client.storedRows<{ slug: string }>('project', { slug: p })).length > 0,
      })),
    ),
    Promise.all(
      tasks.map(async (t) => ({
        slug: t,
        exists: (await client.storedRows<{ slug: string }>('task', { slug: t })).length > 0,
      })),
    ),
  ]);
  for (const check of projChecks) {
    if (!check.exists) {
      throw new WorkError(`${verbLabel}: Project not found: ${check.slug}`);
    }
  }
  for (const check of taskChecks) {
    if (!check.exists) {
      throw new WorkError(`${verbLabel}: Task not found: ${check.slug}`);
    }
  }
}

function assertWorkGoal(verbLabel: string, existingGoal: RawGoalRow): void {
  if (typeof existingGoal.said_words !== 'string' || !existingGoal.said_words.trim()) {
    throw new WorkError(`${verbLabel}: ${existingGoal.slug} is a Goal that nobody said in words, so awork does not change it.`);
  }
}

async function cmdWorkGoal(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const sub = args[0];
  if (sub === 'add') return cmdWorkGoalAdd(args.slice(1), ctx);
  if (sub === 'link') return cmdWorkGoalLinkMutate('link', args.slice(1), ctx);
  if (sub === 'unlink') return cmdWorkGoalLinkMutate('unlink', args.slice(1), ctx);
  if (sub === 'drop') return cmdWorkGoalDrop(args.slice(1), ctx);
  throw new UsageError(GOAL_USAGE);
}

async function cmdWorkGoalAdd(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const verbLabel = 'awork goal add';
  const { flags, positionals } = parseFlags(
    args,
    new Set(['--area', '--said', '--where', '--on', '--project', '--task']),
    new Set(),
    verbLabel,
  );
  const name = positionals.join(' ').trim();
  const areaRaw = oneFlag(flags, '--area', verbLabel)?.trim();
  const saidRaw = oneFlag(flags, '--said', verbLabel)?.trim();
  const whereRaw = oneFlag(flags, '--where', verbLabel)?.trim();
  const onRaw = oneFlag(flags, '--on', verbLabel)?.trim();
  const projects = dedupeTrimmedFlagValues(flags, '--project', verbLabel);
  const tasks = dedupeTrimmedFlagValues(flags, '--task', verbLabel);

  if (!name || !areaRaw) {
    throw new UsageError(GOAL_ADD_USAGE);
  }
  if (!saidRaw) {
    throw new UsageError(`${verbLabel}: --said "<words>" is required and cannot be blank.`);
  }
  if (!whereRaw) {
    throw new UsageError(`${verbLabel}: --where "<where it was said>" is required and cannot be blank.`);
  }
  if (onRaw !== undefined && !isValidIsoDate(onRaw)) {
    throw new UsageError(`${verbLabel}: --on must be a valid YYYY-MM-DD date (got "${onRaw}").`);
  }
  const saidOn = onRaw ?? dayOf(ctx.now);
  const saidVia = byLabel(ctx);

  const allAreas = await ctx.client.storedRows<RawAreaRow>('work_product_areas');
  const areaSlug = normalizeAreaInput(areaRaw);
  if (!allAreas.some((a) => a.slug === areaSlug)) {
    throw await unknownOrArchivedAreaError(ctx.client, 'goal add', areaRaw, areaSlug, allAreas);
  }

  const slug = `goal-${slugifyWords(name)}`;
  await assertProjectsAndTasksExist(ctx.client, verbLabel, projects, tasks);

  const completed: string[] = [];
  await runStep(completed, `add_goal(${slug})`, () =>
    ctx.client.atOnce(async (at) => {
      const [existing] = await ctx.client.storedRows<RawGoalRow>('goal', { slug });
      if (existing) throw new WorkError(`${verbLabel}: Goal already exists: ${slug} (${existing.name})`);
      await ctx.client.invokeMutation(
        'add_goal',
        { slug, name, said_words: saidRaw, said_on: saidOn, said_where: whereRaw, said_via: saidVia, area: areaSlug },
        at,
      );
    }),
  );
  for (const p of projects) {
    await runStep(completed, `link_project_realises_goal(${p})`, () =>
      ctx.client.invokeMutation('link_project_realises_goal', { project: p, goal: slug }),
    );
  }
  for (const t of tasks) {
    await runStep(completed, `link_task_for_goal(${t})`, () =>
      ctx.client.invokeMutation('link_task_for_goal', { task: t, goal: slug }),
    );
  }

  const lines = [`added ${slug} [active]: ${name}`];
  for (const p of projects) {
    lines.push(`linked project ${p} -> ${slug}`);
  }
  for (const t of tasks) {
    lines.push(`linked task ${t} -> ${slug}`);
  }

  return {
    text: lines.join('\n'),
    json: {
      verb: 'goal_add',
      slug,
      name,
      status: 'active',
      area: areaSlug,
      said_words: saidRaw,
      said_on: saidOn,
      said_where: whereRaw,
      said_via: saidVia,
      projects,
      tasks,
    },
    exitCode: EXIT_OK,
    logTarget: `goal:${slug}`,
  };
}

async function cmdWorkGoalLinkMutate(
  mode: 'link' | 'unlink',
  args: readonly string[],
  ctx: WorkWriteContext,
): Promise<CommandOutput> {
  const verbLabel = `awork goal ${mode}`;
  const usage = mode === 'link' ? GOAL_LINK_USAGE : GOAL_UNLINK_USAGE;
  const { flags, positionals } = parseFlags(
    args,
    new Set(['--project', '--task']),
    new Set(),
    verbLabel,
  );
  const projects = dedupeTrimmedFlagValues(flags, '--project', verbLabel);
  const tasks = dedupeTrimmedFlagValues(flags, '--task', verbLabel);

  if (positionals.length !== 1 || (projects.length === 0 && tasks.length === 0)) {
    throw new UsageError(usage);
  }
  const goalSlug = positionals[0]!.trim();
  if (!goalSlug) throw new UsageError(usage);

  const goalRows = await ctx.client.storedRows<RawGoalRow>('goal', { slug: goalSlug });
  if (goalRows.length === 0) {
    throw new WorkError(`${verbLabel}: Goal not found: ${goalSlug}`);
  }
  const existingGoal = goalRows[0]!;
  assertWorkGoal(verbLabel, existingGoal);

  await assertProjectsAndTasksExist(ctx.client, verbLabel, projects, tasks);

  const [existingProjRows, existingTaskRows] = await Promise.all([
    ctx.client.storedRows<{ slug: string }>('goal_projects', { goal: goalSlug }),
    ctx.client.storedRows<{ slug: string }>('work_goal_tasks', { goal: goalSlug }),
  ]);
  const existingProjs = new Set(existingProjRows.map((r) => r.slug));
  const existingTasks = new Set(existingTaskRows.map((r) => r.slug));

  const completed: string[] = [];

  const changedProjects: string[] = [];
  const unchangedProjects: string[] = [];
  const changedTasks: string[] = [];
  const unchangedTasks: string[] = [];
  const lines: string[] = [];

  for (const p of projects) {
    const isLinked = existingProjs.has(p);
    if (mode === 'link') {
      if (isLinked) {
        unchangedProjects.push(p);
        lines.push(`already linked project ${p} -> ${goalSlug}`);
      } else {
        await runStep(completed, `link_project_realises_goal(${p})`, () =>
          ctx.client.invokeMutation('link_project_realises_goal', { project: p, goal: goalSlug }),
        );
        changedProjects.push(p);
        lines.push(`linked project ${p} -> ${goalSlug}`);
      }
    } else if (isLinked) {
      await runStep(completed, `unlink_project_realises_goal(${p})`, () =>
        ctx.client.invokeMutation('unlink_project_realises_goal', { project: p, goal: goalSlug }),
      );
      changedProjects.push(p);
      lines.push(`unlinked project ${p} from ${goalSlug}`);
    } else {
      unchangedProjects.push(p);
      lines.push(`not linked project ${p} -> ${goalSlug}`);
    }
  }

  for (const t of tasks) {
    const isLinked = existingTasks.has(t);
    if (mode === 'link') {
      if (isLinked) {
        unchangedTasks.push(t);
        lines.push(`already linked task ${t} -> ${goalSlug}`);
      } else {
        await runStep(completed, `link_task_for_goal(${t})`, () =>
          ctx.client.invokeMutation('link_task_for_goal', { task: t, goal: goalSlug }),
        );
        changedTasks.push(t);
        lines.push(`linked task ${t} -> ${goalSlug}`);
      }
    } else if (isLinked) {
      await runStep(completed, `unlink_task_for_goal(${t})`, () =>
        ctx.client.invokeMutation('unlink_task_for_goal', { task: t, goal: goalSlug }),
      );
      changedTasks.push(t);
      lines.push(`unlinked task ${t} from ${goalSlug}`);
    } else {
      unchangedTasks.push(t);
      lines.push(`not linked task ${t} -> ${goalSlug}`);
    }
  }

  const json =
    mode === 'link'
      ? {
          verb: 'goal_link',
          goal: goalSlug,
          linked: { projects: changedProjects, tasks: changedTasks },
          already_linked: { projects: unchangedProjects, tasks: unchangedTasks },
        }
      : {
          verb: 'goal_unlink',
          goal: goalSlug,
          unlinked: { projects: changedProjects, tasks: changedTasks },
          not_linked: { projects: unchangedProjects, tasks: unchangedTasks },
        };

  return {
    text: lines.join('\n'),
    json,
    exitCode: EXIT_OK,
    logTarget: `goal_${mode}:${goalSlug}`,
  };
}

async function cmdWorkGoalDrop(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const verbLabel = 'awork goal drop';
  const { flags, positionals } = parseFlags(
    args,
    new Set(['--said', '--on']),
    new Set(),
    verbLabel,
  );
  const saidRaw = oneFlag(flags, '--said', verbLabel)?.trim();
  const onRaw = oneFlag(flags, '--on', verbLabel)?.trim();

  if (positionals.length !== 1) {
    throw new UsageError(GOAL_DROP_USAGE);
  }
  if (!saidRaw) {
    throw new UsageError(`${verbLabel}: --said "<words>" is required and cannot be blank.`);
  }
  if (onRaw !== undefined && !isValidIsoDate(onRaw)) {
    throw new UsageError(`${verbLabel}: --on must be a valid YYYY-MM-DD date (got "${onRaw}").`);
  }
  const goalSlug = positionals[0]!.trim();
  if (!goalSlug) throw new UsageError(GOAL_DROP_USAGE);

  const goalRows = await ctx.client.storedRows<RawGoalRow>('goal', { slug: goalSlug });
  if (goalRows.length === 0) {
    throw new WorkError(`${verbLabel}: Goal not found: ${goalSlug}`);
  }
  const dropOn = onRaw ?? dayOf(ctx.now);
  const via = byLabel(ctx);
  const existingGoal = await ctx.client.atOnce(async (at) => {
    const now = (await ctx.client.storedRows<RawGoalRow>('goal', { slug: goalSlug }))[0] ?? goalRows[0]!;
    assertWorkGoal(verbLabel, now);
    if (now.status === 'abandoned' || now.status === 'achieved') {
      throw new WorkError(`${verbLabel}: ${goalSlug} is already ${now.status}.`);
    }
    const body = appendBodyLine(now.body, `Dropped on ${dropOn}: "${saidRaw}" (${via}).`);
    const achieved_on = isoOrNull(now.achieved_on);
    await ctx.client.invokeMutation('update_goal_status_and_body', { slug: goalSlug, status: 'abandoned', achieved_on, body }, at);
    return now;
  });

  return {
    text: `dropped ${goalSlug} [abandoned]: ${existingGoal.name}`,
    json: {
      verb: 'goal_drop',
      slug: goalSlug,
      name: existingGoal.name,
      status: 'abandoned',
      dropped_on: dropOn,
      said: saidRaw,
      via,
    },
    exitCode: EXIT_OK,
    logTarget: `goal_drop:${goalSlug}`,
  };
}
