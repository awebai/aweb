/**
 * `awork item <slug> --json`: one Task, Project or Goal in one small form that stays the same, for
 * a program that shows how a piece of work stands. It only reads.
 *
 * - Exit 0: the item. Any other exit is "cannot tell", with why on stderr, and a caller does
 *   nothing on it.
 * - Its callers run it often, so it reads names, states and ties, and the text of the one item,
 *   all in one step (two for a Goal). `awork <slug>` stays the full read.
 */
import { WorkClient, WorkError, UsageError } from './client.ts';
import type { CommandOutput } from './commands.ts';
import { allSteps } from './plan.ts';
import { EXIT_OK } from './verbs.ts';
import { naturalCompare } from './work.ts';

const USAGE = 'usage: awork item <task|project|goal> --json';
/** At most so many parts of one step. */
const PARTS_LIMIT = 40;
const OUTSIDE = 'something outside the products';

export type ItemState = 'todo' | 'in_progress' | 'waiting' | 'done' | 'dropped';

/** Each status of a Task, a Project and a Goal in the schema. One that is not here is "cannot tell". */
export const ITEM_STATES: Readonly<Record<string, ItemState>> = {
  // Task
  inbox: 'todo',
  next: 'todo',
  someday: 'todo',
  in_progress: 'in_progress',
  waiting: 'waiting',
  done: 'done',
  cancelled: 'dropped',
  // Project and Goal
  exploring: 'in_progress',
  active: 'in_progress',
  paused: 'waiting',
  completed: 'done',
  achieved: 'done',
  abandoned: 'dropped',
};

export interface ItemStep {
  name: string;
  state: 'todo' | 'in_progress' | 'done';
  info: string | null;
  description: string | null;
  parts: { done: number; total: number } | null;
  doneAt: string | null;
}

interface ItemHead {
  name: string;
  state: ItemState;
  waitsForPerson: boolean;
  /** It belongs to the hosted service: by a mark of its own, or by its Project. */
  hosted: boolean;
  reason: string | null;
}

export interface TaskItem extends ItemHead {
  kind: 'task';
  steps: ItemStep[];
}

export interface ListedTask extends ItemHead {
  slug: string;
  canStart: boolean;
  blockedBy: string | null;
  doneOn: string | null;
  /** Only in a Goal, whose Tasks are in Projects of their own. */
  project?: { slug: string; name: string } | null;
}

export interface ProjectItem extends ItemHead {
  kind: 'project';
  tasks: ListedTask[];
  doneNotListed: number;
}

// ── Words and states ─────────────────────────────────────────────────────────

/** Text on one line, with no control character; null when nothing is left. */
function plain(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  return value.replace(/\s+/gu, ' ').replace(/[\p{Cc}\p{Cf}]/gu, '').replace(/ {2,}/g, ' ').trim() || null;
}

function joined(words: ReadonlyArray<string | null>): string | null {
  return [...new Set(words.filter((w) => w !== null))].join('; ') || null;
}

function stateOf(row: { status: string }): ItemState {
  if (Object.hasOwn(ITEM_STATES, row.status)) return ITEM_STATES[row.status]!;
  // A status that a newer shape of the base has.
  throw new WorkError(`awork item: cannot tell: this verb does not know the status "${row.status}"`);
}

function isOver(row: { status: string }): boolean {
  const state = stateOf(row);
  return state === 'done' || state === 'dropped';
}

const STEP_TIME = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})Z(?: (.*))?$/;

/** The steps of each checklist in a Task's text, as `awork step` reads them (`plan.ts`). */
export function itemSteps(body: string | null | undefined): ItemStep[] {
  return allSteps(body).flatMap((step): ItemStep[] => {
    const name = plain(step.title);
    if (name === null) return [];
    const state = step.mark === ' ' ? 'todo' : step.mark === '~' ? 'in_progress' : 'done';
    let info = plain(step.info);
    let doneAt: string | null = null;
    const time = state === 'done' && info !== null ? STEP_TIME.exec(info) : null;
    const at = time ? new Date(`${time[1]}:00.000Z`) : null;
    // A day that the calendar does not have (30 February) is no time: it stays in the words.
    if (time && at && !Number.isNaN(at.getTime()) && at.toISOString().startsWith(time[1]!)) {
      doneAt = at.toISOString();
      info = plain(time[2]);
    }
    const parts = step.parts.filter((part) => plain(part.full) !== null).slice(0, PARTS_LIMIT);
    return [{
      name,
      state,
      info,
      description: plain(step.about.join(' ')),
      parts: parts.length === 0 ? null : { done: parts.filter((part) => !part.open).length, total: parts.length },
      doneAt,
    }];
  });
}

// ── The work of the products, in one step ────────────────────────────────────

interface Row {
  slug: string;
  name: string;
  status: string;
}

/** What a Task or a Project waits for. Its name is not here: only a thing of the work has one. */
interface Wait {
  to: { slug: string; status: string };
  reason?: string;
}

interface WorkProject extends Row {
  hosted?: boolean;
  tasks: WorkTask[];
  /** Its Area is paused, or it is not active itself: nothing in it can start. */
  stopped: boolean;
}

interface WorkTask extends Row {
  hosted?: boolean;
  kind?: string;
  doer?: string;
  urgent?: boolean;
  waiting_on?: string;
  completed_on?: string;
  projects: WorkProject[];
  /** The status of each product Area that it is for by itself. */
  areas: string[];
}

export interface Work {
  projects: ReadonlyMap<string, WorkProject>;
  tasks: ReadonlyMap<string, WorkTask>;
  waits: ReadonlyMap<string, readonly Wait[]>;
  /** Tasks that wait on a person, or that a person does. */
  onPerson: ReadonlySet<string>;
}

const PRODUCT = '$a: Area { kind: "product" }';
const ROW = ['slug', 'name', 'status'] as const;
const PROJECT = [...ROW, 'hosted'] as const;
const TASK = [...PROJECT, 'kind', 'doer', 'urgent', 'waiting_on', 'completed_on'] as const;
const columns = (of: string, names: readonly string[]): string => names.map((n) => `$${of}.${n} as ${n}`).join(', ');

export type Ask = <T>(match: string, out: string) => Promise<T[]>;

/**
 * Every Task and Project under a product Area, with its state and its ties, and with no text.
 * One wide read and not one for each neighbour: it takes as long as the reads of one Task's own
 * rows. No limit: a cut list would hide work without a word.
 */
export async function readWork(ask: Ask): Promise<Work> {
  const waitsOf = (from: string, edge: string, to: string) => ask<{ from: string; slug: string; status: string; reason?: string }>(
    `$x: ${from} $b: ${to} $x $e:${edge} $b`,
    '$x.slug as from, $b.slug as slug, $b.status as status, $e.reason as reason',
  );
  const [projectRows, ofAreas, ofProjects, waiting, assigned, ...waitRows] = await Promise.all([
    ask<Row & { area: string; hosted?: boolean }>(`$p: Project ${PRODUCT} $p projectInArea $a`, `$a.status as area, ${columns('p', PROJECT)}`),
    ask<WorkTask & { area: string }>(`$t: Task ${PRODUCT} $t taskForArea $a`, `$a.status as area, ${columns('t', TASK)}`),
    ask<WorkTask & { project: string }>(
      `$t: Task $p: Project $t taskForProject $p ${PRODUCT} $p projectInArea $a`,
      `$p.slug as project, ${columns('t', TASK)}`,
    ),
    ask<{ slug: string }>('$t: Task $p: Person $t taskWaitingOnPerson $p', '$t.slug as slug'),
    ask<{ slug: string }>('$t: Task $p: Person $t taskAssignedToPerson $p', '$t.slug as slug'),
    waitsOf('Task', 'taskDependsOnTask', 'Task'),
    waitsOf('Task', 'taskDependsOnProject', 'Project'),
    waitsOf('Project', 'projectDependsOnProject', 'Project'),
  ]);

  const projects = new Map<string, WorkProject>();
  for (const { area, ...row } of projectRows) {
    const project = projects.get(row.slug) ?? { ...row, tasks: [], stopped: row.status !== 'active' && row.status !== 'exploring' };
    if (area === 'paused') project.stopped = true;
    projects.set(row.slug, project);
  }
  const tasks = new Map<string, WorkTask>();
  const taskOf = (row: WorkTask): WorkTask => {
    const task = tasks.get(row.slug) ?? { ...row, projects: [], areas: [] };
    tasks.set(row.slug, task);
    return task;
  };
  for (const { area, ...row } of ofAreas) taskOf(row).areas.push(area);
  for (const { project: slug, ...row } of ofProjects) {
    const project = projects.get(slug);
    const task = taskOf(row);
    if (!project || task.projects.includes(project)) continue;
    task.projects.push(project);
    project.tasks.push(task);
  }
  for (const task of tasks.values()) task.projects.sort((a, b) => naturalCompare(a.slug, b.slug));
  const waits = new Map<string, Wait[]>();
  for (const { from, reason, ...to } of waitRows.flat()) {
    waits.set(from, [...(waits.get(from) ?? []), { to, ...(reason === undefined ? {} : { reason }) }]);
  }
  return { projects, tasks, waits, onPerson: new Set([...waiting, ...assigned].map((r) => r.slug)) };
}

// ── One item of it ───────────────────────────────────────────────────────────

/** What still holds these back, in the order of the names in the graph. */
function openWaits(work: Work, slugs: readonly string[]): Wait[] {
  return slugs
    .flatMap((slug) => work.waits.get(slug) ?? [])
    .filter((w) => !isOver(w.to))
    .sort((a, b) => naturalCompare(a.to.slug, b.to.slug));
}

const inWork = (work: Work, slug: string): Row | undefined => work.tasks.get(slug) ?? work.projects.get(slug);

function reasonOf(work: Work, waits: readonly Wait[]): string | null {
  return joined(waits.map((w) => (inWork(work, w.to.slug) ? plain(w.reason) : null)));
}

function listedTask(work: Work, task: WorkTask): ListedTask {
  const state = stateOf(task);
  const over = isOver(task);
  // What its Project waits for holds it back too, as in `awork for`.
  const waits = over ? [] : openWaits(work, [task.slug, ...task.projects.map((p) => p.slug)]);
  const waitsForPerson = !over && work.onPerson.has(task.slug);
  const held = waits.length > 0 || waitsForPerson;
  const stopped = task.areas.includes('paused') || task.projects.some((p) => p.stopped);
  return {
    slug: task.slug,
    name: plain(task.name) ?? task.slug,
    state: state === 'todo' && held ? 'waiting' : state,
    canStart: task.status === 'next' && !held && !stopped,
    blockedBy: joined(waits.map((w) => plain(inWork(work, w.to.slug)?.name) ?? OUTSIDE)),
    waitsForPerson,
    hosted: task.hosted === true || task.projects.some((p) => p.hosted === true),
    reason: over ? null : plain(task.waiting_on) ?? reasonOf(work, waits),
    doneOn: state === 'done' ? (task.completed_on ?? null) : null,
  };
}

function projectItem(work: Work, row: Row & { hosted?: boolean }, tasks: ListedTask[]): ProjectItem {
  return {
    kind: 'project',
    name: plain(row.name) ?? row.slug,
    state: stateOf(row),
    waitsForPerson: false,
    hosted: row.hosted === true,
    reason: isOver(row) ? null : reasonOf(work, openWaits(work, [row.slug])),
    tasks,
    doneNotListed: 0,
  };
}

const urgentFirst = (a: WorkTask, b: WorkTask): number =>
  Number(b.urgent === true) - Number(a.urgent === true) || naturalCompare(a.slug, b.slug);

/** An open question to a person, or a decision that waits for a yes: `awork <project>` does not list them. */
function isQuestion(work: Work, task: WorkTask): boolean {
  return task.slug.startsWith('task-proposal-')
    || (task.kind === 'decision' && task.doer === 'person' && !isOver(task) && work.onPerson.has(task.slug) && task.areas.length > 0);
}

/**
 * The Tasks that `awork for <goal>` lists: those of the Goal and of its Projects, and each one
 * that holds these back, in whatever Project it is. A dropped one is in none of its lists.
 */
function tasksBehind(work: Work, linked: readonly string[]): WorkTask[] {
  const found: WorkTask[] = [];
  const met = new Set<string>();
  const next = [...linked];
  // `next` grows while it is read.
  for (const slug of next) {
    const row = inWork(work, slug);
    if (met.has(slug) || !row || stateOf(row) === 'dropped') continue;
    met.add(slug);
    const over = isOver(row);
    const task = work.tasks.get(slug);
    if (task) found.push(task);
    // Of a finished Project, what was done: an open Task that it left behind holds nothing back.
    const own = (work.projects.get(slug)?.tasks ?? []).filter((t) => !over || stateOf(t) === 'done');
    const waits = over ? [] : openWaits(work, [slug, ...(task?.projects ?? []).map((p) => p.slug)]);
    next.push(...own.map((t) => t.slug), ...waits.map((w) => w.to.slug));
  }
  const first = (t: WorkTask): string => plain(t.projects[0]?.name) ?? '\uffff';
  return found.sort((a, b) => naturalCompare(first(a), first(b)) || urgentFirst(a, b));
}

async function readItem(client: WorkClient, slug: string): Promise<TaskItem | ProjectItem> {
  const ask: Ask = <T>(match: string, out: string): Promise<T[]> =>
    client.readQuery<T>(`query item($slug: String) { match { ${match} } return { ${out} } }`, { slug });
  const its = '$g: Goal { slug: $slug }';
  const [work, [text], [goal]] = await Promise.all([
    readWork(ask),
    ask<{ body?: string }>('$t: Task { slug: $slug }', '$t.body as body'),
    ask<Row>(`${its} ${PRODUCT} $g goalForArea $a`, columns('g', ROW)),
  ]);

  const task = work.tasks.get(slug);
  if (task) {
    const { name, state, waitsForPerson, hosted, reason } = listedTask(work, task);
    return { kind: 'task', name, state, waitsForPerson, hosted, reason, steps: itemSteps(text?.body) };
  }
  const project = work.projects.get(slug);
  if (project) {
    const tasks = project.tasks.filter((t) => !isQuestion(work, t)).sort(urgentFirst);
    return projectItem(work, project, tasks.map((t) => listedTask(work, t)));
  }
  if (goal) {
    const [projects, tasks] = await Promise.all([
      ask<{ slug: string }>(`${its} $p: Project $p projectRealisesGoal $g`, '$p.slug as slug'),
      ask<{ slug: string }>(`${its} $t: Task $t taskForGoal $g`, '$t.slug as slug'),
    ]);
    return projectItem(work, goal, tasksBehind(work, [...projects, ...tasks].map((r) => r.slug)).map((t) => {
      const [first] = t.projects;
      return { ...listedTask(work, t), project: first ? { slug: first.slug, name: plain(first.name) ?? first.slug } : null };
    }));
  }
  throw new WorkError(`awork item: cannot tell: no work of a product has the name ${slug}`);
}

export async function cmdWorkItem(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const slug = args[0]?.trim();
  if (args.length !== 1 || !slug || slug.startsWith('-')) throw new UsageError(USAGE);
  const item = await readItem(client, slug);
  return { text: JSON.stringify(item, null, 2), json: item, exitCode: EXIT_OK, logTarget: 'work:item' };
}
