/**
 * Implementation of `awork` (read side):
 *   awork --area <area> [--json]
 *   awork --all [--json]
 *   awork --active [--json]
 *   awork --urgent [--json]
 *   awork --done <YYYY-MM-DD|today|yesterday> [--json]
 *   awork ideas (--area <area> | --project <project>) [--json]
 *   awork goals [--area <area>] [--all] [--json]
 *   awork for <goal> [--json]
 *   awork stale [--area <area>] [--days <N>] [--json]
 *   awork find "<words>" [--open] [--json]
 *   awork <slug> [--json]
 *
 * Uses only read queries (`graph/queries/reads.gq`, and read-only GQ for `--done` and `stale`).
 * Unknown values and empty sections are left out.
 */
import { dayOf } from './day.ts';
import { WorkClient, WorkError, UsageError, normalizeIso, type PersonRow } from './client.ts';
import { inOneLine } from './plain.ts';
import type { CommandOutput } from './commands.ts';
import { noteSnaps, snapLines } from './facts.ts';
import { textMark } from './plan.ts';
import { noLeadLine, planGaps, type PlanGaps } from './plan-gaps.ts';
import { EXIT_OK } from './verbs.ts';
import { findAbout, isValidIsoDate, movesLine, replacesLine } from './work-write.ts';

// ── Public JSON shapes ──────────────────────────────────────────────────────

export type ProjectState = 'done' | 'waits' | 'doing' | 'ready' | 'paused' | 'abandoned';

export interface WorkProjectWait {
  slug: string;
  name: string;
  state: ProjectState;
  reason?: string;
}

export interface WorkProjectUnlock {
  slug: string;
  name: string;
  reason?: string;
}

export interface WorkTaskWait {
  slug: string;
  kind: 'Task' | 'Project';
  name: string;
  status: string;
  reason?: string;
  area_paused?: true;
}

export interface WorkTaskItem {
  slug: string;
  name: string;
  status: string;
  doer?: string;
  area?: string;
  area_paused?: true;
  due?: string;
  original_due?: string;
  remind_at?: string;
  /** By a mark of its own, or by its Project. */
  hosted?: true;
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  /** The person whose team holds it (only on an open Task). */
  holder?: string;
  /** The persons that it waits on, and the person who does it. */
  needs?: string[];
  /** Persons who do not hold it and proposed it for next. */
  next_proposed_by?: string[];
  how_long?: string;
  waiting_on?: string;
  can_start: boolean;
  waits_for?: string[];
  waits_for_detail?: WorkTaskWait[];
  produced?: string[];
  completed_on?: string;
}

export interface WorkProjectTaskUnlock {
  slug: string;
  name: string;
  status: string;
  reason?: string;
}

export interface WorkProjectItem {
  slug: string;
  name: string;
  state: ProjectState;
  holder?: string;
  outcome?: string;
  hosted?: true;
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  waits_for?: WorkProjectWait[];
  unlocks?: WorkProjectUnlock[];
  unlocks_tasks?: WorkProjectTaskUnlock[];
  tasks: WorkTaskItem[];
}

export interface WorkDecisionItem {
  slug: string;
  name: string;
  date?: string;
  about: string;
  part?: string;
  /** On a proposal: who said yes so far, and whose yes it still needs. */
  yes?: string[];
  needs_yes_of?: string;
  body?: string;
  age_days?: number;
  stale?: true;
}

export interface WorkQuestionItem {
  slug: string;
  name: string;
  person: string;
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  body?: string;
  how_long?: string;
  blocks?: string[];
}

export interface WorkAreaItem {
  slug: string;
  name: string;
  status?: 'paused' | 'archived';
  paused_since?: string;
  moved_into?: string;
  repos?: string[];
  projects: WorkProjectItem[];
  tasks: WorkTaskItem[];
  decisions: WorkDecisionItem[];
  proposed_decisions: WorkDecisionItem[];
  questions: WorkQuestionItem[];
}

export interface ActiveProjectSummary {
  slug: string;
  name: string;
  state: ProjectState;
  status: string;
  waits_for?: WorkProjectWait[];
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
}

export interface ActiveAreaSummary {
  slug: string;
  name: string;
  repos?: string[];
  projects: ActiveProjectSummary[];
}

export interface WorkActiveJson {
  generated_at: string;
  areas: ActiveAreaSummary[];
  truncated?: string[];
}

export interface WorkIdeaAuthor {
  kind: 'person' | 'agent';
  slug: string;
  name: string;
}

export interface WorkIdeaItem {
  slug: string;
  name: string;
  date: string;
  by?: WorkIdeaAuthor[];
  where?: string;
  project?: string;
  project_name?: string;
  area?: string;
  body?: string;
}

export interface WorkIdeasJson {
  generated_at: string;
  scope: { kind: 'Area' | 'Project'; slug: string; name: string };
  ideas: WorkIdeaItem[];
  truncated?: string[];
}

export interface WorkAllJson {
  generated_at: string;
  areas: WorkAreaItem[];
  truncated?: string[];
}

export interface CrossAreaTaskItem extends WorkTaskItem {
  project: string;
  project_area: string;
}

export interface WorkAreaJson {
  generated_at: string;
  area: WorkAreaItem;
  other_area_tasks?: CrossAreaTaskItem[];
  truncated?: string[];
}

export interface UrgentProjectItem {
  slug: string;
  name: string;
  status: string;
  urgent: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
}

export interface UrgentTaskItem {
  slug: string;
  name: string;
  status: string;
  doer?: string;
  needs?: string[];
  project?: string;
  area_paused?: true;
  urgent: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
}

export interface UrgentAreaGroup {
  slug?: string;
  name: string;
  projects: UrgentProjectItem[];
  tasks: UrgentTaskItem[];
}

export interface WorkUrgentJson {
  generated_at: string;
  areas: UrgentAreaGroup[];
  truncated?: string[];
}

export interface WorkDoneTaskItem {
  slug: string;
  name: string;
  produced?: string[];
}

export interface WorkDoneProjectGroup {
  slug: string;
  name: string;
  tasks: WorkDoneTaskItem[];
}

export interface WorkDoneAreaGroup {
  slug: string;
  name: string;
  projects: WorkDoneProjectGroup[];
  tasks: WorkDoneTaskItem[];
}

export interface WorkDoneJson {
  day: string;
  areas: WorkDoneAreaGroup[];
  truncated?: string[];
}

// ── Raw row types from stored queries ────────────────────────────────────────

interface RawAreaRow {
  slug: string;
  name: string;
  status?: string;
  repos?: string[];
  brief?: string;
  body?: string;
}

interface RawProjectRow {
  area: string;
  slug: string;
  name: string;
  status: string;
  outcome?: string;
  hosted?: boolean;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  brief?: string;
  body?: string;
}

interface RawProjectDepRow {
  project: string;
  project_name: string;
  blocker: string;
  blocker_name: string;
  blocker_status: string;
  reason?: string;
}

interface RawTaskRow {
  project: string;
  slug: string;
  name: string;
  status: string;
  doer?: string;
  kind?: string;
  due?: unknown;
  original_due?: unknown;
  remind_at?: unknown;
  hosted?: boolean;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  waiting_on?: string;
  produced?: string[];
  completed_on?: string;
  started_by?: string;
  part?: string;
  standing?: boolean;
  move_to?: string;
  replaces?: string;
  brief?: string;
  body?: string;
}

interface RawTaskAreaRow {
  task: string;
  area: string;
}

interface RawAreaTaskRow {
  area: string;
  slug: string;
  name: string;
  status: string;
  doer?: string;
  kind?: string;
  due?: unknown;
  original_due?: unknown;
  remind_at?: unknown;
  hosted?: boolean;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  waiting_on?: string;
  produced?: string[];
  completed_on?: string;
  brief?: string;
  body?: string;
}

interface RawTaskDepRow {
  task: string;
  task_name: string;
  task_status: string;
  blocker: string;
  blocker_name: string;
  blocker_status: string;
  kind?: string;
  reason?: string;
}

interface RawTaskProjectDepRow {
  task: string;
  task_name: string;
  task_status: string;
  blocker: string;
  blocker_name: string;
  blocker_status: string;
  reason?: string;
}

/** A Task and one person: who it waits on, who does it, who holds it. */
interface RawTaskPersonRow {
  task: string;
  person: string;
  person_name: string;
}

interface RawAreaDecisionRow {
  area: string;
  slug: string;
  name: string;
  date: string;
  part?: string;
  body?: string;
}

interface RawProjectDecisionRow {
  project: string;
  slug: string;
  name: string;
  date: string;
  part?: string;
  body?: string;
}

interface RawQuestionRow {
  area: string;
  person: string;
  slug: string;
  name: string;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  brief?: string;
  body?: string;
}

interface RawProposedAreaDecisionRow {
  area: string;
  slug: string;
  name: string;
  part?: string;
  body?: string;
}

interface RawProposedProjectDecisionRow {
  project: string;
  slug: string;
  name: string;
  part?: string;
  body?: string;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function nonEmpty(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Return a non-blank string verbatim so Markdown indentation and line breaks stay intact. */
function nonEmptyRaw(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  return value.trim().length > 0 ? value : undefined;
}

function nonEmptyStrings(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out = value
    .map((v) => nonEmpty(v))
    .filter((v): v is string => v !== undefined);
  return out.length > 0 ? out : undefined;
}

export function naturalCompare(a: string, b: string): number {
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
}

export function urgentFirst(a: { urgent?: unknown }, b: { urgent?: unknown }): number {
  const au = a.urgent === true ? 0 : 1;
  const bu = b.urgent === true ? 0 : 1;
  return au - bu;
}

function compareUrgentFirst<T extends { urgent?: boolean }>(
  a: T,
  b: T,
  tieBreaker: (x: T, y: T) => number,
): number {
  const diff = urgentFirst(a, b);
  return diff !== 0 ? diff : tieBreaker(a, b);
}

interface RawUrgentFields {
  urgent?: boolean;
  urgent_on?: unknown;
  urgent_words?: unknown;
  urgent_via?: unknown;
}

interface UrgentFieldsOut {
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
}

function applyUrgentFields(target: UrgentFieldsOut, raw: RawUrgentFields): void {
  if (raw.urgent !== true) return;
  target.urgent = true;
  const on = nonEmpty(normalizeIso(raw.urgent_on));
  if (on) target.urgent_on = on;
  const words = nonEmpty(raw.urgent_words);
  if (words) target.urgent_words = words;
  const via = nonEmpty(raw.urgent_via);
  if (via) target.urgent_via = via;
}

function generatedAtIso(now: Date): string {
  return now.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function isOpenStatus(status: string): boolean {
  return status !== 'done' && status !== 'cancelled';
}

function isOpenProjectStatus(status: string): boolean {
  return status !== 'completed' && status !== 'abandoned';
}

export function normalizeAreaInput(input: string): string {
  const clean = input.trim().toLowerCase();
  return clean.startsWith('area-') ? clean : `area-${clean}`;
}

/** For each Task, the persons in these rows, in order. */
function personsByTask(...lists: ReadonlyArray<readonly RawTaskPersonRow[]>): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const { task, person } of lists.flat()) {
    const persons = out.get(task) ?? [];
    if (!persons.includes(person)) out.set(task, [...persons, person].sort(naturalCompare));
  }
  return out;
}

function namesOf(...lists: ReadonlyArray<readonly RawTaskPersonRow[]>): Map<string, string> {
  return new Map(lists.flat().map((r) => [r.person, r.person_name]));
}

/** One section "Needs <name>" for each person that something in `items` needs, in the order of `items`. */
function needsSections<T extends { needs?: string[] }>(
  items: readonly T[],
  names: ReadonlyMap<string, string>,
  line: (item: T) => string,
): string[] {
  const persons = [...new Set(items.flatMap((i) => i.needs ?? []))].sort(naturalCompare);
  return persons.flatMap((person) => [
    `Needs ${names.get(person) ?? person} (${person})`,
    ...items.filter((i) => i.needs?.includes(person)).map(line),
  ]);
}

export function dateFromProposalSlug(slug: string): string | undefined {
  const m = /^task-proposal-(\d{4}-\d{2}-\d{2})(?:-|$)/.exec(slug);
  return m ? m[1] : undefined;
}

/**
 * Compute whole-day age of a proposal date (`YYYY-MM-DD`) relative to `today`
 * (`dayOf(now)`). Returns undefined when either date is missing or invalid.
 */
export function proposalAgeDays(date: string | undefined, today: string | undefined): number | undefined {
  if (!date || !today || !isValidIsoDate(date) || !isValidIsoDate(today)) return undefined;
  const [py, pm, pd] = date.split('-').map(Number);
  const [ty, tm, td] = today.split('-').map(Number);
  return Math.floor((Date.UTC(ty!, tm! - 1, td!) - Date.UTC(py!, pm! - 1, pd!)) / 86_400_000);
}

/** The date of the last `Paused on <date>:` line in an Area's body (`awork pause`), if it has one. */
export function extractAreaPausedSince(body: unknown): string | undefined {
  if (typeof body !== 'string' || body.trim().length === 0) return undefined;
  const lines = body.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i]!.trim();
    const paused = /^Paused on (\d{4}-\d{2}-\d{2}):/.exec(line);
    if (paused) return paused[1]!;
  }
  return undefined;
}

/**
 * Extract the target Area slug from an archived Area's body (`Moved into: area-...`).
 * Returns undefined when no forwarding line is present.
 */
export function extractAreaMovedInto(body: unknown): string | undefined {
  if (typeof body !== 'string' || body.trim().length === 0) return undefined;
  const lines = body.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i]!.trim();
    const match = /^Moved into:\s*(area-[a-z0-9-]+)$/i.exec(line);
    if (match) return match[1]!.toLowerCase();
  }
  return undefined;
}

// ── Loaded snapshot of the work graph ────────────────────────────────────────

interface WorkGraph {
  areas: RawAreaRow[];
  areaBySlug: Map<string, RawAreaRow>;
  pausedAreas: Set<string>;
  areaPausedSince: Map<string, string>;
  projectsBySlug: Map<string, RawProjectRow>;
  projectsByArea: Map<string, RawProjectRow[]>;
  projectStateBySlug: Map<string, ProjectState>;
  projectWaitsBySlug: Map<string, RawProjectDepRow[]>;
  projectUnlocksBySlug: Map<string, RawProjectDepRow[]>;
  tasksBySlug: Map<string, RawTaskRow>;
  tasksByProject: Map<string, RawTaskRow[]>;
  areaOnlyTasksByArea: Map<string, RawAreaTaskRow[]>;
  taskAreasByTask: Map<string, string[]>;
  taskDepsByTask: Map<string, RawTaskDepRow[]>;
  taskUnlocksByTask: Map<string, RawTaskDepRow[]>;
  taskProjectDepsByTask: Map<string, RawTaskProjectDepRow[]>;
  projectUnlocksTasksByProject: Map<string, RawTaskProjectDepRow[]>;
  needsByTask: Map<string, string[]>;
  holderByTask: Map<string, string>;
  nextProposedByTask: Map<string, string[]>;
  holderByProject: Map<string, string>;
  personNames: Map<string, string>;
  questionSlugs: Set<string>;
  questionsByArea: Map<string, RawQuestionRow[]>;
  questionBlocksBySlug: Map<string, string[]>;
  decisionsByArea: Map<string, WorkDecisionItem[]>;
  decisionsByProject: Map<string, WorkDecisionItem[]>;
  proposedDecisionsByArea: Map<string, WorkDecisionItem[]>;
  ideaCountByArea: Map<string, number>;
  ideaCountByProject: Map<string, number>;
  truncatedQueries: string[];
}

const WORK_QUERY_LIMITS: ReadonlyArray<readonly [string, number]> = [
  ['work_product_areas', 100],
  ['work_projects', 500],
  ['work_project_deps', 500],
  ['work_project_tasks', 1000],
  ['work_task_areas', 1000],
  ['work_area_tasks', 1000],
  ['work_task_deps', 1000],
  ['work_task_project_deps', 1000],
  ['work_tasks_waiting_person', 1000],
  ['work_tasks_assigned_person', 1000],
  ['work_task_holders', 2000],
  ['work_next_proposed', 500],
  ['work_project_holders', 1000],
  ['work_proposal_yeses', 1000],
  ['work_area_decisions', 1000],
  ['work_project_decisions', 1000],
  ['work_questions_for_persons', 500],
  ['work_proposed_decisions_for_area', 500],
  ['work_proposed_decisions_for_project', 500],
  ['work_area_ideas', 1000],
  ['work_project_ideas', 1000],
];

/**
 * The proposed decisions of each Area: Tasks with a slug `task-proposal-<day>-<words>`, kind
 * `decision`, status `inbox`, linked through TaskForProject or TaskForArea.
 */
function buildProposedDecisionsByArea(
  areaRows: readonly RawProposedAreaDecisionRow[],
  projectRows: readonly RawProposedProjectDecisionRow[],
  projectsBySlug: ReadonlyMap<string, RawProjectRow>,
  compareDecisions: (a: WorkDecisionItem, b: WorkDecisionItem) => number,
  yeses: ReadonlyMap<string, string[]>,
  hostedBy: string | undefined,
  today?: string,
): Map<string, WorkDecisionItem[]> {
  const byArea = new Map<string, Map<string, WorkDecisionItem>>();
  const makeItem = (slug: string, name: string, about: string, rawBody: unknown, part?: string): WorkDecisionItem => {
    const item: WorkDecisionItem = { slug, name, about };
    if (part) item.part = part;
    const yes = yeses.get(slug);
    if (yes) item.yes = yes;
    const needs = part === 'hosted' ? hostedBy : 'one more person';
    if (needs) item.needs_yes_of = needs;
    const date = dateFromProposalSlug(slug);
    if (date) item.date = date;
    const body = nonEmpty(rawBody);
    if (body) item.body = body;
    const age = proposalAgeDays(date, today);
    if (age !== undefined && age > 1) {
      item.age_days = age;
      item.stale = true;
    }
    return item;
  };
  const add = (areaSlug: string, item: WorkDecisionItem): void => {
    const map = byArea.get(areaSlug) ?? new Map<string, WorkDecisionItem>();
    if (!map.has(item.slug)) map.set(item.slug, item);
    byArea.set(areaSlug, map);
  };

  for (const r of projectRows) {
    const proj = projectsBySlug.get(r.project);
    if (!proj) continue;
    add(proj.area, makeItem(r.slug, r.name, r.project, r.body, r.part));
  }
  for (const r of areaRows) {
    add(r.area, makeItem(r.slug, r.name, r.area, r.body, r.part));
  }

  const compareProposed = (a: WorkDecisionItem, b: WorkDecisionItem): number => {
    const aStale = a.stale === true ? 1 : 0;
    const bStale = b.stale === true ? 1 : 0;
    if (aStale !== bStale) return bStale - aStale;
    if (aStale === 1) {
      const ageDiff = (b.age_days ?? 0) - (a.age_days ?? 0);
      if (ageDiff !== 0) return ageDiff;
      return naturalCompare(a.slug, b.slug);
    }
    return compareDecisions(a, b);
  };

  const out = new Map<string, WorkDecisionItem[]>();
  for (const [areaSlug, map] of byArea.entries()) {
    out.set(areaSlug, [...map.values()].sort(compareProposed));
  }
  return out;
}

const WORK_GRAPH_CONCURRENCY = 6;

async function runLimited<T>(tasks: ReadonlyArray<() => Promise<T>>, limit: number): Promise<T[]> {
  const results = new Array<T>(tasks.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < tasks.length) {
      const idx = next;
      next += 1;
      results[idx] = await tasks[idx]!();
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, () => worker()));
  return results;
}

async function loadWorkGraph(client: WorkClient, today?: string): Promise<WorkGraph> {
  // Read the catalog once for all stored reads, then keep at most 6 in flight, so that Node
  // uses its open sockets again.
  await client.catalog();
  const [
    areas,
    projects,
    projectDeps,
    projectTasks,
    taskAreas,
    areaTasks,
    taskDeps,
    taskProjectDeps,
    waitingPerson,
    assignedPerson,
    holders,
    nextProposed,
    projectHolders,
    proposalYeses,
    persons,
    areaDecisions,
    projectDecisions,
    questions,
    proposedAreaDecisions,
    proposedProjectDecisions,
    areaIdeas,
    projectIdeas,
  ] = (await runLimited<unknown[]>(
    [
      () => client.storedRows<RawAreaRow>('work_product_areas'),
      () => client.storedRows<RawProjectRow>('work_projects'),
      () => client.storedRows<RawProjectDepRow>('work_project_deps'),
      () => client.storedRows<RawTaskRow>('work_project_tasks'),
      () => client.storedRows<RawTaskAreaRow>('work_task_areas'),
      () => client.storedRows<RawAreaTaskRow>('work_area_tasks'),
      () => client.storedRows<RawTaskDepRow>('work_task_deps'),
      () => client.storedRows<RawTaskProjectDepRow>('work_task_project_deps'),
      () => client.storedRows<RawTaskPersonRow>('work_tasks_waiting_person'),
      () => client.storedRows<RawTaskPersonRow>('work_tasks_assigned_person'),
      () => client.storedRows<RawTaskPersonRow>('work_task_holders'),
      () => client.storedRows<RawTaskPersonRow>('work_next_proposed'),
      () => client.storedRows<{ project: string; person: string }>('work_project_holders'),
      () => client.storedRows<RawTaskPersonRow>('work_proposal_yeses'),
      () => client.storedRows<PersonRow>('work_persons'),
      () => client.storedRows<RawAreaDecisionRow>('work_area_decisions'),
      () => client.storedRows<RawProjectDecisionRow>('work_project_decisions'),
      () => client.storedRows<RawQuestionRow>('work_questions_for_persons'),
      () => client.storedRows<RawProposedAreaDecisionRow>('work_proposed_decisions_for_area'),
      () => client.storedRows<RawProposedProjectDecisionRow>('work_proposed_decisions_for_project'),
      () => client.storedRows<{ slug: string; area: string }>('work_area_ideas'),
      () => client.storedRows<{ slug: string; project: string }>('work_project_ideas'),
    ],
    WORK_GRAPH_CONCURRENCY,
  )) as [
    RawAreaRow[],
    RawProjectRow[],
    RawProjectDepRow[],
    RawTaskRow[],
    RawTaskAreaRow[],
    RawAreaTaskRow[],
    RawTaskDepRow[],
    RawTaskProjectDepRow[],
    RawTaskPersonRow[],
    RawTaskPersonRow[],
    RawTaskPersonRow[],
    RawTaskPersonRow[],
    Array<{ project: string; person: string }>,
    RawTaskPersonRow[],
    PersonRow[],
    RawAreaDecisionRow[],
    RawProjectDecisionRow[],
    RawQuestionRow[],
    RawProposedAreaDecisionRow[],
    RawProposedProjectDecisionRow[],
    Array<{ slug: string; area: string }>,
    Array<{ slug: string; project: string }>,
  ];

  const rowCounts: Record<string, number> = {
    work_product_areas: areas.length,
    work_projects: projects.length,
    work_project_deps: projectDeps.length,
    work_project_tasks: projectTasks.length,
    work_task_areas: taskAreas.length,
    work_area_tasks: areaTasks.length,
    work_task_deps: taskDeps.length,
    work_task_project_deps: taskProjectDeps.length,
    work_tasks_waiting_person: waitingPerson.length,
    work_tasks_assigned_person: assignedPerson.length,
    work_task_holders: holders.length,
    work_next_proposed: nextProposed.length,
    work_project_holders: projectHolders.length,
    work_proposal_yeses: proposalYeses.length,
    work_area_decisions: areaDecisions.length,
    work_project_decisions: projectDecisions.length,
    work_questions_for_persons: questions.length,
    work_proposed_decisions_for_area: proposedAreaDecisions.length,
    work_proposed_decisions_for_project: proposedProjectDecisions.length,
    work_area_ideas: areaIdeas.length,
    work_project_ideas: projectIdeas.length,
  };
  const truncatedQueries = WORK_QUERY_LIMITS
    .filter(([name, limit]) => (rowCounts[name] ?? 0) >= limit)
    .map(([name]) => name);

  const sortedAreas = [...areas].sort((a, b) => naturalCompare(a.slug, b.slug));
  const areaBySlug = new Map<string, RawAreaRow>();
  const pausedAreas = new Set<string>();
  const areaPausedSince = new Map<string, string>();
  for (const a of sortedAreas) {
    areaBySlug.set(a.slug, a);
    if (a.status === 'paused') {
      pausedAreas.add(a.slug);
      const since = extractAreaPausedSince(a.body);
      if (since) areaPausedSince.set(a.slug, since);
    }
  }

  const projectsBySlug = new Map<string, RawProjectRow>();
  const projectsByArea = new Map<string, RawProjectRow[]>();
  for (const p of projects) {
    projectsBySlug.set(p.slug, p);
    const list = projectsByArea.get(p.area) ?? [];
    list.push(p);
    projectsByArea.set(p.area, list);
  }
  for (const list of projectsByArea.values()) {
    list.sort((a, b) => compareUrgentFirst(a, b, (x, y) => naturalCompare(x.slug, y.slug)));
  }

  const projectWaitsBySlug = new Map<string, RawProjectDepRow[]>();
  const projectUnlocksBySlug = new Map<string, RawProjectDepRow[]>();
  for (const d of projectDeps) {
    const waits = projectWaitsBySlug.get(d.project) ?? [];
    waits.push(d);
    projectWaitsBySlug.set(d.project, waits);

    const unlocks = projectUnlocksBySlug.get(d.blocker) ?? [];
    unlocks.push(d);
    projectUnlocksBySlug.set(d.blocker, unlocks);
  }
  for (const list of projectWaitsBySlug.values()) list.sort((a, b) => naturalCompare(a.blocker, b.blocker));
  for (const list of projectUnlocksBySlug.values()) list.sort((a, b) => naturalCompare(a.project, b.project));

  const questionSlugs = new Set<string>(questions.map((q) => q.slug));

  const questionsByArea = new Map<string, RawQuestionRow[]>();
  for (const q of questions) {
    const list = questionsByArea.get(q.area) ?? [];
    if (!list.some((x) => x.slug === q.slug)) list.push(q);
    questionsByArea.set(q.area, list);
  }
  for (const list of questionsByArea.values()) {
    list.sort((a, b) => compareUrgentFirst(a, b, (x, y) => naturalCompare(x.slug, y.slug)));
  }

  const tasksBySlug = new Map<string, RawTaskRow>();
  const tasksByProject = new Map<string, RawTaskRow[]>();
  const questionBlocksSet = new Map<string, Set<string>>();

  for (const t of projectTasks) {
    if (t.slug.startsWith('task-proposal-')) continue;
    if (questionSlugs.has(t.slug)) {
      const blocks = questionBlocksSet.get(t.slug) ?? new Set<string>();
      blocks.add(t.project);
      questionBlocksSet.set(t.slug, blocks);
      continue;
    }
    if (!tasksBySlug.has(t.slug)) tasksBySlug.set(t.slug, t);
    const list = tasksByProject.get(t.project) ?? [];
    if (!list.some((x) => x.slug === t.slug)) list.push(t);
    tasksByProject.set(t.project, list);
  }
  for (const list of tasksByProject.values()) {
    list.sort((a, b) => compareUrgentFirst(a, b, (x, y) => naturalCompare(x.slug, y.slug)));
  }

  const taskAreasByTask = new Map<string, string[]>();
  for (const ta of taskAreas) {
    const list = taskAreasByTask.get(ta.task) ?? [];
    if (!list.includes(ta.area)) list.push(ta.area);
    taskAreasByTask.set(ta.task, list);
  }

  // Area-only tasks: linked to an Area via TaskForArea with no Project, excluding proposals and questions.
  const areaOnlyTasksByArea = new Map<string, RawAreaTaskRow[]>();
  for (const t of areaTasks) {
    if (t.slug.startsWith('task-proposal-')) continue;
    if (questionSlugs.has(t.slug)) continue;
    if (tasksBySlug.has(t.slug)) continue;
    const list = areaOnlyTasksByArea.get(t.area) ?? [];
    if (!list.some((x) => x.slug === t.slug)) list.push(t);
    areaOnlyTasksByArea.set(t.area, list);
  }
  for (const list of areaOnlyTasksByArea.values()) {
    list.sort((a, b) => compareUrgentFirst(a, b, (x, y) => naturalCompare(x.slug, y.slug)));
  }

  const taskDepsByTask = new Map<string, RawTaskDepRow[]>();
  const taskUnlocksByTask = new Map<string, RawTaskDepRow[]>();
  for (const td of taskDeps) {
    const deps = taskDepsByTask.get(td.task) ?? [];
    deps.push(td);
    taskDepsByTask.set(td.task, deps);

    const unlocks = taskUnlocksByTask.get(td.blocker) ?? [];
    unlocks.push(td);
    taskUnlocksByTask.set(td.blocker, unlocks);

    // If a task inside a project depends on a question task, that question blocks the project.
    if (questionSlugs.has(td.blocker)) {
      const dependentTask = tasksBySlug.get(td.task);
      if (dependentTask) {
        const blocks = questionBlocksSet.get(td.blocker) ?? new Set<string>();
        blocks.add(dependentTask.project);
        questionBlocksSet.set(td.blocker, blocks);
      }
    }
  }
  for (const list of taskDepsByTask.values()) list.sort((a, b) => naturalCompare(a.blocker, b.blocker));
  for (const list of taskUnlocksByTask.values()) list.sort((a, b) => naturalCompare(a.task, b.task));

  const taskProjectDepsByTask = new Map<string, RawTaskProjectDepRow[]>();
  const projectUnlocksTasksByProject = new Map<string, RawTaskProjectDepRow[]>();
  for (const tpd of taskProjectDeps) {
    const deps = taskProjectDepsByTask.get(tpd.task) ?? [];
    deps.push(tpd);
    taskProjectDepsByTask.set(tpd.task, deps);

    const unlocks = projectUnlocksTasksByProject.get(tpd.blocker) ?? [];
    unlocks.push(tpd);
    projectUnlocksTasksByProject.set(tpd.blocker, unlocks);
  }
  for (const list of taskProjectDepsByTask.values()) list.sort((a, b) => naturalCompare(a.blocker, b.blocker));
  for (const list of projectUnlocksTasksByProject.values()) list.sort((a, b) => naturalCompare(a.task, b.task));

  const questionBlocksBySlug = new Map<string, string[]>();
  for (const [slug, set] of questionBlocksSet.entries()) {
    questionBlocksBySlug.set(slug, [...set].sort(naturalCompare));
  }

  // Compute each project's derived state.
  // Paused and abandoned Projects keep their own state so agents never pick up stopped work;
  // an open Project inside a paused Area derives `paused` at read time without mutating the Project.
  const projectStateBySlug = new Map<string, ProjectState>();
  const computeProjectState = (slug: string, status: string, areaSlug?: string): ProjectState => {
    if (status === 'completed') return 'done';
    if (status === 'paused') return 'paused';
    if (status === 'abandoned') return 'abandoned';
    if (areaSlug && pausedAreas.has(areaSlug)) return 'paused';
    const deps = projectWaitsBySlug.get(slug) ?? [];
    if (deps.some((d) => isOpenProjectStatus(d.blocker_status))) return 'waits';
    const tasks = tasksByProject.get(slug) ?? [];
    if (tasks.some((t) => t.status === 'in_progress' || t.status === 'done')) return 'doing';
    return 'ready';
  };
  for (const p of projects) {
    projectStateBySlug.set(p.slug, computeProjectState(p.slug, p.status, p.area));
  }
  // Also compute state for any blocker project outside product areas.
  for (const d of projectDeps) {
    if (!projectStateBySlug.has(d.blocker)) {
      projectStateBySlug.set(d.blocker, computeProjectState(d.blocker, d.blocker_status));
    }
  }

  // Decisions: newest first (date desc, slug asc).
  const compareDecisions = (a: WorkDecisionItem, b: WorkDecisionItem): number => {
    const da = a.date ?? '';
    const db = b.date ?? '';
    if (da !== db) return db.localeCompare(da);
    return naturalCompare(a.slug, b.slug);
  };

  const decisionsByProject = new Map<string, WorkDecisionItem[]>();
  const areaDecisionMap = new Map<string, Map<string, WorkDecisionItem>>();
  const addAreaDecision = (areaSlug: string, item: WorkDecisionItem): void => {
    const bySlug = areaDecisionMap.get(areaSlug) ?? new Map<string, WorkDecisionItem>();
    if (!bySlug.has(item.slug)) bySlug.set(item.slug, item);
    areaDecisionMap.set(areaSlug, bySlug);
  };

  for (const d of projectDecisions) {
    const item: WorkDecisionItem = {
      slug: d.slug,
      name: d.name,
      date: d.date,
      about: d.project,
    };
    if (d.part) item.part = d.part;
    const body = nonEmpty(d.body);
    if (body) item.body = body;

    const list = decisionsByProject.get(d.project) ?? [];
    if (!list.some((x) => x.slug === item.slug)) list.push(item);
    decisionsByProject.set(d.project, list);

    const proj = projectsBySlug.get(d.project);
    if (proj) addAreaDecision(proj.area, item);
  }
  for (const d of areaDecisions) {
    const item: WorkDecisionItem = {
      slug: d.slug,
      name: d.name,
      date: d.date,
      about: d.area,
    };
    if (d.part) item.part = d.part;
    const body = nonEmpty(d.body);
    if (body) item.body = body;
    addAreaDecision(d.area, item);
  }
  for (const list of decisionsByProject.values()) list.sort(compareDecisions);
  const decisionsByArea = new Map<string, WorkDecisionItem[]>();
  for (const [areaSlug, map] of areaDecisionMap.entries()) {
    decisionsByArea.set(areaSlug, [...map.values()].sort(compareDecisions));
  }

  const proposedDecisionsByArea = buildProposedDecisionsByArea(
    proposedAreaDecisions,
    proposedProjectDecisions,
    projectsBySlug,
    compareDecisions,
    personsByTask(proposalYeses),
    persons.find((p) => p.holds_hosted === true)?.slug,
    today,
  );

  const areaIdeaSlugs = new Map<string, Set<string>>();
  const projectIdeaSlugs = new Map<string, Set<string>>();
  for (const row of areaIdeas) {
    const set = areaIdeaSlugs.get(row.area) ?? new Set<string>();
    set.add(row.slug);
    areaIdeaSlugs.set(row.area, set);
  }
  for (const row of projectIdeas) {
    const pSet = projectIdeaSlugs.get(row.project) ?? new Set<string>();
    pSet.add(row.slug);
    projectIdeaSlugs.set(row.project, pSet);
    const proj = projectsBySlug.get(row.project);
    if (proj?.area) {
      const aSet = areaIdeaSlugs.get(proj.area) ?? new Set<string>();
      aSet.add(row.slug);
      areaIdeaSlugs.set(proj.area, aSet);
    }
  }
  const ideaCountByArea = new Map<string, number>();
  for (const [k, s] of areaIdeaSlugs.entries()) ideaCountByArea.set(k, s.size);
  const ideaCountByProject = new Map<string, number>();
  for (const [k, s] of projectIdeaSlugs.entries()) ideaCountByProject.set(k, s.size);

  return {
    areas: sortedAreas,
    areaBySlug,
    pausedAreas,
    areaPausedSince,
    projectsBySlug,
    projectsByArea,
    projectStateBySlug,
    projectWaitsBySlug,
    projectUnlocksBySlug,
    tasksBySlug,
    tasksByProject,
    areaOnlyTasksByArea,
    taskAreasByTask,
    taskDepsByTask,
    taskUnlocksByTask,
    taskProjectDepsByTask,
    projectUnlocksTasksByProject,
    needsByTask: personsByTask(waitingPerson, assignedPerson),
    holderByTask: new Map(holders.map((r) => [r.task, r.person])),
    nextProposedByTask: personsByTask(nextProposed),
    holderByProject: new Map(projectHolders.map((r) => [r.project, r.person])),
    personNames: new Map(persons.map((p) => [p.slug, p.name])),
    questionSlugs,
    questionsByArea,
    questionBlocksBySlug,
    decisionsByArea,
    decisionsByProject,
    proposedDecisionsByArea,
    ideaCountByArea,
    ideaCountByProject,
    truncatedQueries,
  };
}

// ── Builders for JSON items (an empty or unknown key is left out) ───────────

function pausedAreaForProject(
  g: WorkGraph,
  projectSlug: string,
): { area: string; since?: string } | null {
  const proj = g.projectsBySlug.get(projectSlug);
  if (!proj || !g.pausedAreas.has(proj.area)) return null;
  const since = g.areaPausedSince.get(proj.area);
  return since ? { area: proj.area, since } : { area: proj.area };
}

function pausedAreaForTask(
  g: WorkGraph,
  taskSlug: string,
): { area: string; since?: string } | null {
  const directAreas = g.taskAreasByTask.get(taskSlug) ?? [];
  for (const areaSlug of directAreas) {
    if (g.pausedAreas.has(areaSlug)) {
      const since = g.areaPausedSince.get(areaSlug);
      return since ? { area: areaSlug, since } : { area: areaSlug };
    }
  }
  const task = g.tasksBySlug.get(taskSlug);
  if (task?.project) {
    const projPaused = pausedAreaForProject(g, task.project);
    if (projPaused) return projPaused;
  }
  return null;
}

function buildTaskItem(g: WorkGraph, t: RawTaskRow, projectState: ProjectState): WorkTaskItem {
  const deps = g.taskDepsByTask.get(t.slug) ?? [];
  const openTaskDeps = deps.filter((d) => isOpenStatus(d.blocker_status));
  const projDeps = g.taskProjectDepsByTask.get(t.slug) ?? [];
  const openProjectDeps = projDeps.filter((d) => isOpenProjectStatus(d.blocker_status));
  const pausedArea = pausedAreaForTask(g, t.slug);
  const projectActive = projectState === 'doing' || projectState === 'ready';
  const canStart =
    t.status === 'next' &&
    projectActive &&
    !pausedArea &&
    openTaskDeps.length === 0 &&
    openProjectDeps.length === 0;

  const item: WorkTaskItem = {
    slug: t.slug,
    name: t.name,
    status: t.status,
    can_start: canStart,
  };

  const doer = nonEmpty(t.doer);
  if (doer) item.doer = doer;

  const taskAreas = g.taskAreasByTask.get(t.slug);
  if (taskAreas && taskAreas.length > 0) item.area = taskAreas[0]!;
  if (pausedArea) item.area_paused = true;

  const due = nonEmpty(normalizeIso(t.due));
  if (due) item.due = due;
  const originalDue = nonEmpty(normalizeIso(t.original_due));
  if (originalDue) item.original_due = originalDue;
  const remindAt = nonEmpty(normalizeIso(t.remind_at));
  if (remindAt) item.remind_at = remindAt;

  if (t.hosted === true || (t.project && g.projectsBySlug.get(t.project)?.hosted === true)) item.hosted = true;
  applyUrgentFields(item, t);

  const holder = g.holderByTask.get(t.slug);
  if (holder) item.holder = holder;
  const needs = g.needsByTask.get(t.slug);
  if (needs) item.needs = needs;
  const proposedBy = g.nextProposedByTask.get(t.slug);
  if (proposedBy) item.next_proposed_by = proposedBy;

  const howLong = nonEmpty(t.brief);
  if (howLong) item.how_long = inOneLine(howLong);

  const waitingOn = nonEmpty(t.waiting_on);
  if (waitingOn) item.waiting_on = waitingOn;

  const openWaitsDetail: WorkTaskWait[] = [];
  for (const d of openTaskDeps) {
    const w: WorkTaskWait = {
      slug: d.blocker,
      kind: 'Task',
      name: d.blocker_name,
      status: d.blocker_status,
    };
    const reason = nonEmpty(d.reason);
    if (reason) w.reason = reason;
    if (pausedAreaForTask(g, d.blocker)) w.area_paused = true;
    openWaitsDetail.push(w);
  }
  for (const d of openProjectDeps) {
    const w: WorkTaskWait = {
      slug: d.blocker,
      kind: 'Project',
      name: d.blocker_name,
      status: d.blocker_status,
    };
    const reason = nonEmpty(d.reason);
    if (reason) w.reason = reason;
    if (pausedAreaForProject(g, d.blocker)) w.area_paused = true;
    openWaitsDetail.push(w);
  }
  if (openWaitsDetail.length > 0) {
    item.waits_for = openWaitsDetail.map((w) => w.slug);
    item.waits_for_detail = openWaitsDetail;
  }

  const produced = nonEmptyStrings(t.produced);
  if (produced) item.produced = produced;

  const completedOn = nonEmpty(t.completed_on);
  if (completedOn) item.completed_on = completedOn;

  return item;
}

function buildProjectItem(g: WorkGraph, p: RawProjectRow): WorkProjectItem {
  const state = g.projectStateBySlug.get(p.slug) ?? 'ready';
  const tasks = (g.tasksByProject.get(p.slug) ?? []).map((t) => buildTaskItem(g, t, state));

  const item: WorkProjectItem = {
    slug: p.slug,
    name: p.name,
    state,
    tasks,
  };

  const holder = g.holderByProject.get(p.slug);
  if (holder) item.holder = holder;
  const outcome = nonEmpty(p.outcome);
  if (outcome) item.outcome = outcome;

  if (p.hosted === true) item.hosted = true;
  applyUrgentFields(item, p);

  const rawWaits = g.projectWaitsBySlug.get(p.slug) ?? [];
  if (rawWaits.length > 0) {
    item.waits_for = rawWaits.map((d) => {
      const w: WorkProjectWait = {
        slug: d.blocker,
        name: d.blocker_name,
        state: g.projectStateBySlug.get(d.blocker) ?? (d.blocker_status === 'completed' ? 'done' : 'ready'),
      };
      const reason = nonEmpty(d.reason);
      if (reason) w.reason = reason;
      return w;
    });
  }

  const rawUnlocks = g.projectUnlocksBySlug.get(p.slug) ?? [];
  if (rawUnlocks.length > 0) {
    item.unlocks = rawUnlocks.map((d) => {
      const u: WorkProjectUnlock = {
        slug: d.project,
        name: d.project_name,
      };
      const reason = nonEmpty(d.reason);
      if (reason) u.reason = reason;
      return u;
    });
  }

  const rawUnlocksTasks = g.projectUnlocksTasksByProject.get(p.slug) ?? [];
  if (rawUnlocksTasks.length > 0) {
    item.unlocks_tasks = rawUnlocksTasks.map((d) => {
      const u: WorkProjectTaskUnlock = {
        slug: d.task,
        name: d.task_name,
        status: d.task_status,
      };
      const reason = nonEmpty(d.reason);
      if (reason) u.reason = reason;
      return u;
    });
  }

  return item;
}

function buildAreaItem(g: WorkGraph, a: RawAreaRow): WorkAreaItem {
  const areaPaused = a.status === 'paused';
  const projects = (g.projectsByArea.get(a.slug) ?? []).map((p) => buildProjectItem(g, p));
  const areaTasks = (g.areaOnlyTasksByArea.get(a.slug) ?? []).map((t) =>
    buildTaskItem(g, { ...t, project: '' }, areaPaused ? 'paused' : 'ready'),
  );
  const decisions = g.decisionsByArea.get(a.slug) ?? [];
  const proposedDecisions = g.proposedDecisionsByArea.get(a.slug) ?? [];
  const questions = (g.questionsByArea.get(a.slug) ?? []).map((q) => {
    const item: WorkQuestionItem = { slug: q.slug, name: q.name, person: q.person };
    applyUrgentFields(item, q);
    const body = nonEmpty(q.body);
    if (body) item.body = body;
    const howLong = nonEmpty(q.brief);
    if (howLong) item.how_long = inOneLine(howLong);
    const blocks = g.questionBlocksBySlug.get(q.slug);
    if (blocks && blocks.length > 0) item.blocks = blocks;
    return item;
  });

  const item: WorkAreaItem = {
    slug: a.slug,
    name: a.name,
    projects,
    tasks: areaTasks,
    decisions,
    proposed_decisions: proposedDecisions,
    questions,
  };
  if (areaPaused) {
    item.status = 'paused';
    const since = g.areaPausedSince.get(a.slug);
    if (since) item.paused_since = since;
  }
  const repos = nonEmptyStrings(a.repos);
  if (repos) item.repos = repos;

  return item;
}

function buildCrossAreaTasks(g: WorkGraph, areaSlug: string): CrossAreaTaskItem[] {
  const areaIsPaused = g.pausedAreas.has(areaSlug);
  const out: CrossAreaTaskItem[] = [];
  for (const [taskSlug, areas] of g.taskAreasByTask.entries()) {
    if (!areas.includes(areaSlug)) continue;
    const task = g.tasksBySlug.get(taskSlug);
    if (!task) continue;
    const proj = g.projectsBySlug.get(task.project);
    if (!proj || proj.area === areaSlug) continue;
    // Active Areas omit cross-Area Tasks that belong to a paused Area (either via their own Area or Project's Area).
    if (!areaIsPaused && pausedAreaForTask(g, taskSlug) !== null) continue;
    const projState =
      areaIsPaused || g.pausedAreas.has(proj.area)
        ? 'paused'
        : (g.projectStateBySlug.get(proj.slug) ?? 'ready');
    out.push({
      ...buildTaskItem(g, task, projState),
      project: proj.slug,
      project_area: proj.area,
    });
  }
  out.sort((a, b) => compareUrgentFirst(a, b, (x, y) => naturalCompare(x.slug, y.slug)));
  return out;
}

// ── Plain-text formatters ────────────────────────────────────────────────────

/** What belongs to the hosted service says so in its line. */
function hostedTag(thing: { hosted?: true }): string[] {
  return thing.hosted ? ['[hosted service]'] : [];
}

function formatProjectLine(p: WorkProjectItem): string {
  const openWaits = (p.waits_for ?? []).filter((w) => w.state !== 'done' && w.state !== 'abandoned');
  const waitsSuffix =
    p.state === 'waits' && openWaits.length > 0
      ? `: ${openWaits.map((w) => (w.reason ? `${w.slug} — ${w.reason}` : w.slug)).join(', ')}`
      : '';
  const total = p.tasks.length;
  const done = p.tasks.filter((t) => t.status === 'done').length;
  const count = total > 0 ? `  (${done}/${total} done)` : '';
  const urgentPrefix = p.urgent ? 'URGENT  ' : '';
  return ['', p.slug, `[${p.state}${waitsSuffix}]`, ...hostedTag(p), `${urgentPrefix}${p.name}${count}`].join('  ');
}

function formatTaskStatusTag(t: WorkTaskItem): string {
  return t.can_start ? 'can start' : t.status;
}

/** The persons that a Task needs, in its line: `[per-cora]`. */
function personTags(t: { needs?: string[] }): string[] {
  return (t.needs ?? []).map((p) => `[${p}]`);
}

function formatNestedTaskLine(
  t: WorkTaskItem,
  areaSlug: string,
  indent: string,
  extraProject?: { project: string; projectArea: string },
): string {
  const parts: string[] = [`${indent}${t.slug}`, `[${formatTaskStatusTag(t)}]`];
  parts.push(...hostedTag(t), ...personTags(t));
  if (t.area && t.area !== areaSlug) parts.push(`[${t.area}]`);
  if (extraProject) parts.push(`${extraProject.project} (in ${extraProject.projectArea})`);
  if (t.urgent) parts.push('URGENT');
  parts.push(t.name);
  const meta: string[] = [];
  if (t.waits_for_detail && t.waits_for_detail.length > 0) {
    meta.push(
      `waits: ${t.waits_for_detail
        .map((w) => {
          const base = w.reason ? `${w.slug} — ${w.reason}` : w.slug;
          return w.area_paused ? `${base} (Area paused)` : base;
        })
        .join(', ')}`,
    );
  } else if (t.waits_for && t.waits_for.length > 0) {
    meta.push(`waits: ${t.waits_for.join(', ')}`);
  }
  if (t.waiting_on) meta.push(`waiting: ${t.waiting_on}`);
  if (t.next_proposed_by) meta.push(`proposed for next by ${t.next_proposed_by.join(', ')}`);
  if (t.holder) meta.push(`held by ${t.holder}`);
  if (meta.length > 0) parts.push(`(${meta.join('; ')})`);
  return parts.join('  ');
}

function formatProposalLine(p: WorkDecisionItem, areaSlug: string): string {
  const tags = ['proposal', ...(p.part ? [p.part] : []), ...(p.stale ? [`open ${p.age_days} days`] : [])];
  const scope = p.about !== areaSlug ? `${p.about}  ` : '';
  const meta = [...(p.yes ? [`yes of ${p.yes.join(', ')}`] : []), ...(p.needs_yes_of ? [`needs the yes of ${p.needs_yes_of}`] : [])];
  return `  ${p.slug}  [${tags.join(', ')}]  ${scope}${p.name}${meta.length > 0 ? `  (${meta.join('; ')})` : ''}`;
}

function formatAreaText(
  area: WorkAreaItem,
  otherAreaTasks: CrossAreaTaskItem[],
  names: ReadonlyMap<string, string>,
  ideaCount = 0,
): string {
  const lines: string[] = [];
  const pausedPart = area.status === 'paused' ? '  [paused]' : '';
  const reposPart = area.repos && area.repos.length > 0 ? `  repos: ${area.repos.join(', ')}` : '';
  lines.push(`${area.name} (${area.slug})${pausedPart}${reposPart}`);

  const hidePausedTasks = area.status !== 'paused';

  // 1. Projects in order, with open Tasks grouped under their Project (or one count line when waiting).
  if (area.projects.length > 0) {
    lines.push('');
    lines.push('Projects');
    for (const p of area.projects) {
      lines.push(formatProjectLine(p));
      const openTasks = p.tasks.filter((t) => isOpenStatus(t.status) && !(hidePausedTasks && t.area_paused));
      if (openTasks.length === 0) continue;
      if (p.state === 'waits') {
        const noun = openTasks.length === 1 ? 'task waits' : 'tasks wait';
        lines.push(`    ${openTasks.length} ${noun}`);
      } else {
        for (const t of openTasks) {
          lines.push(formatNestedTaskLine(t, area.slug, '    '));
        }
      }
    }
  }

  // 2. Area tasks with no Project (promises, standalone area tasks).
  const openAreaTasks = area.tasks.filter((t) => isOpenStatus(t.status) && !(hidePausedTasks && t.area_paused));
  if (openAreaTasks.length > 0) {
    lines.push('');
    lines.push('No Project');
    for (const t of openAreaTasks) {
      lines.push(formatNestedTaskLine(t, area.slug, '  '));
    }
  }

  // 3. Tasks this Area does in another Area's Project.
  const openCrossTasks = otherAreaTasks.filter((t) => isOpenStatus(t.status) && !(hidePausedTasks && t.area_paused));
  if (openCrossTasks.length > 0) {
    lines.push('');
    lines.push('In other Areas');
    for (const t of openCrossTasks) {
      lines.push(formatNestedTaskLine(t, area.slug, '  ', { project: t.project, projectArea: t.project_area }));
    }
  }

  // 4. What needs a person, one section for each.
  const entries: Array<{ urgent: boolean; needs: string[]; line: string }> = [];
  const seen = new Set<string>();
  const addNeed = (t: WorkTaskItem, scope: string): void => {
    if (!isOpenStatus(t.status) || !t.needs || (hidePausedTasks && t.area_paused) || seen.has(t.slug)) return;
    seen.add(t.slug);
    const howLong = t.how_long ? `  (${t.how_long})` : '';
    const urgentPrefix = t.urgent ? 'URGENT  ' : '';
    entries.push({
      urgent: t.urgent === true,
      needs: t.needs,
      line: `  ${t.slug}  [${formatTaskStatusTag(t)}]  ${scope}${urgentPrefix}${t.name}${howLong}`,
    });
  };
  for (const p of area.projects) for (const t of p.tasks) addNeed(t, `${p.slug}  `);
  for (const t of area.tasks) addNeed(t, '');
  for (const t of otherAreaTasks) addNeed(t, `${t.project}  `);
  for (const q of area.questions) {
    const meta: string[] = [];
    if (q.how_long) meta.push(q.how_long);
    if (q.blocks && q.blocks.length > 0) meta.push(`blocks: ${q.blocks.join(', ')}`);
    const metaText = meta.length > 0 ? `  (${meta.join('; ')})` : '';
    const urgentPrefix = q.urgent ? 'URGENT  ' : '';
    entries.push({ urgent: q.urgent === true, needs: [q.person], line: `  ${q.slug}  [question]  ${urgentPrefix}${q.name}${metaText}` });
  }
  entries.sort(urgentFirst);
  const needsLines = needsSections(entries, names, (e) => e.line);
  if (needsLines.length > 0) lines.push('', ...needsLines);

  // 5. The proposed decisions, the old ones first, and what binds, newest first.
  if (area.proposed_decisions.length > 0) {
    lines.push('', 'Needs a yes');
    for (const p of area.proposed_decisions) lines.push(formatProposalLine(p, area.slug));
  }
  if (area.decisions.length > 0) {
    lines.push('');
    lines.push('Decisions');
    for (const d of area.decisions) {
      const scope = d.about !== area.slug ? `  (${d.about})` : '';
      lines.push(`  ${d.slug}  ${d.date}  ${d.name}${scope}`);
    }
  }

  // 6. Proofs.
  const proofLines: string[] = [];
  for (const p of area.projects) {
    for (const t of p.tasks) {
      if (t.produced && t.produced.length > 0) {
        proofLines.push(`  ${t.slug}  proof: ${t.produced.join(', ')}`);
      }
    }
  }
  for (const t of area.tasks) {
    if (t.produced && t.produced.length > 0) {
      proofLines.push(`  ${t.slug}  proof: ${t.produced.join(', ')}`);
    }
  }
  if (proofLines.length > 0) {
    lines.push('');
    lines.push('Proofs');
    lines.push(...proofLines);
  }
  if (ideaCount > 0) {
    const shortArea = area.slug.replace(/^area-/, '');
    lines.push('');
    lines.push(`Ideas: ${ideaCount} (awork ideas --area ${shortArea})`);
  }

  return lines.join('\n');
}

// ── Public commands ──────────────────────────────────────────────────────────

function formatPausedAreaOverviewLine(area: WorkAreaItem, otherAreaTasks: readonly CrossAreaTaskItem[]): string {
  const sinceTag = area.paused_since ? `paused since ${area.paused_since}` : 'paused';
  const projCount = area.projects.length;
  const openTaskSlugs = new Set<string>();
  for (const p of area.projects) {
    for (const t of p.tasks) {
      if (isOpenStatus(t.status)) openTaskSlugs.add(t.slug);
    }
  }
  for (const t of area.tasks) {
    if (isOpenStatus(t.status)) openTaskSlugs.add(t.slug);
  }
  for (const t of otherAreaTasks) {
    if (isOpenStatus(t.status)) openTaskSlugs.add(t.slug);
  }
  const openTaskCount = openTaskSlugs.size;
  const projLabel = projCount === 1 ? '1 Project' : `${projCount} Projects`;
  const taskLabel = openTaskCount === 1 ? '1 open Task' : `${openTaskCount} open Tasks`;
  return `${area.name} (${area.slug})  [${sinceTag}]  ${projLabel}, ${taskLabel}`;
}

export async function cmdWorkAll(client: WorkClient, now: Date): Promise<CommandOutput> {
  const g = await loadWorkGraph(client, dayOf(now));
  if (g.areas.length === 0) {
    throw new WorkError('awork: no product areas in the base yet.');
  }

  const areas = g.areas.map((a) => buildAreaItem(g, a));
  const json: WorkAllJson = {
    generated_at: generatedAtIso(now),
    areas,
  };

  const blocks = areas.map((area) => {
    const crossTasks = buildCrossAreaTasks(g, area.slug);
    if (area.status === 'paused') {
      return formatPausedAreaOverviewLine(area, crossTasks);
    }
    return formatAreaText(area, crossTasks, g.personNames, g.ideaCountByArea.get(area.slug) ?? 0);
  });
  if (g.truncatedQueries.length > 0) {
    json.truncated = g.truncatedQueries;
    blocks.push(`Warning: truncated at query limit (${g.truncatedQueries.join(', ')}); some rows may be omitted.`);
  }
  return {
    text: blocks.join('\n\n'),
    json,
    exitCode: EXIT_OK,
    logTarget: 'work:all',
  };
}

export async function cmdWorkArea(client: WorkClient, areaInput: string, now: Date): Promise<CommandOutput> {
  const g = await loadWorkGraph(client, dayOf(now));
  const targetSlug = normalizeAreaInput(areaInput);
  const rawArea = g.areaBySlug.get(targetSlug);
  if (!rawArea) {
    // Check if the requested Area exists and is archived: archived Areas keep their row.
    const directRows = await client.storedRows<RawAreaRow>('work_area', { slug: targetSlug });
    const direct = directRows[0];
    if (direct && direct.status === 'archived') {
      const movedInto = extractAreaMovedInto(direct.body);
      const archivedArea: WorkAreaItem = {
        slug: direct.slug,
        name: direct.name,
        status: 'archived',
        projects: [],
        tasks: [],
        decisions: [],
        proposed_decisions: [],
        questions: [],
      };
      if (movedInto) archivedArea.moved_into = movedInto;
      const text = movedInto
        ? `${direct.name} (${direct.slug}) is archived; moved into ${movedInto}.`
        : `${direct.name} (${direct.slug}) is archived.`;
      return {
        text,
        json: {
          generated_at: generatedAtIso(now),
          area: archivedArea,
        } satisfies WorkAreaJson,
        exitCode: EXIT_OK,
        logTarget: `work:${direct.slug}`,
      };
    }

    if (g.areas.length === 0) {
      throw new WorkError('awork: no product areas in the base yet.');
    }
    const available = g.areas.map((a) => a.slug.replace(/^area-/, '')).join(', ');
    throw new WorkError(`awork: unknown area "${areaInput}". Areas: ${available}`);
  }

  const area = buildAreaItem(g, rawArea);
  const otherAreaTasks = buildCrossAreaTasks(g, area.slug);
  const json: WorkAreaJson = {
    generated_at: generatedAtIso(now),
    area,
  };
  if (otherAreaTasks.length > 0) json.other_area_tasks = otherAreaTasks;
  let text = formatAreaText(area, otherAreaTasks, g.personNames, g.ideaCountByArea.get(area.slug) ?? 0);
  if (area.status === 'paused') {
    const banner = area.paused_since
      ? `PAUSED since ${area.paused_since}`
      : 'PAUSED';
    text = `${banner}\n${text}`;
  }
  if (g.truncatedQueries.length > 0) {
    json.truncated = g.truncatedQueries;
    text += `\n\nWarning: truncated at query limit (${g.truncatedQueries.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: 'Area',
  };
}

/**
 * The time of a full read, for a reader that orders its updates: taken just before the first
 * query, on this machine's clock (never `AWORK_NOW`).
 */
function readAtNow(): string {
  return new Date().toISOString();
}

const HOSTED_LINE = '  hosted service: only its holder hands it over';

export async function cmdWorkShow(client: WorkClient, slugInput: string): Promise<CommandOutput> {
  const slug = slugInput.trim();
  const readAt = readAtNow();
  const g = await loadWorkGraph(client);

  // 1. Project (in a product Area, or any standalone/non-product Project)
  const rawProjFromGraph = g.projectsBySlug.get(slug);
  const directProjRows = rawProjFromGraph
    ? []
    : await client.storedRows<Record<string, unknown>>('project', { slug });

  if (rawProjFromGraph || directProjRows.length > 0) {
    const rawProj: RawProjectRow = rawProjFromGraph ?? {
      area: '',
      ...(directProjRows[0] as unknown as Omit<RawProjectRow, 'area'>),
    };
    const projItem = buildProjectItem(g, rawProj);
    const decisions = g.decisionsByProject.get(slug) ?? [];

    const pausedArea = rawProj.area ? pausedAreaForProject(g, rawProj.slug) : null;

    const urgentPrefix = projItem.urgent ? 'URGENT  ' : '';
    const lines: string[] = [`${projItem.slug}  Project  ${urgentPrefix}${projItem.name}`];
    if (rawProj.area) lines.push(`  area: ${rawProj.area}`);
    if (pausedArea) {
      lines.push(pausedArea.since ? `  Area paused since ${pausedArea.since}` : '  Area paused');
    }
    lines.push(`  state: ${projItem.state} (status: ${rawProj.status})`);
    if (projItem.urgent) {
      lines.push('  urgent: true');
      if (projItem.urgent_on) lines.push(`  urgent_on: ${projItem.urgent_on}`);
      if (projItem.urgent_words) lines.push(`  urgent_words: ${projItem.urgent_words}`);
      if (projItem.urgent_via) lines.push(`  urgent_via: ${projItem.urgent_via}`);
    }
    if (projItem.holder) lines.push(`  held by: ${projItem.holder}`);
    if (projItem.hosted) lines.push(HOSTED_LINE);
    if (projItem.outcome) lines.push(`  outcome: ${inOneLine(projItem.outcome)}`);
    const brief = nonEmpty(rawProj.brief);
    if (brief) lines.push(`  brief: ${inOneLine(brief)}`);
    const body = nonEmpty(rawProj.body);
    if (body) {
      lines.push('  body:');
      for (const sub of body.split('\n')) lines.push(`    ${sub}`);
    }
    if (projItem.waits_for && projItem.waits_for.length > 0) {
      lines.push('');
      lines.push('Waits for');
      for (const w of projItem.waits_for) {
        const why = w.reason ? ` — ${w.reason}` : '';
        lines.push(`  ${w.slug}  [${w.state}]  ${w.name}${why}`);
      }
    }
    if (
      (projItem.unlocks && projItem.unlocks.length > 0) ||
      (projItem.unlocks_tasks && projItem.unlocks_tasks.length > 0)
    ) {
      lines.push('');
      lines.push('Unlocks');
      for (const u of projItem.unlocks ?? []) {
        const why = u.reason ? ` — ${u.reason}` : '';
        lines.push(`  ${u.slug}  ${u.name}${why}`);
      }
      for (const ut of projItem.unlocks_tasks ?? []) {
        const why = ut.reason ? ` — ${ut.reason}` : '';
        lines.push(`  ${ut.slug}  [${ut.status}]  ${ut.name}${why}`);
      }
    }
    if (projItem.tasks.length > 0) {
      lines.push('');
      lines.push('Tasks');
      for (const t of projItem.tasks) {
        const parts = [`  ${t.slug}`, `[${formatTaskStatusTag(t)}]`];
        parts.push(...hostedTag(t), ...personTags(t));
        if (t.area && rawProj.area && t.area !== rawProj.area) parts.push(`[${t.area}]`);
        if (t.urgent) parts.push('URGENT');
        parts.push(t.name);
        if (t.completed_on) parts.push(`(done ${t.completed_on})`);
        if (t.produced && t.produced.length > 0) parts.push(`proof: ${t.produced.join(', ')}`);
        lines.push(parts.join('  '));
      }
    }
    if (decisions.length > 0) {
      lines.push('');
      lines.push('Decisions');
      for (const d of decisions) {
        lines.push(`  ${d.slug}  ${d.date}  ${d.name}`);
      }
    }
    const projIdeaCount = g.ideaCountByProject.get(rawProj.slug) ?? 0;
    if (projIdeaCount > 0) {
      lines.push('');
      lines.push(`Ideas: ${projIdeaCount} (awork ideas --project ${rawProj.slug})`);
    }

    const json: Record<string, unknown> = {
      kind: 'Project',
      status: rawProj.status,
      ...projItem,
    };
    if (rawProj.area) json.area = rawProj.area;
    if (pausedArea) {
      json.area_paused = true;
      if (pausedArea.since) json.area_paused_since = pausedArea.since;
    }
    if (brief) json.brief = brief;
    if (body) json.body = body;
    if (decisions.length > 0) json.decisions = decisions;
    json.read_at = readAt;

    return { text: lines.join('\n'), json, exitCode: EXIT_OK, logTarget: 'Project' };
  }

  // 2. Task (in a project, or a question, or any standalone task)
  const rawTaskFromGraph = g.tasksBySlug.get(slug);
  const directTaskRows = rawTaskFromGraph
    ? []
    : await client.storedRows<Record<string, unknown>>('task', { slug });

  if (rawTaskFromGraph || directTaskRows.length > 0) {
    const t = rawTaskFromGraph ?? (directTaskRows[0] as unknown as RawTaskRow);
    const projectSlug = rawTaskFromGraph?.project;
    const pausedArea = pausedAreaForTask(g, slug);
    const projectState = pausedArea
      ? 'paused'
      : projectSlug
        ? (g.projectStateBySlug.get(projectSlug) ?? 'ready')
        : 'ready';
    const taskItem = buildTaskItem(g, { ...t, project: projectSlug ?? '' }, projectState);
    const deps = g.taskDepsByTask.get(slug) ?? [];
    const projDeps = g.taskProjectDepsByTask.get(slug) ?? [];
    const unlocks = g.taskUnlocksByTask.get(slug) ?? [];
    const personsOf = async (query: string): Promise<string[]> =>
      (await client.storedRows<{ person: string }>(query, { task: slug })).map((r) => r.person);
    const [holder, addedBy, addedByAgents, assigned, waitsOn, proposedBy, yes, about, remarks, ownDecisions, fromNotes] = await Promise.all([
      personsOf('work_task_holder'),
      personsOf('work_task_raised_by_person'),
      client.storedRows<{ agent: string }>('work_task_raised_by', { task: slug }),
      personsOf('work_task_assigned_person'),
      personsOf('work_task_waiting_persons'),
      personsOf('work_task_next_proposed'),
      personsOf('work_task_yeses'),
      slug.startsWith('task-proposal-') ? findAbout(client, slug) : null,
      client.storedRows<{ slug: string; line: string; person: string; at: string }>('work_task_remarks', { task: slug }),
      client.storedRows<WorkDecisionItem>('work_task_decisions', { task: slug }),
      client.storedRows<{ note: string; note_name: string; source_locator?: string }>('work_task_from_notes', { task: slug }),
    ]);
    const decisions = [...ownDecisions, ...(projectSlug ? (g.decisionsByProject.get(projectSlug) ?? []) : [])];
    const notes = remarks.map((r) => ({ ...r, at: nonEmpty(normalizeIso(r.at)) ?? r.at }));
    const blocks = g.questionBlocksBySlug.get(slug);

    const urgentPrefix = taskItem.urgent ? 'URGENT  ' : '';
    const lines: string[] = [`${taskItem.slug}  Task  ${urgentPrefix}${taskItem.name}`];
    const isProposal = slug.startsWith('task-proposal-');
    const proposalDate = isProposal ? dateFromProposalSlug(slug) : undefined;
    if (isProposal) {
      if (proposalDate) lines.push(`  date: ${proposalDate}`);
      if (isOpenStatus(t.status)) {
        lines.push(`  proposed: it binds nobody before the yes ${t.part === 'hosted' ? 'of the person who holds the hosted service' : 'of a second person'}`);
      }
      if (t.part) lines.push(`  part: ${t.part}${t.standing ? ', standing' : ''}`);
      if (about) lines.push(`  about: ${about.slug}`);
      if (about && t.move_to) lines.push(`  ${movesLine(about.slug, t.move_to)}`);
      if (t.replaces) lines.push(`  ${replacesLine(t.replaces)}`);
      lines.push(`  yes: ${yes.join(', ')}`);
    }
    lines.push(`  status: ${taskItem.can_start ? 'can start (next)' : taskItem.status}`);
    lines.push(`  held by: ${holder.join(', ')}`);
    if (taskItem.hosted) lines.push(HOSTED_LINE);
    const addedByText = [...addedBy, ...(addedByAgents.length > 0 ? [`through ${addedByAgents.map((a) => a.agent).join(', ')}`] : [])];
    if (addedByText.length > 0) lines.push(`  added by: ${addedByText.join(' ')}`);
    const startedBy = nonEmpty(t.started_by);
    if (startedBy) lines.push(`  started by: ${startedBy}`);
    if (proposedBy.length > 0) lines.push(`  proposed for next by: ${proposedBy.join(', ')}`);
    if (taskItem.doer) lines.push(`  doer: ${assigned[0] ?? taskItem.doer}`);
    if (waitsOn.length > 0) lines.push(`  waits on: ${waitsOn.join(', ')}`);
    const kindVal = nonEmpty(t.kind);
    if (kindVal) lines.push(`  kind: ${kindVal}`);
    if (taskItem.due) lines.push(`  due: ${taskItem.due}`);
    if (taskItem.original_due && taskItem.original_due !== taskItem.due) {
      lines.push(`  original_due: ${taskItem.original_due}`);
    }
    if (taskItem.remind_at) lines.push(`  remind_at: ${taskItem.remind_at}`);
    if (taskItem.urgent) {
      lines.push('  urgent: true');
      if (taskItem.urgent_on) lines.push(`  urgent_on: ${taskItem.urgent_on}`);
      if (taskItem.urgent_words) lines.push(`  urgent_words: ${taskItem.urgent_words}`);
      if (taskItem.urgent_via) lines.push(`  urgent_via: ${taskItem.urgent_via}`);
    }
    if (projectSlug) lines.push(`  project: ${projectSlug}`);
    if (taskItem.area) lines.push(`  area: ${taskItem.area}`);
    if (pausedArea) {
      lines.push(pausedArea.since ? `  Area paused since ${pausedArea.since}` : '  Area paused');
    }
    if (taskItem.how_long) lines.push(`  how_long: ${taskItem.how_long}`);
    if (taskItem.waiting_on) lines.push(`  waiting_on: ${taskItem.waiting_on}`);
    if (taskItem.completed_on) lines.push(`  completed_on: ${taskItem.completed_on}`);
    if (blocks && blocks.length > 0) lines.push(`  blocks: ${blocks.join(', ')}`);
    const body = nonEmptyRaw(t.body);
    const mark = textMark(t.body);
    lines.push(`  mark: ${mark}`);
    if (body) {
      lines.push('  body:');
      const bodyLines = body.replace(/\r?\n$/, '').split(/\r?\n/);
      for (const sub of bodyLines) lines.push(`    ${sub}`);
    }
    if (notes.length > 0) {
      lines.push('', 'Notes');
      for (const n of notes) lines.push(`  ${n.at.slice(0, 16).replace('T', ' ')}  ${n.person}: ${n.line}`);
    }
    if (deps.length > 0 || projDeps.length > 0) {
      lines.push('');
      lines.push('Waits for');
      for (const d of deps) {
        const why = nonEmpty(d.reason) ? ` — ${d.reason}` : '';
        const pausedTag = pausedAreaForTask(g, d.blocker) ? ' (Area paused)' : '';
        lines.push(`  ${d.blocker}  [${d.blocker_status}]  ${d.blocker_name}${why}${pausedTag}`);
      }
      for (const pd of projDeps) {
        const why = nonEmpty(pd.reason) ? ` — ${pd.reason}` : '';
        const pausedTag = pausedAreaForProject(g, pd.blocker) ? ' (Area paused)' : '';
        lines.push(`  ${pd.blocker}  [${pd.blocker_status}]  ${pd.blocker_name}${why}${pausedTag}`);
      }
    }
    if (unlocks.length > 0) {
      lines.push('');
      lines.push('Unlocks');
      for (const u of unlocks) {
        const why = nonEmpty(u.reason) ? ` — ${u.reason}` : '';
        lines.push(`  ${u.task}  [${u.task_status}]  ${u.task_name}${why}`);
      }
    }
    if (decisions.length > 0) {
      lines.push('');
      lines.push('Decisions');
      for (const d of decisions) {
        lines.push(`  ${d.slug}  ${d.date}  ${d.name}`);
      }
    }
    if (taskItem.produced && taskItem.produced.length > 0) {
      lines.push('');
      lines.push('Proof');
      for (const p of taskItem.produced) lines.push(`  ${p}`);
    }
    if (fromNotes.length > 0) {
      lines.push('', 'From');
      for (const n of fromNotes) lines.push(`  ${n.note}  ${n.note_name}${n.source_locator ? `  @${n.source_locator}` : ''}`);
    }

    const json: Record<string, unknown> = {
      kind: 'Task',
      ...taskItem,
    };
    if (holder[0]) json.holder = holder[0];
    if (addedBy[0]) json.added_by = addedBy[0];
    if (addedByAgents.length > 0) json.added_by_agent = addedByAgents[0]!.agent;
    if (startedBy) json.started_by = startedBy;
    if (assigned[0]) json.assigned_to = assigned[0];
    if (waitsOn.length > 0) json.waits_on = waitsOn;
    if (proposedBy.length > 0) json.next_proposed_by = proposedBy;
    if (fromNotes.length > 0) json.from = fromNotes;
    if (notes.length > 0) json.notes = notes;
    if (isProposal) {
      json.proposed = isOpenStatus(t.status);
      if (t.part) json.part = t.part;
      if (t.standing) json.standing = true;
      if (about) json.about = about.slug;
      if (t.move_to) json.move_to = t.move_to;
      if (t.replaces) json.replaces = t.replaces;
      json.yes = yes;
      if (proposalDate) json.date = proposalDate;
    }
    if (projectSlug) json.project = projectSlug;
    if (pausedArea) {
      json.area_paused = true;
      if (pausedArea.since) json.area_paused_since = pausedArea.since;
    }
    if (kindVal) json.task_kind = kindVal;
    json.mark = mark;
    if (body) json.body = body;
    if (blocks && blocks.length > 0) json.blocks = blocks;
    if (unlocks.length > 0) {
      json.unlocks = unlocks.map((u) => {
        const entry: Record<string, unknown> = { slug: u.task, name: u.task_name, status: u.task_status };
        const reason = nonEmpty(u.reason);
        if (reason) entry.reason = reason;
        return entry;
      });
    }
    if (decisions.length > 0) json.decisions = decisions;
    json.read_at = readAt;

    return { text: lines.join('\n'), json, exitCode: EXIT_OK, logTarget: 'Task' };
  }

  // 3. Note (decision, idea or remark)
  const noteRows = await client.storedRows<Record<string, unknown>>('note', { slug });
  if (noteRows.length > 0) {
    const n = noteRows[0]!;
    const [aboutAreas, aboutProjects, aboutTasks, replaces, replacedBy, yes, authorsPerson, authorsAgent] =
      await Promise.all([
        client.storedRows<{ slug: string; name: string }>('work_note_about_area', { note: slug }),
        client.storedRows<{ slug: string; name: string }>('work_note_about_project', { note: slug }),
        client.storedRows<{ slug: string; name: string }>('work_note_about_task', { note: slug }),
        client.storedRows<{ slug: string; name: string; date?: string; archived?: boolean }>('work_note_replaces', {
          note: slug,
        }),
        client.storedRows<{ slug: string; name: string; date?: string; archived?: boolean }>('work_note_replaced_by', {
          note: slug,
        }),
        client.storedRows<{ person: string; person_name: string }>('work_note_yeses', { note: slug }),
        client.storedRows<{ person: string; person_name: string }>('work_note_authors_person', { note: slug }),
        client.storedRows<{ agent: string; agent_name: string }>('work_note_authors_agent', { note: slug }),
      ]);

    const name = nonEmpty(n.name) ?? slug;
    const date = nonEmpty(normalizeIso(n.date));
    const kindVal = nonEmpty(n.kind);
    const body = nonEmpty(n.body);
    const archived = n.archived === true;
    const byLabels = [
      ...authorsPerson.map((p) => p.person_name || p.person),
      ...authorsAgent.map((a) => a.agent_name || a.agent),
    ];

    const snaps = await noteSnaps(client, slug);
    const lines: string[] = [`${slug}  Note  ${name}`];
    if (kindVal) lines.push(`  kind: ${kindVal}`);
    if (date) lines.push(`  date: ${date}`);
    const part = nonEmpty(n.part);
    const standing = n.standing === true;
    if (part) lines.push(`  part: ${part}${standing ? ', standing' : ''}`);
    if (yes.length > 0) lines.push(`  yes: ${yes.map((p) => `${p.person_name} (${p.person})`).join(', ')}`);
    if (byLabels.length > 0) lines.push(`  by: ${byLabels.join(', ')}`);
    if (archived) lines.push('  archived: true');
    const aboutSlugs = [...aboutAreas, ...aboutProjects, ...aboutTasks].map((thing) => thing.slug);
    if (aboutSlugs.length > 0) lines.push(`  about: ${aboutSlugs.join(', ')}`);
    const moveTo = nonEmpty(n.move_to);
    if (moveTo) lines.push(`  ${movesLine(aboutSlugs.join(', '), moveTo)}`);
    if (body) {
      lines.push('  body:');
      for (const sub of body.split('\n')) lines.push(`    ${sub}`);
    }
    if (snaps.length > 0) lines.push('', 'Stands on', ...snaps.flatMap(snapLines));
    if (replaces.length > 0) {
      lines.push('');
      lines.push('Replaces');
      for (const r of replaces) lines.push(`  ${r.slug}  ${r.date ?? ''}  ${r.name}`.replace(/\s{3,}/g, '  '));
    }
    if (replacedBy.length > 0) {
      lines.push('');
      lines.push('Replaced by');
      for (const r of replacedBy) lines.push(`  ${r.slug}  ${r.date ?? ''}  ${r.name}`.replace(/\s{3,}/g, '  '));
    }
    const json: Record<string, unknown> = { kind: 'Note', slug, name };
    if (snaps.length > 0) json.snaps = snaps;
    if (kindVal) json.note_kind = kindVal;
    if (date) json.date = date;
    if (part) json.part = part;
    if (standing) json.standing = true;
    if (yes.length > 0) json.yes = yes.map((p) => p.person);
    const byAuthors: WorkIdeaAuthor[] = [
      ...authorsPerson.map((p) => ({ kind: 'person' as const, slug: p.person, name: p.person_name || p.person })),
      ...authorsAgent.map((a) => ({ kind: 'agent' as const, slug: a.agent, name: a.agent_name || a.agent })),
    ];
    if (byAuthors.length > 0) json.by = byAuthors;
    if (archived) json.archived = true;
    if (aboutSlugs.length > 0) json.about = aboutSlugs;
    if (moveTo) json.move_to = moveTo;
    if (body) json.body = body;
    if (replaces.length > 0) json.replaces = replaces;
    if (replacedBy.length > 0) json.replaced_by = replacedBy;
    json.read_at = readAt;

    return { text: lines.join('\n'), json, exitCode: EXIT_OK, logTarget: 'Note' };
  }

  throw new WorkError(`awork: not found: ${slug}`);
}

// ── awork --urgent [--json] ───────────────────────────────────────────────

const URGENT_QUERY_LIMITS: ReadonlyArray<readonly [string, number]> = [
  ['work_urgent_projects', 500],
  ['work_urgent_project_areas', 500],
  ['work_urgent_tasks', 500],
  ['work_urgent_task_areas', 500],
  ['work_urgent_task_projects', 500],
  ['work_urgent_task_project_areas', 500],
];

interface RawUrgentProjectRow {
  slug: string;
  name: string;
  status: string;
  outcome?: string;
  urgent?: boolean;
  urgent_on?: unknown;
  urgent_words?: unknown;
  urgent_via?: unknown;
}

interface RawUrgentTaskRow {
  slug: string;
  name: string;
  status: string;
  doer?: string;
  kind?: string;
  urgent?: boolean;
  urgent_on?: unknown;
  urgent_words?: unknown;
  urgent_via?: unknown;
}

function compareUrgentItems(
  a: { urgent_on?: string; slug: string },
  b: { urgent_on?: string; slug: string },
): number {
  const da = a.urgent_on ?? '9999-99-99';
  const db = b.urgent_on ?? '9999-99-99';
  if (da !== db) return da.localeCompare(db);
  return naturalCompare(a.slug, b.slug);
}

function formatUrgentDetailLine(item: { urgent_on?: string; urgent_words?: string; urgent_via?: string }): string | null {
  const bits: string[] = [];
  if (item.urgent_on) bits.push(item.urgent_on);
  if (item.urgent_words) bits.push(`"${item.urgent_words}"`);
  if (item.urgent_via) bits.push(`(via ${item.urgent_via})`);
  return bits.length > 0 ? `    urgent: ${bits.join('  ')}` : null;
}

export async function cmdWorkUrgent(client: WorkClient, now: Date): Promise<CommandOutput> {
  await client.catalog();
  const [
    rawAreas,
    rawProjects,
    rawProjAreas,
    rawTasks,
    rawTaskAreas,
    rawTaskProjects,
    rawTaskProjAreas,
    waitingPerson,
    assignedPerson,
  ] = await Promise.all([
    client.storedRows<RawAreaRow>('work_product_areas'),
    client.storedRows<RawUrgentProjectRow>('work_urgent_projects'),
    client.storedRows<{ project: string; area: string; area_name: string }>('work_urgent_project_areas'),
    client.storedRows<RawUrgentTaskRow>('work_urgent_tasks'),
    client.storedRows<{ task: string; area: string; area_name: string }>('work_urgent_task_areas'),
    client.storedRows<{ task: string; project: string; project_name: string }>('work_urgent_task_projects'),
    client.storedRows<{ task: string; project: string; area: string; area_name: string }>('work_urgent_task_project_areas'),
    client.storedRows<RawTaskPersonRow>('work_tasks_waiting_person'),
    client.storedRows<RawTaskPersonRow>('work_tasks_assigned_person'),
  ]);

  const needsByTask = personsByTask(waitingPerson, assignedPerson);
  const pausedAreas = new Set<string>(
    rawAreas.filter((a) => a.status === 'paused').map((a) => a.slug),
  );

  const rowCounts: Record<string, number> = {
    work_urgent_projects: rawProjects.length,
    work_urgent_project_areas: rawProjAreas.length,
    work_urgent_tasks: rawTasks.length,
    work_urgent_task_areas: rawTaskAreas.length,
    work_urgent_task_projects: rawTaskProjects.length,
    work_urgent_task_project_areas: rawTaskProjAreas.length,
  };
  const truncated = URGENT_QUERY_LIMITS
    .filter(([name, limit]) => (rowCounts[name] ?? 0) >= limit)
    .map(([name]) => name);

  const projAreaMap = new Map<string, { slug: string; name: string }>();
  for (const r of rawProjAreas) {
    if (!projAreaMap.has(r.project)) {
      projAreaMap.set(r.project, { slug: r.area, name: r.area_name });
    }
  }

  const taskDirectAreaMap = new Map<string, { slug: string; name: string }>();
  const taskAllAreasMap = new Map<string, Set<string>>();
  const recordTaskArea = (taskSlug: string, areaSlug: string): void => {
    const set = taskAllAreasMap.get(taskSlug) ?? new Set<string>();
    set.add(areaSlug);
    taskAllAreasMap.set(taskSlug, set);
  };
  for (const r of rawTaskAreas) {
    if (!taskDirectAreaMap.has(r.task)) {
      taskDirectAreaMap.set(r.task, { slug: r.area, name: r.area_name });
    }
    recordTaskArea(r.task, r.area);
  }

  const taskProjectMap = new Map<string, string>();
  for (const r of rawTaskProjects) {
    if (!taskProjectMap.has(r.task)) {
      taskProjectMap.set(r.task, r.project);
    }
  }

  const taskProjAreaMap = new Map<string, { slug: string; name: string }>();
  for (const r of rawTaskProjAreas) {
    if (!taskProjAreaMap.has(r.task)) {
      taskProjAreaMap.set(r.task, { slug: r.area, name: r.area_name });
    }
    recordTaskArea(r.task, r.area);
  }

  const NO_AREA_KEY = '__no_area__';
  const groups = new Map<string, UrgentAreaGroup>();
  const ensureGroup = (area: { slug: string; name: string } | undefined): UrgentAreaGroup => {
    const key = area ? area.slug : NO_AREA_KEY;
    let group = groups.get(key);
    if (!group) {
      group = area
        ? { slug: area.slug, name: area.name, projects: [], tasks: [] }
        : { name: 'No Area', projects: [], tasks: [] };
      groups.set(key, group);
    }
    return group;
  };

  for (const p of rawProjects) {
    if (p.urgent !== true) continue;
    if (p.status === 'completed' || p.status === 'abandoned') continue;
    const projArea = projAreaMap.get(p.slug);
    if (projArea && pausedAreas.has(projArea.slug)) continue;
    const item: UrgentProjectItem = {
      slug: p.slug,
      name: p.name,
      status: p.status,
      urgent: true,
    };
    applyUrgentFields(item, p);
    const group = ensureGroup(projArea);
    if (!group.projects.some((x) => x.slug === item.slug)) {
      group.projects.push(item);
    }
  }

  for (const t of rawTasks) {
    if (t.urgent !== true) continue;
    if (!isOpenStatus(t.status)) continue;
    const item: UrgentTaskItem = {
      slug: t.slug,
      name: t.name,
      status: t.status,
      urgent: true,
    };
    const doer = nonEmpty(t.doer);
    if (doer) item.doer = doer;
    const needs = needsByTask.get(t.slug);
    if (needs) item.needs = needs;
    const project = taskProjectMap.get(t.slug);
    if (project) item.project = project;
    applyUrgentFields(item, t);
    const area = taskDirectAreaMap.get(t.slug) ?? taskProjAreaMap.get(t.slug);
    const taskAreas = taskAllAreasMap.get(t.slug);
    if (taskAreas && [...taskAreas].some((aSlug) => pausedAreas.has(aSlug))) {
      item.area_paused = true;
    }
    const group = ensureGroup(area);
    if (!group.tasks.some((x) => x.slug === item.slug)) {
      group.tasks.push(item);
    }
  }

  const sortedAreas = [...groups.values()].sort((a, b) => {
    if (!a.slug && !b.slug) return 0;
    if (!a.slug) return 1;
    if (!b.slug) return -1;
    return naturalCompare(a.slug, b.slug);
  });
  for (const g of sortedAreas) {
    g.projects.sort(compareUrgentItems);
    g.tasks.sort(compareUrgentItems);
  }

  const blocks: string[] = [];
  for (const area of sortedAreas) {
    const lines: string[] = [area.slug ? `${area.name} (${area.slug})` : area.name];
    for (const p of area.projects) {
      lines.push(`  ${p.slug}  [${p.status}]  URGENT  ${p.name}`);
      const detail = formatUrgentDetailLine(p);
      if (detail) lines.push(detail);
    }
    for (const t of area.tasks) {
      const parts: string[] = [`  ${t.slug}`, `[${t.status}]`];
      parts.push(...personTags(t));
      if (t.project) parts.push(t.project);
      parts.push('URGENT', t.name);
      if (t.area_paused) parts.push('(Area paused)');
      lines.push(parts.join('  '));
      const detail = formatUrgentDetailLine(t);
      if (detail) lines.push(detail);
    }
    blocks.push(lines.join('\n'));
  }

  const json: WorkUrgentJson = {
    generated_at: generatedAtIso(now),
    areas: sortedAreas,
  };
  let text = blocks.length > 0 ? blocks.join('\n\n') : 'no urgent work';
  if (truncated.length > 0) {
    json.truncated = truncated;
    text += `\n\nWarning: truncated at query limit (${truncated.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: 'work:urgent',
  };
}

// ── awork --active [--json] ───────────────────────────────────────────────

export async function cmdWorkActive(client: WorkClient, now: Date): Promise<CommandOutput> {
  const g = await loadWorkGraph(client);
  const activeAreas: ActiveAreaSummary[] = [];
  const blocks: string[] = [];

  for (const rawArea of g.areas) {
    if (rawArea.status === 'paused' || rawArea.status === 'archived') continue;
    const rawProjs = (g.projectsByArea.get(rawArea.slug) ?? []).filter(
      (p) => p.status !== 'paused' && p.status !== 'completed' && p.status !== 'abandoned',
    );
    const projects: ActiveProjectSummary[] = rawProjs.map((p) => {
      const state = g.projectStateBySlug.get(p.slug) ?? 'ready';
      const item: ActiveProjectSummary = {
        slug: p.slug,
        name: p.name,
        state,
        status: p.status,
      };
      const openWaits = (g.projectWaitsBySlug.get(p.slug) ?? [])
        .map((d): WorkProjectWait => {
          const bState =
            g.projectStateBySlug.get(d.blocker) ??
            (d.blocker_status === 'completed' ? 'done' : d.blocker_status === 'abandoned' ? 'abandoned' : 'ready');
          const w: WorkProjectWait = { slug: d.blocker, name: d.blocker_name, state: bState };
          const r = nonEmpty(d.reason);
          if (r) w.reason = r;
          return w;
        })
        .filter((w) => w.state !== 'done' && w.state !== 'abandoned');
      if (openWaits.length > 0) item.waits_for = openWaits;
      applyUrgentFields(item, p);
      return item;
    });

    const summary: ActiveAreaSummary = {
      slug: rawArea.slug,
      name: rawArea.name,
      projects,
    };
    const repos = nonEmptyStrings(rawArea.repos);
    if (repos) summary.repos = repos;
    activeAreas.push(summary);

    const lines: string[] = [`${rawArea.name} (${rawArea.slug})`];
    for (const p of projects) {
      const waitsSuffix =
        p.state === 'waits' && p.waits_for && p.waits_for.length > 0
          ? `: ${p.waits_for.map((w) => (w.reason ? `${w.slug} — ${w.reason}` : w.slug)).join(', ')}`
          : '';
      const urgentPrefix = p.urgent ? 'URGENT  ' : '';
      lines.push(`  ${p.slug}  [${p.state}${waitsSuffix}]  ${urgentPrefix}${p.name}`);
    }
    blocks.push(lines.join('\n'));
  }

  const json: WorkActiveJson = {
    generated_at: generatedAtIso(now),
    areas: activeAreas,
  };
  let text = blocks.length > 0 ? blocks.join('\n\n') : 'no active work';
  if (g.truncatedQueries.length > 0) {
    json.truncated = g.truncatedQueries;
    text += `\n\nWarning: truncated at query limit (${g.truncatedQueries.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: 'work:active',
  };
}

// ── awork ideas (--area <area> | --project <project>) [--json] ────────────

const IDEAS_USAGE = 'usage: awork ideas (--area <area> | --project <project>) [--json]';

function extractSaidWhere(body: string | undefined): string | undefined {
  if (!body) return undefined;
  const wheres: string[] = [];
  for (const line of body.split(/\r?\n/)) {
    const m = /^Said:\s*(.+)$/.exec(line.trim());
    const val = m?.[1]?.trim();
    if (val && !wheres.includes(val)) wheres.push(val);
  }
  return wheres.length > 0 ? wheres.join('; ') : undefined;
}

export async function cmdWorkIdeas(
  client: WorkClient,
  args: readonly string[],
  now: Date,
): Promise<CommandOutput> {
  let areaRaw: string | undefined;
  let projectRaw: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i]!;
    if (tok === '--area') {
      const val = args[i + 1]?.trim();
      if (!val || val.startsWith('-')) throw new UsageError(IDEAS_USAGE);
      if (areaRaw !== undefined) throw new UsageError('awork ideas: --area may only be given once.');
      areaRaw = val;
      i += 1;
    } else if (tok === '--project') {
      const val = args[i + 1]?.trim();
      if (!val || val.startsWith('-')) throw new UsageError(IDEAS_USAGE);
      if (projectRaw !== undefined) throw new UsageError('awork ideas: --project may only be given once.');
      projectRaw = val;
      i += 1;
    } else {
      throw new UsageError(IDEAS_USAGE);
    }
  }
  if ((areaRaw !== undefined) === (projectRaw !== undefined)) {
    throw new UsageError(IDEAS_USAGE);
  }

  const [
    areas,
    projects,
    areaIdeas,
    projectIdeas,
    byPerson,
    byAgent,
    directProjectRows,
  ] = await Promise.all([
    client.storedRows<RawAreaRow>('work_product_areas'),
    client.storedRows<RawProjectRow>('work_projects'),
    client.storedRows<{ slug: string; name: string; date: string; body?: string; area: string; area_name: string }>(
      'work_area_ideas',
    ),
    client.storedRows<{
      slug: string;
      name: string;
      date: string;
      body?: string;
      project: string;
      project_name: string;
    }>('work_project_ideas'),
    client.storedRows<{ note: string; person: string; person_name: string }>('work_note_by_person'),
    client.storedRows<{ note: string; agent: string; agent_name: string }>('work_note_by_agent'),
    projectRaw
      ? client.storedRows<Record<string, unknown>>('project', { slug: projectRaw })
      : Promise.resolve([] as Record<string, unknown>[]),
  ]);

  const truncated: string[] = [];
  if (areaIdeas.length >= 1000) truncated.push('work_area_ideas');
  if (projectIdeas.length >= 1000) truncated.push('work_project_ideas');
  if (byPerson.length >= 1000) truncated.push('work_note_by_person');
  if (byAgent.length >= 1000) truncated.push('work_note_by_agent');

  let scope: { kind: 'Area' | 'Project'; slug: string; name: string };
  const areaProjectSlugs = new Set<string>();
  const projectAreaMap = new Map<string, string>();
  for (const p of projects) projectAreaMap.set(p.slug, p.area);

  if (areaRaw !== undefined) {
    const areaSlug = normalizeAreaInput(areaRaw);
    const area = areas.find((a) => a.slug === areaSlug);
    if (!area) {
      const available = areas.map((a) => a.slug.replace(/^area-/, '')).join(', ');
      throw new WorkError(`awork ideas: unknown Area "${areaRaw}". Areas: ${available}`);
    }
    scope = { kind: 'Area', slug: area.slug, name: area.name };
    for (const p of projects) {
      if (p.area === area.slug) areaProjectSlugs.add(p.slug);
    }
  } else {
    const projSlug = projectRaw!;
    const fromWork = projects.find((p) => p.slug === projSlug);
    const fromDirect = directProjectRows[0];
    if (!fromWork && !fromDirect) {
      throw new WorkError(`awork ideas: Project not found: ${projSlug}`);
    }
    const projName = fromWork?.name ?? nonEmpty(fromDirect?.name) ?? projSlug;
    scope = { kind: 'Project', slug: projSlug, name: projName };
  }

  const authorsByNote = new Map<string, WorkIdeaAuthor[]>();
  const addAuthor = (noteSlug: string, author: WorkIdeaAuthor): void => {
    const list = authorsByNote.get(noteSlug) ?? [];
    if (!list.some((a) => a.kind === author.kind && a.slug === author.slug)) list.push(author);
    authorsByNote.set(noteSlug, list);
  };
  for (const r of byPerson) {
    addAuthor(r.note, { kind: 'person', slug: r.person, name: nonEmpty(r.person_name) ?? r.person });
  }
  for (const r of byAgent) {
    addAuthor(r.note, { kind: 'agent', slug: r.agent, name: nonEmpty(r.agent_name) ?? r.agent });
  }

  const bySlug = new Map<string, WorkIdeaItem>();
  const upsertIdea = (row: {
    slug: string;
    name: string;
    date: string;
    body?: string;
    project?: string;
    project_name?: string;
    area?: string;
  }): void => {
    const existing = bySlug.get(row.slug);
    if (existing) {
      if (!existing.project && row.project) existing.project = row.project;
      if (!existing.project_name && row.project_name) existing.project_name = row.project_name;
      if (!existing.area && row.area) existing.area = row.area;
      return;
    }
    const normDate = nonEmpty(normalizeIso(row.date)) ?? row.date;
    const item: WorkIdeaItem = {
      slug: row.slug,
      name: row.name,
      date: normDate,
    };
    const by = authorsByNote.get(row.slug);
    if (by && by.length > 0) item.by = by;
    const body = nonEmptyRaw(row.body);
    const where = extractSaidWhere(body);
    if (where) item.where = where;
    if (row.project) item.project = row.project;
    if (row.project_name) item.project_name = row.project_name;
    if (row.area) item.area = row.area;
    if (body) item.body = body;
    bySlug.set(row.slug, item);
  };

  if (scope.kind === 'Area') {
    for (const row of projectIdeas) {
      if (!areaProjectSlugs.has(row.project)) continue;
      upsertIdea({
        slug: row.slug,
        name: row.name,
        date: row.date,
        ...(row.body !== undefined ? { body: row.body } : {}),
        project: row.project,
        project_name: row.project_name,
        area: scope.slug,
      });
    }
    for (const row of areaIdeas) {
      if (row.area !== scope.slug) continue;
      upsertIdea({
        slug: row.slug,
        name: row.name,
        date: row.date,
        ...(row.body !== undefined ? { body: row.body } : {}),
        area: row.area,
      });
    }
  } else {
    const areaForProj = projectAreaMap.get(scope.slug);
    for (const row of projectIdeas) {
      if (row.project !== scope.slug) continue;
      upsertIdea({
        slug: row.slug,
        name: row.name,
        date: row.date,
        ...(row.body !== undefined ? { body: row.body } : {}),
        project: row.project,
        project_name: row.project_name,
        ...(areaForProj ? { area: areaForProj } : {}),
      });
    }
  }

  const ideas = [...bySlug.values()].sort((a, b) => {
    if (a.date !== b.date) return b.date.localeCompare(a.date);
    return naturalCompare(a.slug, b.slug);
  });

  const json: WorkIdeasJson = {
    generated_at: generatedAtIso(now),
    scope,
    ideas,
  };
  if (truncated.length > 0) json.truncated = truncated;

  let text: string;
  if (ideas.length === 0) {
    text = `no ideas for ${scope.slug}`;
  } else {
    const lines: string[] = [`Ideas for ${scope.name} (${scope.slug})`];
    for (const idea of ideas) {
      const headParts = [`  ${idea.date}`, idea.slug, idea.name];
      if (idea.project && scope.kind === 'Area') headParts.push(`(${idea.project})`);
      lines.push(headParts.join('  '));
      const meta: string[] = [];
      if (idea.by && idea.by.length > 0) meta.push(`by: ${idea.by.map((a) => a.name).join(', ')}`);
      if (idea.where) meta.push(`said: ${idea.where}`);
      if (meta.length > 0) lines.push(`    ${meta.join('  |  ')}`);
    }
    text = lines.join('\n');
  }
  if (truncated.length > 0) {
    text += `\n\nWarning: truncated at query limit (${truncated.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: `ideas:${scope.slug}`,
  };
}

// ── awork --done <YYYY-MM-DD|today|yesterday> [--json] ────────────────────

const DONE_QUERY_LIMIT = 500;

interface RawDoneTaskRow {
  slug: string;
  name: string;
  produced?: string[];
}

interface RawDoneTaskProjectAreaRow {
  task: string;
  project: string;
  project_name: string;
  area: string;
  area_name: string;
}

interface RawDoneTaskProjectRow {
  task: string;
  project: string;
  project_name: string;
}

interface RawDoneTaskAreaRow {
  task: string;
  area: string;
  area_name: string;
}

function doneTaskLine(t: WorkDoneTaskItem): string {
  const proof = t.produced && t.produced.length > 0 ? `  proof: ${t.produced.join(', ')}` : '';
  return `    ${t.slug}  ${t.name}${proof}`;
}

export async function cmdWorkDone(
  client: WorkClient,
  day: string,
): Promise<CommandOutput> {
  const [rawTasks, rawTaskProjectAreas, rawTaskProjects, rawTaskAreas] = await Promise.all([
    client.readQuery<RawDoneTaskRow>(
      `query work_done_tasks($date: Date) {
        match { $t: Task { status: "done", completed_on: $date } }
        return { $t.slug as slug, $t.name as name, $t.produced as produced }
        order { $t.slug asc }
        limit ${DONE_QUERY_LIMIT}
      }`,
      { date: day },
    ),
    client.readQuery<RawDoneTaskProjectAreaRow>(
      `query work_done_task_project_areas($date: Date) {
        match {
          $t: Task { status: "done", completed_on: $date }
          $p: Project
          $t taskForProject $p
          $a: Area
          $p projectInArea $a
        }
        return { $t.slug as task, $p.slug as project, $p.name as project_name, $a.slug as area, $a.name as area_name }
        order { $a.slug asc, $p.slug asc, $t.slug asc }
        limit ${DONE_QUERY_LIMIT}
      }`,
      { date: day },
    ),
    client.readQuery<RawDoneTaskProjectRow>(
      `query work_done_task_projects($date: Date) {
        match {
          $t: Task { status: "done", completed_on: $date }
          $p: Project
          $t taskForProject $p
        }
        return { $t.slug as task, $p.slug as project, $p.name as project_name }
        order { $p.slug asc, $t.slug asc }
        limit ${DONE_QUERY_LIMIT}
      }`,
      { date: day },
    ),
    client.readQuery<RawDoneTaskAreaRow>(
      `query work_done_task_areas($date: Date) {
        match {
          $t: Task { status: "done", completed_on: $date }
          $a: Area
          $t taskForArea $a
        }
        return { $t.slug as task, $a.slug as area, $a.name as area_name }
        order { $a.slug asc, $t.slug asc }
        limit ${DONE_QUERY_LIMIT}
      }`,
      { date: day },
    ),
  ]);

  const truncated: string[] = [];
  if (rawTasks.length >= DONE_QUERY_LIMIT) truncated.push('work_done_tasks');
  if (rawTaskProjectAreas.length >= DONE_QUERY_LIMIT) truncated.push('work_done_task_project_areas');
  if (rawTaskProjects.length >= DONE_QUERY_LIMIT) truncated.push('work_done_task_projects');
  if (rawTaskAreas.length >= DONE_QUERY_LIMIT) truncated.push('work_done_task_areas');

  const taskBySlug = new Map<string, WorkDoneTaskItem>();
  for (const r of rawTasks) {
    if (typeof r.slug !== 'string' || typeof r.name !== 'string') continue;
    if (r.slug.startsWith('task-proposal-')) continue;
    const item: WorkDoneTaskItem = { slug: r.slug, name: r.name };
    const produced = nonEmptyStrings(r.produced);
    if (produced) item.produced = produced;
    taskBySlug.set(r.slug, item);
  }

  interface MutableAreaGroup {
    slug: string;
    name: string;
    projects: Map<string, WorkDoneProjectGroup>;
    tasks: WorkDoneTaskItem[];
  }
  const areaMap = new Map<string, MutableAreaGroup>();
  const ensureArea = (slug: string, name: string): MutableAreaGroup => {
    let group = areaMap.get(slug);
    if (!group) {
      group = { slug, name, projects: new Map(), tasks: [] };
      areaMap.set(slug, group);
    }
    return group;
  };
  const addProjectTask = (
    areaSlug: string,
    areaName: string,
    projectSlug: string,
    projectName: string,
    task: WorkDoneTaskItem,
  ): void => {
    const area = ensureArea(areaSlug, areaName);
    let proj = area.projects.get(projectSlug);
    if (!proj) {
      proj = { slug: projectSlug, name: projectName, tasks: [] };
      area.projects.set(projectSlug, proj);
    }
    if (!proj.tasks.some((x) => x.slug === task.slug)) {
      proj.tasks.push(task);
    }
  };

  // 1. Tasks linked to a Project that belongs to an Area.
  const placedViaProjectArea = new Set<string>();
  for (const r of rawTaskProjectAreas) {
    const task = taskBySlug.get(r.task);
    if (!task) continue;
    placedViaProjectArea.add(r.task);
    addProjectTask(r.area, r.area_name, r.project, r.project_name, task);
  }

  // 2. Fallback for a Task linked to a Project without ProjectInArea, when Task has TaskForArea.
  const tasksWithProject = new Set<string>(rawTaskProjects.map((r) => r.task));
  const directAreasByTask = new Map<string, RawDoneTaskAreaRow[]>();
  for (const r of rawTaskAreas) {
    const list = directAreasByTask.get(r.task) ?? [];
    if (!list.some((x) => x.area === r.area)) list.push(r);
    directAreasByTask.set(r.task, list);
  }
  for (const r of rawTaskProjects) {
    if (placedViaProjectArea.has(r.task)) continue;
    const task = taskBySlug.get(r.task);
    if (!task) continue;
    for (const ar of directAreasByTask.get(r.task) ?? []) {
      addProjectTask(ar.area, ar.area_name, r.project, r.project_name, task);
    }
  }

  // 3. Tasks with no Project, linked directly to an Area via TaskForArea.
  for (const r of rawTaskAreas) {
    if (tasksWithProject.has(r.task)) continue;
    const task = taskBySlug.get(r.task);
    if (!task) continue;
    const area = ensureArea(r.area, r.area_name);
    if (!area.tasks.some((x) => x.slug === task.slug)) {
      area.tasks.push(task);
    }
  }

  const areas: WorkDoneAreaGroup[] = [...areaMap.values()]
    .sort((a, b) => naturalCompare(a.slug, b.slug))
    .map((a) => {
      const projects = [...a.projects.values()]
        .sort((x, y) => naturalCompare(x.slug, y.slug))
        .map((p) => ({
          ...p,
          tasks: [...p.tasks].sort((x, y) => naturalCompare(x.slug, y.slug)),
        }));
      const tasks = [...a.tasks].sort((x, y) => naturalCompare(x.slug, y.slug));
      return {
        slug: a.slug,
        name: a.name,
        projects,
        tasks,
      };
    });

  const json: WorkDoneJson = { day, areas };
  if (truncated.length > 0) json.truncated = truncated;

  let text: string;
  if (areas.length === 0) {
    text = `no tasks completed on ${day}`;
  } else {
    const blocks: string[] = [];
    for (const area of areas) {
      const lines: string[] = [`${area.name} (${area.slug})`];
      for (const proj of area.projects) {
        lines.push(`  ${proj.slug}  ${proj.name}`);
        for (const t of proj.tasks) lines.push(doneTaskLine(t));
      }
      if (area.tasks.length > 0) {
        lines.push('  No Project');
        for (const t of area.tasks) lines.push(doneTaskLine(t));
      }
      blocks.push(lines.join('\n'));
    }
    text = `${day}\n\n${blocks.join('\n\n')}`;
  }
  if (truncated.length > 0) {
    text += `\n\nWarning: truncated at query limit (${truncated.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: 'work:done',
  };
}

// ── Work Goals: `awork goals` and `awork for <goal>` ───────────────────

export interface WorkGoalSummary {
  slug: string;
  name: string;
  status: string;
  areas?: string[];
  said_words: string;
  said_on?: string;
  said_where?: string;
  said_via?: string;
  project_count: number;
  task_count: number;
}

export interface WorkGoalsJson {
  generated_at: string;
  area?: string;
  all?: true;
  goals: WorkGoalSummary[];
}

export interface WorkForBlocker {
  slug: string;
  name: string;
  kind: 'Task' | 'Project';
}

export interface WorkForTaskItem {
  slug: string;
  name: string;
  status: string;
  project?: string;
  project_name?: string;
  urgent?: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  needs?: string[];
  question?: string;
  blocked_by?: WorkForBlocker[];
  needed_by?: string[];
}

/** A done Task of a Goal, in `awork for <goal> --json` `done`. */
export interface WorkForDoneItem {
  slug: string;
  name: string;
  project?: string;
  project_name?: string;
}

export interface WorkForGoalMeta {
  slug: string;
  name: string;
  status: string;
  said_words?: string;
  said_on?: string;
  said_where?: string;
  said_via?: string;
}

export interface WorkForJson {
  generated_at: string;
  /** When the read started, for a reader that orders its updates (`readAtNow`). */
  read_at: string;
  goal: WorkForGoalMeta;
  can_start: WorkForTaskItem[];
  blocked: WorkForTaskItem[];
  /** Each names in `needs` the persons that it needs. */
  needs_person: WorkForTaskItem[];
  /**
   * The Goal's done Tasks: each done Task that `done_count` counts, plus the done Tasks of a
   * linked Project that is `completed`. `done_count` counts such a Project as one and not its
   * Tasks, so `done.length` can differ from `done_count`.
   */
  done: WorkForDoneItem[];
  done_count: number;
  dropped_count: number;
  truncated?: string[];
}

interface RawWorkGoalRow {
  slug: string;
  name: string;
  status: string;
  said_words?: string;
  said_on?: unknown;
  said_where?: string;
  said_via?: string;
  body?: string;
}

interface RawGoalAreaLinkRow {
  goal: string;
  area: string;
  area_name: string;
}

interface RawGoalProjectLinkRow {
  goal: string;
  project: string;
}

interface RawGoalTaskLinkRow {
  goal: string;
  task: string;
}

interface RawGoalProjectRow {
  slug: string;
  name: string;
  status: string;
}

interface RawGoalTaskRow {
  slug: string;
  name: string;
  status: string;
  doer?: string;
  urgent?: boolean;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
  waiting_on?: string;
  /** The Task's text; undefined when the read did not give it. */
  body?: string;
}

const WORK_GOALS_USAGE = 'usage: awork goals [--area <area>] [--all] [--json]';
const WORK_FOR_USAGE = 'usage: awork for <goal> [--json]';

function parseWorkGoalsArgs(args: readonly string[]): { area?: string; all: boolean } {
  let area: string | undefined;
  let all = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '--all') {
      all = true;
    } else if (arg === '--area') {
      const val = args[i + 1];
      if (!val || val.startsWith('--')) throw new UsageError(WORK_GOALS_USAGE);
      if (area !== undefined) throw new UsageError(WORK_GOALS_USAGE);
      area = val;
      i += 1;
    } else if (arg.startsWith('--area=')) {
      const val = arg.slice('--area='.length);
      if (!val || area !== undefined) throw new UsageError(WORK_GOALS_USAGE);
      area = val;
    } else {
      throw new UsageError(WORK_GOALS_USAGE);
    }
  }
  return { ...(area !== undefined ? { area } : {}), all };
}

function isoDateOnly(value: unknown): string | undefined {
  const norm = normalizeIso(value);
  if (typeof norm !== 'string') return undefined;
  const trimmed = norm.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 10) : undefined;
}

export async function cmdWorkGoals(
  client: WorkClient,
  args: readonly string[],
  now: Date,
): Promise<CommandOutput> {
  const { area: areaRaw, all } = parseWorkGoalsArgs(args);
  const filterArea = areaRaw !== undefined ? normalizeAreaInput(areaRaw) : undefined;

  const [rawGoals, rawAreas, rawProjLinks, rawTaskLinks] = await Promise.all([
    client.storedRows<RawWorkGoalRow>('work_goals'),
    client.storedRows<RawGoalAreaLinkRow>('work_goals_areas'),
    client.storedRows<RawGoalProjectLinkRow>('work_goal_project_links'),
    client.storedRows<RawGoalTaskLinkRow>('work_goal_task_links'),
  ]);

  const areasByGoal = new Map<string, string[]>();
  for (const r of rawAreas) {
    const list = areasByGoal.get(r.goal) ?? [];
    if (!list.includes(r.area)) list.push(r.area);
    areasByGoal.set(r.goal, list);
  }
  const projectsByGoal = new Map<string, Set<string>>();
  for (const r of rawProjLinks) {
    let set = projectsByGoal.get(r.goal);
    if (!set) {
      set = new Set();
      projectsByGoal.set(r.goal, set);
    }
    set.add(r.project);
  }
  const tasksByGoal = new Map<string, Set<string>>();
  for (const r of rawTaskLinks) {
    let set = tasksByGoal.get(r.goal);
    if (!set) {
      set = new Set();
      tasksByGoal.set(r.goal, set);
    }
    set.add(r.task);
  }

  const goals: WorkGoalSummary[] = [];
  for (const g of rawGoals) {
    const saidWords = typeof g.said_words === 'string' ? g.said_words.trim() : '';
    if (!saidWords) continue;
    if (!all && (g.status === 'abandoned' || g.status === 'achieved')) continue;
    const goalAreas = areasByGoal.get(g.slug) ?? [];
    if (filterArea && !goalAreas.includes(filterArea)) continue;

    const item: WorkGoalSummary = {
      slug: g.slug,
      name: g.name,
      status: g.status,
      said_words: saidWords,
      project_count: projectsByGoal.get(g.slug)?.size ?? 0,
      task_count: tasksByGoal.get(g.slug)?.size ?? 0,
    };
    if (goalAreas.length > 0) item.areas = goalAreas;
    const saidOn = isoDateOnly(g.said_on);
    if (saidOn) item.said_on = saidOn;
    if (typeof g.said_where === 'string' && g.said_where.trim()) item.said_where = g.said_where.trim();
    if (typeof g.said_via === 'string' && g.said_via.trim()) item.said_via = g.said_via.trim();
    goals.push(item);
  }

  const json: WorkGoalsJson = {
    generated_at: now.toISOString(),
    ...(filterArea ? { area: filterArea } : {}),
    ...(all ? { all: true as const } : {}),
    goals,
  };

  let text: string;
  if (goals.length === 0) {
    text = 'No goals.';
  } else {
    const blocks = goals.map((g) => {
      const statusSuffix = all ? `  [${g.status}]` : '';
      const pLabel = `${g.project_count} ${g.project_count === 1 ? 'project' : 'projects'}`;
      const tLabel = `${g.task_count} ${g.task_count === 1 ? 'task' : 'tasks'}`;
      return [
        `${g.slug}  ${g.name}${statusSuffix}`,
        `  ${g.said_on ? `${g.said_on}: ` : ''}"${g.said_words}"  (${pLabel}, ${tLabel})`,
      ].join('\n');
    });
    text = blocks.join('\n\n');
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: filterArea ? `work:goals:${filterArea}` : 'work:goals',
  };
}

function sortWorkForTasks<T extends { slug: string; urgent?: true; project?: string; project_name?: string }>(
  items: T[],
): T[] {
  return [...items].sort((a, b) => {
    const ua = a.urgent ? 0 : 1;
    const ub = b.urgent ? 0 : 1;
    if (ua !== ub) return ua - ub;
    const pa = a.project_name ?? '\uffff';
    const pb = b.project_name ?? '\uffff';
    if (pa !== pb) return naturalCompare(pa, pb);
    const psa = a.project ?? '\uffff';
    const psb = b.project ?? '\uffff';
    if (psa !== psb) return naturalCompare(psa, psb);
    return naturalCompare(a.slug, b.slug);
  });
}

function formatWorkForTaskLine(t: WorkForTaskItem, group: 'can_start' | 'blocked' | 'needs_person'): string {
  const parts: string[] = [t.slug];
  if (t.urgent) parts.push('URGENT');
  if (group === 'can_start' && t.status === 'in_progress') parts.push('[doing]');
  parts.push(t.name);

  if (group === 'can_start') {
    if (t.project_name) parts.push(`(what it is for: ${t.project_name})`);
  } else if (group === 'blocked') {
    if (t.blocked_by && t.blocked_by.length > 0) {
      const list = t.blocked_by.map((b) => `${b.slug} ${b.name}`).join(', ');
      parts.push(`(blocked by ${list})`);
    }
  } else if (group === 'needs_person') {
    if (t.question) parts.push(`(${t.question})`);
  }

  if (t.needed_by && t.needed_by.length > 0) {
    parts.push(`(needed by ${t.needed_by.join(', ')})`);
  }
  return `  ${parts.join('  ')}`;
}

/** `forJson`: the caller prints only the JSON, which has no "Gaps", so the reads for them are not made. */
export async function cmdWorkFor(
  client: WorkClient,
  args: readonly string[],
  now: Date,
  forJson = false,
): Promise<CommandOutput> {
  if (args.length !== 1 || args[0]!.startsWith('-')) {
    throw new UsageError(WORK_FOR_USAGE);
  }
  const goalSlug = args[0]!.trim();
  if (!goalSlug) throw new UsageError(WORK_FOR_USAGE);

  const readAt = readAtNow();
  const [goalRows, directProjects, directTasks] = await Promise.all([
    client.storedRows<RawWorkGoalRow>('goal', { slug: goalSlug }),
    client.storedRows<RawGoalProjectRow>('goal_projects', { goal: goalSlug }),
    client.storedRows<RawGoalTaskRow>('work_goal_tasks', { goal: goalSlug }),
  ]);

  if (goalRows.length === 0) {
    throw new WorkError(`awork for: Goal not found: ${goalSlug}`);
  }
  const g = goalRows[0]!;
  const saidOn = isoDateOnly(g.said_on);
  const goalMeta: WorkForGoalMeta = {
    slug: g.slug,
    name: g.name,
    status: g.status,
  };
  if (typeof g.said_words === 'string' && g.said_words.trim()) goalMeta.said_words = g.said_words.trim();
  if (saidOn) goalMeta.said_on = saidOn;
  if (typeof g.said_where === 'string' && g.said_where.trim()) goalMeta.said_where = g.said_where.trim();
  if (typeof g.said_via === 'string' && g.said_via.trim()) goalMeta.said_via = g.said_via.trim();

  const headerLines = [`${goalMeta.slug}  ${goalMeta.name}`];
  if (goalMeta.said_words) {
    const meta = [goalMeta.said_on, goalMeta.said_where].filter(Boolean).join(', ');
    headerLines.push(`  ${meta ? `${meta}: ` : ''}"${goalMeta.said_words}"`);
  }

  if (directProjects.length === 0 && directTasks.length === 0) {
    const json: WorkForJson = {
      generated_at: now.toISOString(),
      read_at: readAt,
      goal: goalMeta,
      can_start: [],
      blocked: [],
      needs_person: [],
      done: [],
      done_count: 0,
      dropped_count: 0,
    };
    return {
      text: `${headerLines.join('\n')}\n\nNothing is linked to this goal.`,
      json,
      exitCode: EXIT_OK,
      logTarget: `work:for:${goalSlug}`,
    };
  }

  const [allProjectTasks, allProjectDeps, allTaskDeps, allTaskProjDeps, waitingPerson, assignedPerson, areaTasks, areaProjects] =
    await Promise.all([
      client.storedRows<RawTaskRow>('work_project_tasks'),
      client.storedRows<RawProjectDepRow>('work_project_deps'),
      client.storedRows<RawTaskDepRow>('work_task_deps'),
      client.storedRows<RawTaskProjectDepRow>('work_task_project_deps'),
      client.storedRows<RawTaskPersonRow>('work_tasks_waiting_person'),
      client.storedRows<RawTaskPersonRow>('work_tasks_assigned_person'),
      // For "Gaps": the texts of the Tasks with no Project, and the state of each thing that a text names.
      forJson ? [] : client.storedRows<RawAreaTaskRow>('work_area_tasks'),
      forJson ? [] : client.storedRows<RawProjectRow>('work_projects'),
    ]);

  const queryCounts: Record<string, number> = {
    work_project_tasks: allProjectTasks.length,
    work_project_deps: allProjectDeps.length,
    work_task_deps: allTaskDeps.length,
    work_task_project_deps: allTaskProjDeps.length,
    work_tasks_waiting_person: waitingPerson.length,
    work_tasks_assigned_person: assignedPerson.length,
    work_area_tasks: areaTasks.length,
    work_projects: areaProjects.length,
  };
  const truncated = WORK_QUERY_LIMITS.filter(
    ([name, limit]) => name in queryCounts && (queryCounts[name] ?? 0) >= limit,
  ).map(([name]) => name);

  const projectInfo = new Map<string, { slug: string; name: string; status: string }>();
  for (const p of directProjects) {
    projectInfo.set(p.slug, { slug: p.slug, name: p.name, status: p.status });
  }
  for (const d of allProjectDeps) {
    if (!projectInfo.has(d.blocker)) {
      projectInfo.set(d.blocker, { slug: d.blocker, name: d.blocker_name, status: d.blocker_status });
    }
  }
  for (const d of allTaskProjDeps) {
    if (!projectInfo.has(d.blocker)) {
      projectInfo.set(d.blocker, { slug: d.blocker, name: d.blocker_name, status: d.blocker_status });
    }
  }

  for (const p of areaProjects) {
    if (!projectInfo.has(p.slug)) projectInfo.set(p.slug, { slug: p.slug, name: p.name, status: p.status });
  }

  const tasksByProject = new Map<string, RawGoalTaskRow[]>();
  const projectsByTask = new Map<string, string[]>();
  const taskBySlug = new Map<string, RawGoalTaskRow>();

  for (const r of allProjectTasks) {
    const taskRow: RawGoalTaskRow = {
      slug: r.slug,
      name: r.name,
      status: r.status,
      ...(r.doer !== undefined ? { doer: r.doer } : {}),
      ...(r.urgent !== undefined ? { urgent: r.urgent } : {}),
      ...(r.urgent_on !== undefined ? { urgent_on: r.urgent_on } : {}),
      ...(r.urgent_words !== undefined ? { urgent_words: r.urgent_words } : {}),
      ...(r.urgent_via !== undefined ? { urgent_via: r.urgent_via } : {}),
      ...(r.waiting_on !== undefined ? { waiting_on: r.waiting_on } : {}),
      body: r.body ?? '',
    };
    taskBySlug.set(r.slug, taskRow);
    const pTasks = tasksByProject.get(r.project) ?? [];
    pTasks.push(taskRow);
    tasksByProject.set(r.project, pTasks);

    const tProjs = projectsByTask.get(r.slug) ?? [];
    if (!tProjs.includes(r.project)) tProjs.push(r.project);
    projectsByTask.set(r.slug, tProjs);
  }
  for (const t of areaTasks) {
    if (!taskBySlug.has(t.slug)) taskBySlug.set(t.slug, { ...t, body: t.body ?? '' });
  }
  for (const t of directTasks) {
    if (!taskBySlug.has(t.slug)) {
      taskBySlug.set(t.slug, t);
    }
  }

  const projectDepsMap = new Map<string, RawProjectDepRow[]>();
  for (const d of allProjectDeps) {
    const list = projectDepsMap.get(d.project) ?? [];
    list.push(d);
    projectDepsMap.set(d.project, list);
  }
  const taskDepsMap = new Map<string, RawTaskDepRow[]>();
  for (const d of allTaskDeps) {
    const list = taskDepsMap.get(d.task) ?? [];
    list.push(d);
    taskDepsMap.set(d.task, list);
  }
  const taskProjDepsMap = new Map<string, RawTaskProjectDepRow[]>();
  for (const d of allTaskProjDeps) {
    const list = taskProjDepsMap.get(d.task) ?? [];
    list.push(d);
    taskProjDepsMap.set(d.task, list);
  }
  const needsByTask = personsByTask(waitingPerson, assignedPerson);

  const directProjectSlugs = new Set<string>(directProjects.map((p) => p.slug));
  const directScopeTaskSlugs = new Set<string>(directTasks.map((t) => t.slug));
  for (const p of directProjects) {
    if (p.status !== 'completed' && p.status !== 'abandoned') {
      for (const t of tasksByProject.get(p.slug) ?? []) {
        directScopeTaskSlugs.add(t.slug);
      }
    }
  }

  const visitedProjects = new Set<string>();
  const visitedTasks = new Set<string>();
  const neededByProject = new Map<string, Set<string>>();
  const neededByTask = new Map<string, Set<string>>();
  const countedDone = new Set<string>();
  const countedDropped = new Set<string>();
  // Linked Projects that are `completed`: `done_count` counts each as one; `done` lists their done Tasks.
  const completedProjects: string[] = [];

  const addNeededBy = (map: Map<string, Set<string>>, target: string, source: string) => {
    let set = map.get(target);
    if (!set) {
      set = new Set();
      map.set(target, set);
    }
    set.add(source);
  };

  const queue: Array<{ kind: 'project' | 'task'; slug: string }> = [];
  for (const p of directProjects) {
    if (!visitedProjects.has(p.slug)) {
      visitedProjects.add(p.slug);
      queue.push({ kind: 'project', slug: p.slug });
    }
  }
  for (const t of directTasks) {
    if (!visitedTasks.has(t.slug)) {
      visitedTasks.add(t.slug);
      queue.push({ kind: 'task', slug: t.slug });
    }
  }

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur.kind === 'project') {
      let proj = projectInfo.get(cur.slug);
      if (!proj) {
        const fetched = (await client.storedRows<RawGoalProjectRow>('project', { slug: cur.slug }))[0];
        if (fetched) {
          proj = { slug: fetched.slug, name: fetched.name, status: fetched.status };
          projectInfo.set(cur.slug, proj);
        }
      }
      if (!proj) continue;
      if (proj.status === 'completed') {
        countedDone.add(`project:${proj.slug}`);
        completedProjects.push(proj.slug);
        continue;
      }
      if (proj.status === 'abandoned') {
        countedDropped.add(`project:${proj.slug}`);
        continue;
      }

      const projNeededBy = neededByProject.get(proj.slug);
      for (const t of tasksByProject.get(proj.slug) ?? []) {
        if (t.status === 'done') {
          countedDone.add(`task:${t.slug}`);
          continue;
        }
        if (t.status === 'cancelled') {
          countedDropped.add(`task:${t.slug}`);
          continue;
        }
        if (!directScopeTaskSlugs.has(t.slug)) {
          if (projNeededBy && projNeededBy.size > 0) {
            for (const src of projNeededBy) addNeededBy(neededByTask, t.slug, src);
          } else {
            addNeededBy(neededByTask, t.slug, proj.slug);
          }
        }
        if (!visitedTasks.has(t.slug)) {
          visitedTasks.add(t.slug);
          queue.push({ kind: 'task', slug: t.slug });
        }
      }

      for (const dep of projectDepsMap.get(proj.slug) ?? []) {
        if (dep.blocker_status === 'completed' || dep.blocker_status === 'abandoned') continue;
        if (!directProjectSlugs.has(dep.blocker)) {
          addNeededBy(neededByProject, dep.blocker, proj.slug);
        }
        if (!visitedProjects.has(dep.blocker)) {
          visitedProjects.add(dep.blocker);
          queue.push({ kind: 'project', slug: dep.blocker });
        }
      }
    } else {
      let t = taskBySlug.get(cur.slug);
      if (!t) {
        const fetched = (await client.storedRows<RawGoalTaskRow>('task', { slug: cur.slug }))[0];
        if (fetched) {
          t = { ...fetched, body: fetched.body ?? '' };
          taskBySlug.set(cur.slug, t);
        }
      }
      if (!t) continue;
      if (t.status === 'done') {
        countedDone.add(`task:${t.slug}`);
        continue;
      }
      if (t.status === 'cancelled') {
        countedDropped.add(`task:${t.slug}`);
        continue;
      }

      for (const dep of taskDepsMap.get(t.slug) ?? []) {
        if (dep.blocker_status === 'done' || dep.blocker_status === 'cancelled') continue;
        if (!directScopeTaskSlugs.has(dep.blocker)) {
          addNeededBy(neededByTask, dep.blocker, t.slug);
        }
        if (!visitedTasks.has(dep.blocker)) {
          visitedTasks.add(dep.blocker);
          queue.push({ kind: 'task', slug: dep.blocker });
        }
      }

      for (const dep of taskProjDepsMap.get(t.slug) ?? []) {
        if (dep.blocker_status === 'completed' || dep.blocker_status === 'abandoned') continue;
        if (!directProjectSlugs.has(dep.blocker)) {
          addNeededBy(neededByProject, dep.blocker, t.slug);
        }
        if (!visitedProjects.has(dep.blocker)) {
          visitedProjects.add(dep.blocker);
          queue.push({ kind: 'project', slug: dep.blocker });
        }
      }

      for (const pSlug of projectsByTask.get(t.slug) ?? []) {
        if (visitedProjects.has(pSlug)) continue;
        for (const dep of projectDepsMap.get(pSlug) ?? []) {
          if (dep.blocker_status === 'completed' || dep.blocker_status === 'abandoned') continue;
          if (!directProjectSlugs.has(dep.blocker)) {
            addNeededBy(neededByProject, dep.blocker, t.slug);
          }
          if (!visitedProjects.has(dep.blocker)) {
            visitedProjects.add(dep.blocker);
            queue.push({ kind: 'project', slug: dep.blocker });
          }
        }
      }
    }
  }

  // The Goal's done Tasks (`done` in JSON only; the text prints the counts alone): every Task
  // that `done_count` counts, and the done Tasks of a completed linked Project, which
  // `done_count` counts as one Project. So `done.length` can be larger than `done_count`, and
  // both are right.
  const doneTaskSlugs = new Set<string>();
  for (const key of countedDone) {
    if (key.startsWith('task:')) doneTaskSlugs.add(key.slice('task:'.length));
  }
  for (const pSlug of completedProjects) {
    for (const t of tasksByProject.get(pSlug) ?? []) {
      if (t.status === 'done') doneTaskSlugs.add(t.slug);
    }
  }

  // Ensure we have names for any Project referenced by an open or done Task.
  const missingProjSlugs = new Set<string>();
  for (const tSlug of [...visitedTasks, ...doneTaskSlugs]) {
    for (const pSlug of projectsByTask.get(tSlug) ?? []) {
      if (!projectInfo.has(pSlug)) missingProjSlugs.add(pSlug);
    }
  }
  if (missingProjSlugs.size > 0) {
    await Promise.all(
      [...missingProjSlugs].map(async (pSlug) => {
        const fetched = (await client.storedRows<RawGoalProjectRow>('project', { slug: pSlug }))[0];
        if (fetched) projectInfo.set(pSlug, { slug: fetched.slug, name: fetched.name, status: fetched.status });
      }),
    );
  }

  const canStart: WorkForTaskItem[] = [];
  const blocked: WorkForTaskItem[] = [];
  const needsPerson: WorkForTaskItem[] = [];

  for (const tSlug of visitedTasks) {
    const t = taskBySlug.get(tSlug);
    if (!t || t.status === 'done' || t.status === 'cancelled') continue;

    const tProjects = projectsByTask.get(t.slug) ?? [];
    const primaryProject = tProjects[0];
    const primaryProjectName = primaryProject ? projectInfo.get(primaryProject)?.name : undefined;

    const item: WorkForTaskItem = {
      slug: t.slug,
      name: t.name,
      status: t.status,
    };
    if (primaryProject) item.project = primaryProject;
    if (primaryProjectName) item.project_name = primaryProjectName;
    if (t.urgent === true) {
      item.urgent = true;
      const uOn = isoDateOnly(t.urgent_on);
      if (uOn) item.urgent_on = uOn;
      if (typeof t.urgent_words === 'string' && t.urgent_words.trim()) item.urgent_words = t.urgent_words.trim();
      if (typeof t.urgent_via === 'string' && t.urgent_via.trim()) item.urgent_via = t.urgent_via.trim();
    }
    if (!directScopeTaskSlugs.has(t.slug)) {
      const nb = [...(neededByTask.get(t.slug) ?? [])].sort(naturalCompare);
      if (nb.length > 0) item.needed_by = nb;
    }

    // Group 1: needs a person (waits on one, or a person does it)
    const needs = needsByTask.get(t.slug);
    if (needs) {
      item.needs = needs;
      if (typeof t.waiting_on === 'string' && t.waiting_on.trim()) {
        item.question = t.waiting_on.trim();
      }
      needsPerson.push(item);
      continue;
    }

    // Group 2: Blocked (open Task/Project blocker on the task itself or its Project)
    const blockerMap = new Map<string, WorkForBlocker>();
    for (const dep of taskDepsMap.get(t.slug) ?? []) {
      if (dep.blocker_status !== 'done' && dep.blocker_status !== 'cancelled') {
        blockerMap.set(dep.blocker, { slug: dep.blocker, name: dep.blocker_name, kind: 'Task' });
      }
    }
    for (const dep of taskProjDepsMap.get(t.slug) ?? []) {
      if (dep.blocker_status !== 'completed' && dep.blocker_status !== 'abandoned') {
        blockerMap.set(dep.blocker, { slug: dep.blocker, name: dep.blocker_name, kind: 'Project' });
      }
    }
    for (const pSlug of tProjects) {
      for (const dep of projectDepsMap.get(pSlug) ?? []) {
        if (dep.blocker_status !== 'completed' && dep.blocker_status !== 'abandoned') {
          blockerMap.set(dep.blocker, { slug: dep.blocker, name: dep.blocker_name, kind: 'Project' });
        }
      }
    }
    if (blockerMap.size > 0) {
      item.blocked_by = [...blockerMap.values()].sort((a, b) => naturalCompare(a.slug, b.slug));
      blocked.push(item);
      continue;
    }

    // Group 3: Can start
    canStart.push(item);
  }

  const sortedCanStart = sortWorkForTasks(canStart);
  const sortedBlocked = sortWorkForTasks(blocked);
  const sortedNeedsPerson = sortWorkForTasks(needsPerson);

  const doneItems: WorkForDoneItem[] = [];
  for (const tSlug of doneTaskSlugs) {
    const t = taskBySlug.get(tSlug);
    if (!t) continue;
    const primaryProject = (projectsByTask.get(t.slug) ?? [])[0];
    const primaryProjectName = primaryProject ? projectInfo.get(primaryProject)?.name : undefined;
    const item: WorkForDoneItem = { slug: t.slug, name: t.name };
    if (primaryProject) item.project = primaryProject;
    if (primaryProjectName) item.project_name = primaryProjectName;
    doneItems.push(item);
  }
  const sortedDone = sortWorkForTasks(doneItems);

  const doneCount = countedDone.size;
  const droppedCount = countedDropped.size;

  // What a recorded wait joins, in both directions.
  const joined = new Map<string, string[]>();
  for (const [a, b] of [
    ...allTaskDeps.map((d) => [d.task, d.blocker] as const),
    ...allTaskProjDeps.map((d) => [d.task, d.blocker] as const),
    ...allProjectDeps.map((d) => [d.project, d.blocker] as const),
  ]) {
    joined.set(a, [...(joined.get(a) ?? []), b]);
    joined.set(b, [...(joined.get(b) ?? []), a]);
  }
  const statusOf = (slug: string): string | undefined => taskBySlug.get(slug)?.status ?? projectInfo.get(slug)?.status;
  const gapsOf = (slug: string): PlanGaps => {
    const t = taskBySlug.get(slug);
    if (t?.body === undefined) return { noLead: false, lines: [] };
    // A wait of the Task's Project is a wait of the Task, as in "Blocked".
    const own = [slug, ...(projectsByTask.get(slug) ?? [])];
    const waits = new Set(own.flatMap((s) => joined.get(s) ?? []));
    return planGaps({ text: t.body, doer: t.doer, own: new Set(own), joined: waits }, statusOf);
  };

  // In the text, "Can start" holds only what has the go; the JSON's can_start keeps every row.
  const notAgreed = sortedCanStart.filter((t) => t.status === 'inbox');
  const later = sortedCanStart.filter((t) => t.status === 'someday');
  const agreed = sortedCanStart.filter((t) => t.status !== 'inbox' && t.status !== 'someday');

  const lines: string[] = [...headerLines, ''];
  lines.push('Can start');
  if (agreed.length === 0) {
    lines.push('  nothing');
  } else {
    for (const t of agreed) lines.push(formatWorkForTaskLine(t, 'can_start'));
  }
  lines.push('Blocked');
  if (sortedBlocked.length === 0) {
    lines.push('  nothing');
  } else {
    for (const t of sortedBlocked) lines.push(formatWorkForTaskLine(t, 'blocked'));
  }
  lines.push(...needsSections(sortedNeedsPerson, namesOf(waitingPerson, assignedPerson), (t) => formatWorkForTaskLine(t, 'needs_person')));
  for (const [heading, rows] of [['Not agreed yet', notAgreed], ['Later', later]] as const) {
    if (rows.length === 0) continue;
    lines.push(heading);
    for (const t of rows) lines.push(formatWorkForTaskLine(t, 'can_start'));
  }
  lines.push('');
  lines.push(`${doneCount} done, ${droppedCount} dropped.`);
  if (!forJson) {
    const noLead: string[] = [];
    const gapLines: string[] = [];
    // A Task under "Can start" has no open wait and does not wait on a person. A wait whose blocker is closed is over.
    const waitsForNothing = new Set(
      agreed.filter((t) => t.status === 'waiting' && !taskBySlug.get(t.slug)?.waiting_on?.trim()).map((t) => t.slug),
    );
    for (const { slug } of [...agreed, ...sortedBlocked, ...sortedNeedsPerson, ...notAgreed, ...later]) {
      const gaps = gapsOf(slug);
      if (gaps.noLead) noLead.push(slug);
      if (waitsForNothing.has(slug)) gapLines.push(`  ${slug}  has the status "waiting", and no wait is recorded`);
      gapLines.push(...gaps.lines.map((gap) => `  ${slug}  ${gap}`));
    }
    if (noLead.length > 0) gapLines.unshift(`  ${noLeadLine(noLead)}`);
    if (gapLines.length > 0) lines.push('', 'Gaps', ...gapLines);
  }
  if (truncated.length > 0) {
    lines.push('');
    lines.push(`Warning: truncated at query limit (${truncated.join(', ')}); some rows may be omitted.`);
  }

  const json: WorkForJson = {
    generated_at: now.toISOString(),
    read_at: readAt,
    goal: goalMeta,
    can_start: sortedCanStart,
    blocked: sortedBlocked,
    needs_person: sortedNeedsPerson,
    done: sortedDone,
    done_count: doneCount,
    dropped_count: droppedCount,
    ...(truncated.length > 0 ? { truncated } : {}),
  };

  return {
    text: lines.join('\n'),
    json,
    exitCode: EXIT_OK,
    logTarget: `work:for:${goalSlug}`,
  };
}

// ── Old things: `awork stale [--area <area>] [--days <N>] [--json]` ───────

export interface WorkStaleBlocker {
  slug: string;
  name: string;
  kind: 'Task' | 'Project';
  status: 'cancelled' | 'abandoned';
}

export interface WorkStaleUrgentItem {
  kind: 'Task' | 'Project';
  slug: string;
  name: string;
  status: string;
  area?: string;
  days: number;
  updated_at?: string;
  urgent: true;
  urgent_on?: string;
  urgent_words?: string;
  urgent_via?: string;
}

export interface WorkStaleNeedsPersonItem {
  slug: string;
  name: string;
  status: string;
  area?: string;
  days: number;
  updated_at?: string;
  needs: string[];
  question?: string;
}

export interface WorkStaleLostBlockerItem {
  kind: 'Task' | 'Project';
  slug: string;
  name: string;
  status: string;
  area?: string;
  days?: number;
  updated_at?: string;
  blocked_by: WorkStaleBlocker[];
}

export interface WorkStaleJson {
  generated_at: string;
  day: string;
  days: number;
  areas: string[];
  urgent_not_moved: WorkStaleUrgentItem[];
  needs_person: WorkStaleNeedsPersonItem[];
  lost_blocker: WorkStaleLostBlockerItem[];
  total_things: number;
  truncated?: string[];
}

interface RawUpdatedAtRow {
  slug: string;
  updated_at?: unknown;
}

const WORK_STALE_USAGE = 'usage: awork stale [--area <area>] [--days <N>] [--json]';
const STALE_PROJECT_UPDATED_LIMIT = 1000;
const STALE_TASK_UPDATED_LIMIT = 2000;

function parseWorkStaleArgs(args: readonly string[]): { area?: string; days: number } {
  let area: string | undefined;
  let daysRaw: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '--area') {
      const val = args[i + 1];
      if (!val || val.startsWith('--') || area !== undefined) throw new UsageError(WORK_STALE_USAGE);
      area = val;
      i += 1;
    } else if (arg.startsWith('--area=')) {
      const val = arg.slice('--area='.length);
      if (!val || area !== undefined) throw new UsageError(WORK_STALE_USAGE);
      area = val;
    } else if (arg === '--days') {
      const val = args[i + 1];
      if (!val || val.startsWith('--') || daysRaw !== undefined) throw new UsageError(WORK_STALE_USAGE);
      daysRaw = val;
      i += 1;
    } else if (arg.startsWith('--days=')) {
      const val = arg.slice('--days='.length);
      if (!val || daysRaw !== undefined) throw new UsageError(WORK_STALE_USAGE);
      daysRaw = val;
    } else {
      throw new UsageError(WORK_STALE_USAGE);
    }
  }

  let days = 7;
  if (daysRaw !== undefined) {
    if (!/^\d+$/.test(daysRaw)) {
      throw new UsageError(`awork stale: --days must be a whole number from 1 to 365 (got "${daysRaw}").`);
    }
    days = Number(daysRaw);
    if (!Number.isInteger(days) || days < 1 || days > 365) {
      throw new UsageError(`awork stale: --days must be a whole number from 1 to 365 (got "${daysRaw}").`);
    }
  }
  return { ...(area !== undefined ? { area } : {}), days };
}

function utcDayMs(isoDay: string): number {
  const [y, m, d] = isoDay.split('-').map(Number);
  return Date.UTC(y!, m! - 1, d!);
}

function ageFromUpdatedAt(updatedAtRaw: unknown, today: string): { days: number; iso: string } | null {
  const norm = normalizeIso(updatedAtRaw);
  if (typeof norm !== 'string' || !norm.trim()) return null;
  const dt = new Date(norm);
  if (Number.isNaN(dt.getTime())) return null;
  const updatedDay = dayOf(dt);
  const diff = Math.round((utcDayMs(today) - utcDayMs(updatedDay)) / 86_400_000);
  return { days: Math.max(0, diff), iso: norm };
}

function formatDaysLabel(days: number): string {
  return `${days} ${days === 1 ? 'day' : 'days'}`;
}

function compareOldestFirst(
  a: { days?: number; updated_at?: string; slug: string },
  b: { days?: number; updated_at?: string; slug: string },
): number {
  const da = a.days ?? -1;
  const db = b.days ?? -1;
  if (da !== db) return db - da;
  const ua = a.updated_at ?? '\uffff';
  const ub = b.updated_at ?? '\uffff';
  if (ua !== ub) return ua.localeCompare(ub);
  return naturalCompare(a.slug, b.slug);
}

export async function cmdWorkStale(
  client: WorkClient,
  args: readonly string[],
  now: Date,
): Promise<CommandOutput> {
  const { area: areaRaw, days: daysThreshold } = parseWorkStaleArgs(args);

  const allAreas = await client.storedRows<RawAreaRow>('work_product_areas');

  let selectedAreas: RawAreaRow[];
  if (areaRaw !== undefined) {
    const areaSlug = normalizeAreaInput(areaRaw);
    const match = allAreas.find((a) => a.slug === areaSlug);
    if (!match) {
      const available = allAreas.map((a) => a.slug.replace(/^area-/, '')).join(', ');
      throw new WorkError(`awork stale: unknown Area "${areaRaw}". Areas: ${available}`);
    }
    selectedAreas = [match];
  } else {
    selectedAreas = [...allAreas];
  }

  const selectedAreaSlugs = new Set(selectedAreas.map((a) => a.slug));
  const areaNames = selectedAreas.map((a) => a.name).sort(naturalCompare);
  const today = dayOf(now);

  const [
    allProjects,
    allProjectTasks,
    allAreaTasks,
    allTaskAreas,
    allProjectDeps,
    allTaskDeps,
    allTaskProjDeps,
    waitingPerson,
    assignedPerson,
    projectUpdatedRows,
    taskUpdatedRows,
  ] = await Promise.all([
    client.storedRows<RawProjectRow>('work_projects'),
    client.storedRows<RawTaskRow>('work_project_tasks'),
    client.storedRows<RawAreaTaskRow>('work_area_tasks'),
    client.storedRows<RawTaskAreaRow>('work_task_areas'),
    client.storedRows<RawProjectDepRow>('work_project_deps'),
    client.storedRows<RawTaskDepRow>('work_task_deps'),
    client.storedRows<RawTaskProjectDepRow>('work_task_project_deps'),
    client.storedRows<RawTaskPersonRow>('work_tasks_waiting_person'),
    client.storedRows<RawTaskPersonRow>('work_tasks_assigned_person'),
    client.readQuery<RawUpdatedAtRow>(
      `query work_stale_project_updated() {
        match { $p: Project $p.status != "completed" $p.status != "abandoned" }
        return { $p.slug as slug, $p.updatedAt as updated_at }
        order { $p.slug asc }
        limit ${STALE_PROJECT_UPDATED_LIMIT}
      }`,
    ),
    client.readQuery<RawUpdatedAtRow>(
      `query work_stale_task_updated() {
        match { $t: Task $t.status != "done" $t.status != "cancelled" }
        return { $t.slug as slug, $t.updatedAt as updated_at }
        order { $t.slug asc }
        limit ${STALE_TASK_UPDATED_LIMIT}
      }`,
    ),
  ]);

  const queryCounts: Record<string, number> = {
    work_projects: allProjects.length,
    work_project_tasks: allProjectTasks.length,
    work_area_tasks: allAreaTasks.length,
    work_task_areas: allTaskAreas.length,
    work_project_deps: allProjectDeps.length,
    work_task_deps: allTaskDeps.length,
    work_task_project_deps: allTaskProjDeps.length,
    work_tasks_waiting_person: waitingPerson.length,
    work_tasks_assigned_person: assignedPerson.length,
  };
  const truncated = WORK_QUERY_LIMITS.filter(
    ([name, limit]) => name in queryCounts && (queryCounts[name] ?? 0) >= limit,
  ).map(([name]) => name);
  if (projectUpdatedRows.length >= STALE_PROJECT_UPDATED_LIMIT) truncated.push('work_stale_project_updated');
  if (taskUpdatedRows.length >= STALE_TASK_UPDATED_LIMIT) truncated.push('work_stale_task_updated');

  const projectUpdated = new Map<string, { days: number; iso: string }>();
  for (const r of projectUpdatedRows) {
    const age = ageFromUpdatedAt(r.updated_at, today);
    if (age) projectUpdated.set(r.slug, age);
  }
  const taskUpdated = new Map<string, { days: number; iso: string }>();
  for (const r of taskUpdatedRows) {
    const age = ageFromUpdatedAt(r.updated_at, today);
    if (age) taskUpdated.set(r.slug, age);
  }

  const projectAreaBySlug = new Map<string, string>();
  const openProjects = new Map<string, RawProjectRow>();
  for (const p of allProjects) {
    projectAreaBySlug.set(p.slug, p.area);
    if (!selectedAreaSlugs.has(p.area)) continue;
    if (p.status === 'completed' || p.status === 'abandoned') continue;
    openProjects.set(p.slug, p);
  }

  const taskDirectAreas = new Map<string, string[]>();
  for (const r of allTaskAreas) {
    const list = taskDirectAreas.get(r.task) ?? [];
    if (!list.includes(r.area)) list.push(r.area);
    taskDirectAreas.set(r.task, list);
  }

  const openTasks = new Map<string, { task: RawTaskRow | RawAreaTaskRow; area: string }>();
  for (const t of allProjectTasks) {
    if (t.status === 'done' || t.status === 'cancelled') continue;
    const projArea = projectAreaBySlug.get(t.project);
    const directAreas = taskDirectAreas.get(t.slug) ?? [];
    const matchedArea =
      (projArea && selectedAreaSlugs.has(projArea) ? projArea : undefined) ??
      directAreas.find((a) => selectedAreaSlugs.has(a));
    if (matchedArea && !openTasks.has(t.slug)) {
      openTasks.set(t.slug, { task: t, area: matchedArea });
    }
  }
  for (const t of allAreaTasks) {
    if (t.status === 'done' || t.status === 'cancelled') continue;
    if (!selectedAreaSlugs.has(t.area)) continue;
    if (!openTasks.has(t.slug)) {
      openTasks.set(t.slug, { task: t, area: t.area });
    }
  }

  const needsByTask = personsByTask(waitingPerson, assignedPerson);

  const droppedProjectBlockers = new Map<string, WorkStaleBlocker[]>();
  for (const d of allProjectDeps) {
    if (d.blocker_status !== 'abandoned') continue;
    const list = droppedProjectBlockers.get(d.project) ?? [];
    if (!list.some((b) => b.slug === d.blocker)) {
      list.push({ slug: d.blocker, name: d.blocker_name, kind: 'Project', status: 'abandoned' });
    }
    droppedProjectBlockers.set(d.project, list);
  }

  const droppedTaskBlockers = new Map<string, WorkStaleBlocker[]>();
  for (const d of allTaskDeps) {
    if (d.blocker_status !== 'cancelled') continue;
    const list = droppedTaskBlockers.get(d.task) ?? [];
    if (!list.some((b) => b.slug === d.blocker)) {
      list.push({ slug: d.blocker, name: d.blocker_name, kind: 'Task', status: 'cancelled' });
    }
    droppedTaskBlockers.set(d.task, list);
  }
  for (const d of allTaskProjDeps) {
    if (d.blocker_status !== 'abandoned') continue;
    const list = droppedTaskBlockers.get(d.task) ?? [];
    if (!list.some((b) => b.slug === d.blocker)) {
      list.push({ slug: d.blocker, name: d.blocker_name, kind: 'Project', status: 'abandoned' });
    }
    droppedTaskBlockers.set(d.task, list);
  }

  const urgentNotMoved: WorkStaleUrgentItem[] = [];
  const needsPerson: WorkStaleNeedsPersonItem[] = [];
  const lostBlocker: WorkStaleLostBlockerItem[] = [];

  for (const p of openProjects.values()) {
    const age = projectUpdated.get(p.slug);
    if (p.urgent === true && age && age.days >= daysThreshold) {
      const item: WorkStaleUrgentItem = {
        kind: 'Project',
        slug: p.slug,
        name: p.name,
        status: p.status,
        area: p.area,
        days: age.days,
        updated_at: age.iso,
        urgent: true,
      };
      const uOn = isoDateOnly(p.urgent_on);
      if (uOn) item.urgent_on = uOn;
      if (typeof p.urgent_words === 'string' && p.urgent_words.trim()) item.urgent_words = p.urgent_words.trim();
      if (typeof p.urgent_via === 'string' && p.urgent_via.trim()) item.urgent_via = p.urgent_via.trim();
      urgentNotMoved.push(item);
    }

    const blockers = droppedProjectBlockers.get(p.slug);
    if (blockers && blockers.length > 0) {
      const item: WorkStaleLostBlockerItem = {
        kind: 'Project',
        slug: p.slug,
        name: p.name,
        status: p.status,
        area: p.area,
        ...(age ? { days: age.days, updated_at: age.iso } : {}),
        blocked_by: [...blockers].sort((a, b) => naturalCompare(a.slug, b.slug)),
      };
      lostBlocker.push(item);
    }
  }

  for (const { task: t, area } of openTasks.values()) {
    const age = taskUpdated.get(t.slug);
    if (t.urgent === true && age && age.days >= daysThreshold) {
      const item: WorkStaleUrgentItem = {
        kind: 'Task',
        slug: t.slug,
        name: t.name,
        status: t.status,
        area,
        days: age.days,
        updated_at: age.iso,
        urgent: true,
      };
      const uOn = isoDateOnly(t.urgent_on);
      if (uOn) item.urgent_on = uOn;
      if (typeof t.urgent_words === 'string' && t.urgent_words.trim()) item.urgent_words = t.urgent_words.trim();
      if (typeof t.urgent_via === 'string' && t.urgent_via.trim()) item.urgent_via = t.urgent_via.trim();
      urgentNotMoved.push(item);
    }

    const needs = needsByTask.get(t.slug);
    if (needs && age && age.days > daysThreshold) {
      const item: WorkStaleNeedsPersonItem = {
        slug: t.slug,
        name: t.name,
        status: t.status,
        area,
        days: age.days,
        updated_at: age.iso,
        needs,
      };
      if (typeof t.waiting_on === 'string' && t.waiting_on.trim()) {
        item.question = t.waiting_on.trim();
      }
      needsPerson.push(item);
    }

    const blockers = droppedTaskBlockers.get(t.slug);
    if (blockers && blockers.length > 0) {
      const item: WorkStaleLostBlockerItem = {
        kind: 'Task',
        slug: t.slug,
        name: t.name,
        status: t.status,
        area,
        ...(age ? { days: age.days, updated_at: age.iso } : {}),
        blocked_by: [...blockers].sort((a, b) => naturalCompare(a.slug, b.slug)),
      };
      lostBlocker.push(item);
    }
  }

  urgentNotMoved.sort(compareOldestFirst);
  needsPerson.sort(compareOldestFirst);
  lostBlocker.sort(compareOldestFirst);

  const uniqueSlugs = new Set<string>([
    ...urgentNotMoved.map((x) => x.slug),
    ...needsPerson.map((x) => x.slug),
    ...lostBlocker.map((x) => x.slug),
  ]);
  const totalThings = uniqueSlugs.size;

  const json: WorkStaleJson = {
    generated_at: now.toISOString(),
    day: today,
    days: daysThreshold,
    areas: selectedAreas.map((a) => a.slug).sort(naturalCompare),
    urgent_not_moved: urgentNotMoved,
    needs_person: needsPerson,
    lost_blocker: lostBlocker,
    total_things: totalThings,
    ...(truncated.length > 0 ? { truncated } : {}),
  };

  let text: string;
  if (totalThings === 0) {
    text = 'Nothing is old.';
  } else {
    const scopeLabel = areaNames.length > 0 ? areaNames.join(', ') : 'all areas';
    const lines: string[] = [
      `Old things in ${scopeLabel}, ${today}  (not moved for ${formatDaysLabel(daysThreshold)} or more)`,
      '',
      'Urgent, not moved',
    ];
    if (urgentNotMoved.length === 0) {
      lines.push('  nothing');
    } else {
      for (const item of urgentNotMoved) {
        const words = item.urgent_words ? `; ${item.urgent_on ? `${item.urgent_on}: ` : ''}"${item.urgent_words}"` : '';
        lines.push(`  ${item.slug}  URGENT  ${item.name}  (${formatDaysLabel(item.days)}${words})`);
      }
    }

    lines.push(
      ...needsSections(needsPerson, namesOf(waitingPerson, assignedPerson), (item) => {
        const qPart = item.question ? `: ${item.question}` : '';
        return `  ${item.slug}  ${item.name}  (${formatDaysLabel(item.days)}${qPart})`;
      }),
    );

    lines.push('Lost its blocker');
    if (lostBlocker.length === 0) {
      lines.push('  nothing');
    } else {
      for (const item of lostBlocker) {
        const blockerText = item.blocked_by
          .map((b) => `blocked by ${b.slug} ${b.name}, which was dropped`)
          .join('; ');
        lines.push(`  ${item.slug}  ${item.name}  (${blockerText})`);
      }
    }

    lines.push('');
    lines.push(`${totalThings} ${totalThings === 1 ? 'thing' : 'things'}. For each: keep, change or drop.`);
    text = lines.join('\n');
  }

  if (truncated.length > 0) {
    text += `\n\nWarning: truncated at query limit (${truncated.join(', ')}); some rows may be omitted.`;
  }

  return {
    text,
    json,
    exitCode: EXIT_OK,
    logTarget: areaRaw ? `work:stale:${normalizeAreaInput(areaRaw)}` : 'work:stale',
  };
}

// ── A Task by the words of its title: `awork find "<words>" [--open]` ─────

const FIND_USAGE = 'usage: awork find "<words>" [--open] [--json]';
/** The limit of the stored read `work_task_titles`. */
const TITLES_LIMIT = 5000;

/** Every Task whose title holds each of the words, in any order and any case. */
export async function cmdWorkFind(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const openOnly = args.includes('--open');
  const rest = args.filter((a) => a !== '--open');
  const words = rest.join(' ').toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0 || rest.some((a) => a.startsWith('-'))) throw new UsageError(FIND_USAGE);
  const titles = await client.storedRows<{ slug: string; name: string; status: string }>('work_task_titles');
  const tasks = titles
    .filter((t) => !openOnly || isOpenStatus(t.status))
    .filter((t) => words.every((w) => t.name.toLowerCase().includes(w)));
  let text = tasks.map((t) => `${t.slug}  [${t.status}]  ${t.name}`).join('\n') || 'no Task has these words in its title';
  const truncated = titles.length >= TITLES_LIMIT;
  if (truncated) text += `\n\nWarning: only the first ${TITLES_LIMIT} Tasks were read.`;
  return {
    text,
    json: { tasks, ...(truncated ? { truncated: ['work_task_titles'] } : {}) },
    exitCode: EXIT_OK,
    logTarget: 'work:find',
  };
}
