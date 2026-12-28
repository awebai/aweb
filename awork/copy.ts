/**
 * A copy of open work (Projects and their Tasks, as JSON) into an empty base, with the slugs that
 * it has. `awork add` gives a Task a slug of its own, so a copy goes in as rows, by a direct load.
 *
 *   node copy.ts rows <copy.json>... --area <area> --holder <person>    the last copy as
 *       rows (JSONL); the copies before it are in the base already, so its Tasks can wait for theirs
 *   node copy.ts check <copy.json>... --holder <person>                 reads all back
 *   node copy.ts same <before.jsonl> <after.jsonl>                      two exports: each
 *       row of the first is in the second as it was
 *
 * The copy names no person, so the caller names the one who holds all of it: that person is also
 * the one who added it. `check` runs on a test base (`load-copy.sh`). Neither prints a text of the
 * copy: only slugs, counts and names of fields.
 */
import { readFileSync } from 'node:fs';
import { ITEM_STATES } from './cli/src/work-item.ts';

interface Copy {
  projects: { slug: string; name: string; outcome: string | null; state: string }[];
  tasks: { slug: string; name: string; status: string; doer: string | null; project: string; done_is: string[]; plan: string[]; waits_on?: string[] }[];
  decisions: unknown[];
}
type CopyTask = Copy['tasks'][number];

/** The copy has the state that a reader sees; a Project that is ready, doing or waits is active. */
const PROJECT_STATUS: Readonly<Record<string, string>> = {
  ready: 'active',
  doing: 'active',
  waits: 'active',
  paused: 'paused',
  done: 'completed',
  abandoned: 'abandoned',
};
const OPEN_TASK = ['inbox', 'next', 'in_progress', 'waiting', 'someday'];

function refuse(why: string): never {
  console.error(`copy: ${why}`);
  process.exit(1);
}

function readCopy(file: string): Copy {
  let copy: Copy;
  try {
    copy = JSON.parse(readFileSync(file, 'utf8')) as Copy;
  } catch {
    // Not the parser's own words: they can hold a part of the text.
    return refuse('the file cannot be read as JSON.');
  }
  if (![copy.projects, copy.tasks, copy.decisions].every(Array.isArray)) refuse('the file needs projects, tasks and decisions.');
  if (copy.decisions.length > 0) refuse('a decision needs its part and the persons who said yes, and the copy does not have them.');
  const projects = new Set(copy.projects.map((p) => p.slug));
  const slugs = [...projects, ...copy.tasks.map((t) => t.slug)];
  if (copy.tasks.some((t) => t.waits_on?.some((w) => !/^(?:task|proj)-[a-z0-9-]+$/.test(w)))) refuse('a wait names no slug.');
  if (new Set(slugs).size !== copy.projects.length + copy.tasks.length) refuse('a slug is there two times.');
  for (const p of copy.projects) {
    if (!/^proj-[a-z0-9-]+$/.test(p.slug)) refuse('a Project has no proj- slug.');
    if (!(p.state in PROJECT_STATUS)) refuse(`${p.slug} has an unknown state.`);
  }
  for (const t of copy.tasks) {
    if (!/^task-[a-z0-9-]+$/.test(t.slug)) refuse('a Task has no task- slug.');
    if (!OPEN_TASK.includes(t.status)) refuse(`${t.slug} is not open, or has an unknown status.`);
    if (!projects.has(t.project)) refuse(`${t.slug} is in a Project that the copy does not have.`);
  }
  return copy;
}

function textOf(t: CopyTask): string {
  return [...(t.done_is.length > 0 ? [`Done is: ${t.done_is.join('\n')}`] : []), t.plan.join('\n')].filter(Boolean).join('\n\n');
}

/** The Tasks that a Task waits for and that the base has: those of its own copy and of the copies before. */
function waitsOf(t: CopyTask, copies: readonly Copy[]): string[] {
  const loaded = new Set(copies.flatMap((c) => c.tasks.map((x) => x.slug)));
  return (t.waits_on ?? []).filter((slug) => loaded.has(slug));
}

function rowsOf(copies: readonly Copy[], area: string, holder: string): object[] {
  const copy = copies.at(-1)!;
  const at = new Date().toISOString();
  const node = (type: string, slug: string, data: Record<string, unknown>) => ({
    type,
    id: slug,
    data: { slug, ...Object.fromEntries(Object.entries(data).filter(([, v]) => v !== null && v !== '')), createdAt: at, updatedAt: at },
  });
  const edge = (name: string, from: string, to: string, data = {}) => ({ edge: name, from, to, data });
  return [
    ...copy.projects.map((p) => node('Project', p.slug, { name: p.name, status: PROJECT_STATUS[p.state], outcome: p.outcome })),
    ...copy.tasks.map((t) => node('Task', t.slug, { name: t.name, status: t.status, doer: t.doer, body: textOf(t) })),
    ...copy.projects.flatMap((p) => [edge('ProjectInArea', p.slug, area), edge('ProjectHeldByPerson', p.slug, holder)]),
    ...copy.tasks.flatMap((t) => [
      edge('TaskForProject', t.slug, t.project),
      edge('TaskHeldByPerson', t.slug, holder),
      edge('TaskRaisedByPerson', t.slug, holder),
      ...waitsOf(t, copies).map((blocker) => edge('TaskDependsOnTask', t.slug, blocker, { kind: 'blocked_by' })),
    ]),
  ];
}

async function check(copies: readonly Copy[], holder: string): Promise<boolean> {
  const { awork, rows } = await import('./tests/base.ts');
  const reader = holder === 'per-ben' ? 'ana' : 'ben';
  let good = true;
  const say = (ok: boolean, what: string): void => {
    good &&= ok;
    console.log(`${ok ? '  ok: ' : '  NOT AS EXPECTED: '}${what}`);
  };
  const same = (a: string[], b: string[]): boolean => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

  for (const [kind, query, wanted] of [
    ['Projects', 'work_projects', copies.flatMap((c) => c.projects)],
    ['Tasks', 'work_task_titles', copies.flatMap((c) => c.tasks)],
  ] as const) {
    const inBase = (await rows<{ slug: string }>(query)).map((r) => r.slug);
    const equal = same(inBase, wanted.map((w) => w.slug));
    say(equal, `${kind}: ${wanted.length} in the copy, ${inBase.length} in the base, ${equal ? 'the same slugs' : 'other slugs'}`);
  }

  const readBack = async (slug: string, fields: (show: any, item: any) => Record<string, boolean>): Promise<void> => {
    const [show, item] = await Promise.all([awork(reader, [slug]), awork(reader, ['item', slug])]);
    if (show.code !== 0 || item.code !== 0) return say(false, `${slug}: awork ended with ${show.code}, awork item with ${item.code}`);
    const checked = Object.entries({ slug: show.json.slug === slug, holder: show.json.holder === holder, ...fields(show.json, item.json) });
    const wrong = checked.filter(([, ok]) => !ok).map(([name]) => name);
    say(wrong.length === 0, `${slug}: ${wrong.length === 0 ? `awork and awork item, ${checked.length} fields` : `not the same: ${wrong.join(', ')}`}`);
  };
  let recorded = 0;
  for (const [n, copy] of copies.entries()) {
    for (const p of copy.projects) {
      const tasks = copy.tasks.filter((t) => t.project === p.slug).map((t) => t.slug);
      const status = PROJECT_STATUS[p.state]!;
      await readBack(p.slug, (show, item) => ({
        name: show.name === p.name && item.name === p.name,
        outcome: (show.outcome ?? null) === (p.outcome || null),
        status: show.status === status && item.state === ITEM_STATES[status],
        kind: item.kind === 'project',
        tasks: same(show.tasks.map((t: { slug: string }) => t.slug), tasks) && same(item.tasks.map((t: { slug: string }) => t.slug), tasks),
      }));
    }
    for (const t of copy.tasks) {
      const waits = waitsOf(t, copies.slice(0, n + 1));
      recorded += waits.length;
      const count = (line: RegExp): number => t.plan.filter((l) => line.test(l)).length;
      await readBack(t.slug, (show, item) => ({
        name: show.name === t.name && item.name === t.name,
        status: show.status === t.status && item.state === ITEM_STATES[t.status],
        doer: (show.doer ?? null) === t.doer,
        project: show.project === t.project,
        waits: same(show.waits_for ?? [], waits),
        kind: item.kind === 'task',
        text: (show.body ?? '') === textOf(t),
        steps: item.steps.length === count(/^- \[[ x~]\] /),
        parts: item.steps.reduce((sum: number, s: { parts: { total: number } | null }) => sum + (s.parts?.total ?? 0), 0) === count(/^ {2}- \[[ x~]\] /),
      }));
    }
  }
  console.log(`  Waits recorded: ${recorded}`);
  return good;
}

/** Each row of the export `before` is in the export `after`, field for field. */
function unchanged(before: string, after: string): boolean {
  const lines = (file: string): string[] => readFileSync(file, 'utf8').split('\n').filter(Boolean);
  const [was, is] = [lines(before), new Set(lines(after))];
  const lost = was.filter((line) => !is.has(line)).length;
  console.log(`${lost === 0 ? '  ok: ' : '  NOT AS EXPECTED: '}${was.length} rows before, ${is.size} after, ${lost} of the old ones changed or gone`);
  return lost === 0;
}

const [verb, ...rest] = process.argv.slice(2);
const firstFlag = rest.findIndex((a) => a.startsWith('--'));
const [files, flags] = firstFlag < 0 ? [rest, []] : [rest.slice(0, firstFlag), rest.slice(firstFlag)];
const flag = (name: string): string | undefined => (flags.includes(name) ? flags[flags.indexOf(name) + 1] : undefined);
const [area, holder] = [flag('--area'), flag('--holder')];
if (files.length > 0 && holder && verb === 'rows' && area) {
  const copies = files.map(readCopy);
  for (const row of rowsOf(copies, area, holder)) console.log(JSON.stringify(row));
  for (const t of copies.at(-1)!.tasks) {
    const waits = waitsOf(t, copies);
    for (const slug of t.waits_on ?? []) if (!waits.includes(slug)) console.error(`  not loaded: ${t.slug} waits for ${slug}, which is in no copy so far`);
  }
} else if (files.length > 0 && holder && verb === 'check') {
  process.exitCode = (await check(files.map(readCopy), holder)) ? 0 : 1;
} else if (files.length === 2 && verb === 'same') {
  process.exitCode = unchanged(files[0]!, files[1]!) ? 0 : 1;
} else {
  refuse('usage: copy.ts rows <copy.json>... --area <area> --holder <person> | check <copy.json>... --holder <person> | same <before> <after>');
}
