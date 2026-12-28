/**
 * What the base has for one person:
 *   awork needs [<person>] [--json]      what waits for a person now
 *   awork new [--since <mark>] [--json]  the same for the person of the key, and what other
 *                                        persons did since the mark
 *
 * The teams meet in the base, so an agent runs `awork new` at the start of each turn: one line for
 * each thing (a proposal also has its text, to answer it from here), and one line when there is
 * nothing.
 *
 * What waits is the state of the base, always whole. What came since the mark is read from the times
 * that the server gives to the rows (`now()` in the stored writes), so it is the same from every
 * machine, and the base keeps nothing about who read what: the caller passes the last mark back.
 *
 * The mark is the server's time just before the read. A write can carry an earlier time and land
 * after that read, so each read goes back `OVERLAP_MS` before the mark, and the mark names what was
 * printed already from that part. So a mark is of one person: with another's, some news come again.
 */
import { createHash } from 'node:crypto';
import { WorkClient, UsageError, UnreachableError, utcIso, type PersonRow } from './client.ts';
import type { CommandOutput } from './commands.ts';
import { EXIT_OK } from './verbs.ts';
import { findAbout, movesLine, personOrRefuse, replacesLine } from './work-write.ts';

// ── What waits for a person ──────────────────────────────────────────────────

interface Ask {
  slug: string;
  name: string;
  /** What the person owes, in words. One Task can wait for more than one reason. */
  why: string[];
  /** The text of a proposal, so that the person can answer from here. */
  text?: string;
  /** What a yes to a proposal moves: its Task or Project, and the person that it goes to. */
  moves?: { slug: string; to: string };
  /** The decision that a yes ends. */
  replaces?: string;
}

interface TaskForPersonRow {
  task: string;
  person: string;
  name: string;
  status: string;
  waiting_on?: string;
}

/** Everything open that waits for one person, each thing one time: a yes first, then what others wait for. */
async function asksOf(client: WorkClient, person: PersonRow): Promise<Ask[]> {
  const [proposals, yeses, waits, does, held, nextProposed] = await Promise.all([
    client.storedRows<{ slug: string; name: string; part?: string; move_to?: string; replaces?: string; raised_by: string; body?: string }>('work_open_proposals'),
    client.storedRows<{ task: string; person: string }>('work_proposal_yeses'),
    client.storedRows<TaskForPersonRow>('work_tasks_waiting_person'),
    client.storedRows<TaskForPersonRow>('work_tasks_assigned_person'),
    client.storedRows<{ slug: string; name: string; status: string; raised_by: string; given_by?: string }>('work_held_not_started', {
      person: person.slug,
    }),
    client.storedRows<{ task: string; person: string }>('work_next_proposed'),
  ]);
  const asks = new Map<string, Ask>();
  const add = (slug: string, name: string, why: string, text?: string): void => {
    const ask = asks.get(slug) ?? { slug, name, why: [], ...(text ? { text } : {}) };
    ask.why.push(why);
    asks.set(slug, ask);
  };
  const answered = new Set(yeses.filter((y) => y.person === person.slug).map((y) => y.task));
  for (const p of proposals) {
    if (answered.has(p.slug) || (p.part === 'hosted' && person.holds_hosted !== true)) continue;
    add(p.slug, p.name, `needs your yes or no (${p.part ?? 'decision'}, proposed by ${p.raised_by})`, p.body?.trim());
    const about = p.move_to ? await findAbout(client, p.slug) : null;
    if (p.move_to && about) asks.get(p.slug)!.moves = { slug: about.slug, to: p.move_to };
    if (p.replaces) asks.get(p.slug)!.replaces = p.replaces;
  }
  for (const t of waits) {
    if (t.person === person.slug) add(t.task, t.name, `waits on you${t.waiting_on ? ` (${t.waiting_on})` : ''}`);
  }
  for (const t of does) {
    if (t.person === person.slug) add(t.task, t.name, `yours to do [${t.status}]`);
  }
  for (const t of held) {
    const from = t.given_by ?? t.raised_by;
    if (from !== person.slug) add(t.slug, t.name, `${t.given_by ? 'handed to you' : 'added for you'} by ${from}, not started [${t.status}]`);
    const by = nextProposed.filter((n) => n.task === t.slug).map((n) => n.person);
    if (by.length > 0) add(t.slug, t.name, `proposed for next by ${by.join(', ')}`);
  }
  return [...asks.values()];
}

/** One line for each thing; a proposal has its text under it, cut at `TEXT_LINES`. */
const TEXT_LINES = 12;

function askLines(a: Ask): string[] {
  const text = a.text?.split(/\r?\n/).filter((line) => line.trim() !== '') ?? [];
  return [
    `  ${a.slug}  ${a.why.join('; ')}: ${a.name}`,
    ...(a.moves ? [`      ${movesLine(a.moves.slug, a.moves.to)}`] : []),
    ...(a.replaces ? [`      ${replacesLine(a.replaces)}`] : []),
    ...text.slice(0, TEXT_LINES).map((line) => `      ${line}`),
    ...(text.length > TEXT_LINES ? [`      ... ${text.length - TEXT_LINES} more lines: awork ${a.slug}`] : []),
  ];
}

const NEEDS_USAGE = 'usage: awork needs [<person>] [--json]';

export async function cmdWorkNeeds(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  if (args.length > 1 || args[0]?.startsWith('-')) throw new UsageError(NEEDS_USAGE);
  const person = args[0] === undefined ? await client.me() : await personOrRefuse(client, 'awork needs', args[0]);
  const waitsFor = await asksOf(client, person);
  const who = `${person.name} (${person.slug})`;
  return {
    text: waitsFor.length === 0 ? `Nothing waits for ${who}.` : [`Waits for ${who}`, ...waitsFor.flatMap(askLines)].join('\n'),
    json: { person: person.slug, waits_for: waitsFor },
    exitCode: EXIT_OK,
    logTarget: 'work:needs',
  };
}

// ── What came since a mark ───────────────────────────────────────────────────

const NEW_USAGE = 'usage: awork new [--since <mark>] [--json]';
/** With no mark: the last day. */
const DEFAULT_SPAN_MS = 24 * 60 * 60 * 1000;
const OVERLAP_MS = 10_000;
/** The limit of each of the stored reads. */
const ROWS_LIMIT = 500;
const MARK = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z)(?:_((?:[0-9a-f]{8})+))?$/;

type NewsKind = 'yes' | 'no' | 'decision' | 'remark' | 'started' | 'done' | 'dropped';

interface News {
  kind: NewsKind;
  /** The person whose key did it. */
  person: string;
  at: string;
  slug: string;
  name: string;
  /** The Task that a remark or a decision is about, or the person's Task that waits for `slug`. */
  task?: string;
}

const newsKey = (n: News): string =>
  createHash('sha256').update([n.kind, n.person, n.at, n.slug, n.task].join('\n')).digest('hex').slice(0, 8);

function newsLine(n: News): string {
  switch (n.kind) {
    case 'yes':
      return `  ${n.person} said yes to ${n.slug}: ${n.name}`;
    case 'no':
      return `  ${n.person} said no to ${n.slug}: ${n.name}`;
    case 'decision':
      return `  ${n.person} decided on ${n.task}: ${n.name}  (${n.slug})`;
    case 'remark':
      return `  ${n.person} noted on ${n.task}: ${n.name}`;
    default:
      return `  ${n.person}: ${n.slug} is ${n.kind}, and ${n.task} waits for it: ${n.name}`;
  }
}

function parseMark(raw: string): { at: number; seen: ReadonlySet<string> } {
  const m = MARK.exec(raw.trim());
  const at = m ? Date.parse(m[1]!) : NaN;
  if (Number.isNaN(at)) throw new UsageError(`awork new: --since takes the mark that the last \`awork new\` printed (${NEW_USAGE})`);
  return { at: at - OVERLAP_MS, seen: new Set(m![2]?.match(/.{8}/g) ?? []) };
}

/**
 * What other persons did since a time that concerns this person, the oldest first. When a read is
 * full, `upTo` is the time up to which everything is here, and nothing after it is.
 */
async function newsOf(client: WorkClient, person: PersonRow, since: string): Promise<{ news: News[]; upTo?: string }> {
  type Row = Omit<News, 'kind' | 'task'> & { status?: string; kind?: string; task?: string; waits?: string };
  const read = (query: string) => client.storedRows<Row>(query, { person: person.slug, since });
  const [yeses, refusals, notes, started, closed] = await Promise.all([
    read('work_new_yeses'),
    read('work_new_refusals'),
    read('work_new_notes'),
    read('work_new_started_blockers'),
    read('work_new_closed_blockers'),
  ]);
  const as = (row: Row, kind: NewsKind, task?: string): News => ({
    kind,
    person: row.person,
    at: utcIso(row.at) ?? row.at,
    slug: row.slug,
    name: row.name,
    ...(task === undefined ? {} : { task }),
  });
  const news = [
    ...yeses.map((r) => as(r, 'yes')),
    ...refusals.map((r) => as(r, 'no')),
    ...notes.map((r) => as(r, r.kind === 'remark' ? 'remark' : 'decision', r.task)),
    ...started.map((r) => as(r, 'started', r.waits)),
    ...closed.map((r) => as(r, r.status === 'done' ? 'done' : 'dropped', r.waits)),
  ];
  const [upTo] = [yeses, refusals, notes, started, closed]
    .filter((rows) => rows.length >= ROWS_LIMIT)
    .map((rows) => utcIso(rows.at(-1)!.at)!)
    .sort();
  return {
    news: news
      .filter((n) => n.person !== person.slug && (upTo === undefined || n.at <= upTo))
      .sort((a, b) => a.at.localeCompare(b.at)),
    ...(upTo === undefined ? {} : { upTo }),
  };
}

export async function cmdWorkNew(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const [flag, value, ...rest] = args[0]?.startsWith('--since=') ? ['--since', args[0].slice('--since='.length), ...args.slice(1)] : args;
  if (rest.length > 0 || (flag !== undefined && (flag !== '--since' || !value))) throw new UsageError(NEW_USAGE);
  const mark = value === undefined ? null : parseMark(value);

  const person = await client.me();
  // Before the other reads: what lands while they run is new again the next time, never lost.
  const [clock] = await client.storedRows<{ at: string }>('server_time');
  const now = Date.parse(utcIso(clock?.at) ?? '');
  if (Number.isNaN(now)) throw new UnreachableError();
  const since = new Date(mark?.at ?? now - DEFAULT_SPAN_MS).toISOString();
  const [waitsFor, { news: read, upTo }] = await Promise.all([asksOf(client, person), newsOf(client, person, since)]);

  const news = read.filter((n) => !mark?.seen.has(newsKey(n)));
  const markAt = upTo === undefined ? now : Date.parse(upTo);
  const printed = read.filter((n) => Date.parse(n.at) > markAt - OVERLAP_MS).map(newsKey);
  const nextMark = `${new Date(markAt).toISOString()}${printed.length > 0 ? `_${printed.join('')}` : ''}`;

  const lines: string[] = [];
  if (waitsFor.length > 0) lines.push(`Waits for you, ${person.name} (${person.slug})`, ...waitsFor.flatMap(askLines));
  if (news.length > 0) lines.push(mark ? 'Since your last mark' : 'In the last 24 hours', ...news.map(newsLine));
  if (upTo !== undefined) lines.push('There is more: run it again with this mark.');
  if (lines.length === 0) lines.push(`Nothing new for ${person.name} (${person.slug}).`);
  lines.push(`Mark: ${nextMark}`);
  return {
    text: lines.join('\n'),
    json: { person: person.slug, waits_for: waitsFor, since, news, mark: nextMark, ...(upTo === undefined ? {} : { more: true }) },
    exitCode: EXIT_OK,
    logTarget: 'work:new',
  };
}
