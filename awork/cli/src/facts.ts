/**
 * What is known of a product: its Parts, and the Facts about them. A Fact is one sentence that is
 * true now. It stands on a Snap: exact lines of a file at a commit, or words that a person said.
 *
 * Nobody confirms a Fact with a Snap of a file: the lines prove it. When they are no longer in the
 * file, the Fact is shown as "to check". That is worked out in a clone at each read, and never
 * stored. Any person may add, renew and drop a Fact: it has no holder.
 */
import { createHash } from 'node:crypto';
import { MAX_CHARS, cloneOrRefuse, commitOf, findClone, pathInRepository, readLines, stillThere, type Clone } from './clone.ts';
import { RefusedWithWays, UsageError, WorkError, utcIso, type WorkClient } from './client.ts';
import type { CommandOutput } from './commands.ts';
import { resolveDayArg } from './day-arg.ts';
import { dayOf } from './day.ts';
import { EXIT_OK } from './verbs.ts';
import { assertNoSecret, oneFlag, parseFlags, runStep, slugifyWords, type ParsedFlags, type WorkWriteContext } from './work-write.ts';
import { normalizeAreaInput } from './work.ts';

export const FACT_VERBS = ['part', 'parts', 'fact', 'facts', 'snap'] as const;
export type FactVerb = (typeof FACT_VERBS)[number];

export function isFactVerb(word: string | undefined): boolean {
  return word !== undefined && (FACT_VERBS as readonly string[]).includes(word);
}

/** The verb for a Part, a Fact or a Snap that is named by its slug alone; null for every other word, which opens as before. */
export async function verbOfSlug(client: WorkClient, word: string): Promise<'part' | 'fact' | 'snap' | null> {
  const kind = /^(part|fact|snap)-/.exec(word)?.[1] as 'part' | 'fact' | 'snap' | undefined;
  if (!kind || !(await client.catalog()).some((q) => q.name === kind)) return null;
  return (await client.storedRows(kind, { slug: word })).length > 0 ? kind : null;
}

const PART_USAGE =
  'usage: awork part add "<name>" --area <area> [--does "<one line>"] | awork part <part> | awork part set <part> [--name "<name>"] [--does "<one line>"] [--gone yes|no] | awork part uses <part> <part> [--how "<for what>"] [--no-more] | awork part note <part> <idea|decision>';
const PARTS_USAGE = 'usage: awork parts [--area <area>]';
const PROOF = '(--file <path> --lines <12-14> [--at <commit|branch>] [--clone <folder>] | --said "<your exact words>" --where "<where all can read or heard it>" --on <YYYY-MM-DD|today|unknown>)';
const FACT_USAGE = `usage: awork fact add "<one sentence>" --about <part> [--about <part>] ${PROOF} [--replaces <fact> --why "<words>"] | awork fact <fact> | awork fact still <fact> ${PROOF} | awork fact about <fact> <part> | awork fact drop <fact> --why "<words>"`;
const FACTS_USAGE = 'usage: awork facts [--part <part>] [--to-check] [--at <commit|branch>] [--clone <folder>]';
const SNAP_USAGE = `usage: awork snap <snap> | awork snap add --for <idea|decision> ${PROOF}`;

interface PartRow { slug: string; name: string; does?: string; archived?: boolean; area: string }
interface UseRow { part: string; uses: string; how?: string }
interface FactRow { slug: string; name: string; checked_at: string; archived?: boolean; why_archived?: string }
interface FactOfPartRow { slug: string; name: string; checked_at: string; part: string }
export interface SnapRow {
  slug: string; text: string; place?: string; version: string; created_at: string;
  source: string; kind: 'file' | 'talk'; repository?: string; path?: string; where?: string;
  /** Whose words these are. Only a read of a few Snaps asks for it. */
  said_by?: string;
}
interface Named { slug: string; name: string }

/** `holds`: its lines are still in the file. `unknown`: nothing here can look. `said`: words of a person. */
export type FactState = 'holds' | 'to check' | 'unknown' | 'said';

/** The clone to look in, and the commit that it looks at. */
interface Look { clone: Clone; commit: string }

const slugIn = (kind: 'part' | 'fact' | 'snap', raw: string): string => {
  const word = raw.trim().toLowerCase();
  return word.startsWith(`${kind}-`) ? word : `${kind}-${word}`;
};
const digest = (...parts: string[]): string => createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 12);
const day = (at: string): string => (utcIso(at) ?? at).slice(0, 10);
const short = (snap: SnapRow): string => (snap.kind === 'file' ? snap.version.slice(0, 12) : snap.version);
/** The day of words that nobody can date is the day when they went in, and it says so. */
const ADDED = 'added ';
const snapLine = (snap: SnapRow): string =>
  [
    snap.kind === 'file' ? snap.path : snap.where,
    ...(snap.place ? [snap.place] : []),
    ...(snap.said_by ? [`words of ${snap.said_by}`] : []),
    `${snap.kind === 'file' ? 'at ' : snap.version.startsWith(ADDED) ? 'day not known, ' : 'on '}${short(snap)}`,
  ].join(', ');
const quoted = (text: string): string[] => text.split('\n').map((line) => `    | ${line}`);
/** A Snap as it is printed: where it stands, and its words. */
export const snapLines = (snap: SnapRow): string[] => [`  ${snap.slug}  ${snapLine(snap)}`, ...quoted(snap.text)];

async function withSpeakers(client: WorkClient, snaps: readonly SnapRow[]): Promise<SnapRow[]> {
  return Promise.all(snaps.map(async (snap) => {
    const [person] = snap.kind === 'file' ? [] : await client.storedRows<Named>('snap_person', { snap: snap.slug });
    return person ? { ...snap, said_by: person.slug } : snap;
  }));
}

/** What a decision or an idea stands on. A base of the shape before this one has no Snaps. */
export async function noteSnaps(client: WorkClient, note: string): Promise<SnapRow[]> {
  const has = (await client.catalog()).some((q) => q.name === 'note_snaps');
  return has ? withSpeakers(client, await client.storedRows<SnapRow>('note_snaps', { note })) : [];
}

function out(verb: string, lines: readonly string[], json: Record<string, unknown>, target = '-'): CommandOutput {
  return { text: lines.join('\n'), json: { verb, ...json }, exitCode: EXIT_OK, logTarget: target };
}

async function partOrRefuse(client: WorkClient, label: string, raw: string): Promise<PartRow> {
  const [part] = await client.storedRows<PartRow>('part', { slug: slugIn('part', raw) });
  if (part) return part;
  const all = await client.storedRows<PartRow>('parts');
  throw new WorkError(`awork ${label}: no Part "${raw}". Parts: ${all.map((p) => p.slug).join(', ') || 'none yet'}`);
}

async function factOrRefuse(client: WorkClient, label: string, raw: string): Promise<FactRow> {
  const [fact] = await client.storedRows<FactRow>('fact', { slug: slugIn('fact', raw) });
  if (!fact) throw new WorkError(`awork ${label}: no Fact "${raw}": awork facts`);
  return fact;
}

function assertHolds(label: string, fact: FactRow): void {
  if (fact.archived) throw new WorkError(`awork ${label}: ${fact.slug} no longer holds (${fact.why_archived ?? 'dropped'}).`);
}

async function noteOrRefuse(client: WorkClient, label: string, slug: string): Promise<Named> {
  const [note] = await client.storedRows<Named & { kind: string }>('note', { slug });
  if (!note || note.kind === 'remark') throw new WorkError(`awork ${label}: "${slug}" is no idea and no decision.`);
  return note;
}

/** The repositories of the products, as their Areas list them. */
async function repositories(client: WorkClient): Promise<string[]> {
  return (await client.storedRows<{ repos?: string[] }>('work_product_areas')).flatMap((a) => a.repos ?? []);
}

/** Where to look whether the lines are still there: only when this folder, or the named one, is a clone. */
async function look(client: WorkClient, label: string, { flags, bools }: ParsedFlags): Promise<Look | null> {
  const folder = oneFlag(flags, '--clone');
  const at = oneFlag(flags, '--at');
  const repos = await repositories(client);
  const asked = folder !== undefined || at !== undefined || bools.has('--to-check');
  const clone = asked ? cloneOrRefuse(label, folder ?? process.cwd(), repos) : findClone(process.cwd(), repos);
  if (!clone) return null;
  const commit = commitOf(clone, at);
  if (!commit && asked) throw new WorkError(`awork ${label}: this clone does not know the commit ${at ?? 'of the default branch'}: git fetch ${clone.remote}`);
  return commit ? { clone, commit } : null;
}

/** The newest Snap says it: an older one stays beside it for the record. */
export function stateOf(snaps: readonly SnapRow[], where: Look | null): FactState {
  const [newest] = snaps;
  if (newest && newest.kind !== 'file') return 'said';
  if (!where || !newest?.path || newest.repository !== where.clone.repository) return 'unknown';
  const there = stillThere(where.clone, where.commit, newest.path, newest.text);
  return there === null ? 'unknown' : there ? 'holds' : 'to check';
}

/** `unknown` has a mark only beside facts that were compared: else one line at the end says it for all. */
const mark = (state: FactState, where: Look | null, snap?: SnapRow): string => {
  if (state === 'to check') return '  [TO CHECK: its lines are no longer in the file]';
  if (state === 'unknown' && where) return `  [not compared: this clone does not hold it${snap?.repository && snap.repository !== where.clone.repository ? `, it is in ${snap.repository}` : ''}]`;
  return '';
};
const lookedLine = (where: Look | null, repos: readonly string[]): string =>
  where
    ? `Compared with ${where.clone.repository} at ${where.commit.slice(0, 12)}, as far as this clone was fetched.`
    : `Not compared with the code: run it in a clone of ${repos.join(' or ') || 'the repository'}, or add --clone <folder>.`;

interface KnownFact { slug: string; name: string; checked_at: string; parts: string[]; state: FactState; snaps: SnapRow[] }

/** Every Fact that holds, with its Parts, its Snaps and its state. */
/** The Facts, each with its state. With `part`, only those about it: the state costs two calls of git for each. */
async function knownFacts(client: WorkClient, where: Look | null, part?: string): Promise<KnownFact[]> {
  const [rows, snaps] = await Promise.all([
    client.storedRows<FactOfPartRow>('facts'),
    client.storedRows<SnapRow & { fact: string }>('fact_snaps_all'),
  ]);
  const facts = new Map<string, KnownFact>();
  for (const { slug, name, checked_at, part } of rows) {
    const known = facts.get(slug);
    if (known) known.parts.push(part);
    else facts.set(slug, { slug, name, checked_at, parts: [part], state: 'unknown', snaps: snaps.filter((s) => s.fact === slug) });
  }
  const wanted = [...facts.values()].filter((f) => part === undefined || f.parts.includes(part));
  for (const fact of wanted) fact.state = stateOf(fact.snaps, where);
  return wanted;
}

const factLines = (fact: KnownFact, where: Look | null): string[] => [
  `  ${fact.slug}  ${fact.name}${mark(fact.state, where, fact.snaps[0])}`,
  ...fact.snaps.slice(0, 1).map((s) => `    ${snapLine(s)}`),
];
const factJson = ({ snaps, ...fact }: KnownFact): Record<string, unknown> => ({ ...fact, snap: snaps[0] });

// ── The proof: a Snap, and its Source ───────────────────────────────────────

const PROOF_FLAGS = ['--file', '--lines', '--at', '--clone', '--said', '--where', '--on'];

/** Reads the proof that the flags name, and gives the slug of its Snap: the same proof is one Snap. */
async function ensureSnap(ctx: WorkWriteContext, label: string, usage: string, { flags }: ParsedFlags): Promise<SnapRow> {
  const [file, lines, at, folder, said, where, on] = PROOF_FLAGS.map((name) => oneFlag(flags, name)?.trim());
  const isFile = file !== undefined && lines !== undefined && said === undefined && where === undefined && on === undefined;
  const isSaid = said !== undefined && where !== undefined && on !== undefined && file === undefined && lines === undefined && at === undefined && folder === undefined;
  if (isFile === isSaid) throw new UsageError(usage);

  let source: { slug: string; kind: 'file' | 'talk'; repository: string | null; path: string | null; where: string | null };
  let snap: { text: string; place: string | null; version: string };
  if (isFile) {
    const clone = cloneOrRefuse(label, folder ?? process.cwd(), await repositories(ctx.client));
    const name = pathInRepository(label, file);
    snap = readLines(label, clone, name, lines, at);
    source = { slug: `src-${digest(clone.repository, name)}`, kind: 'file', repository: clone.repository, path: name, where: null };
  } else {
    const version = on!.toLowerCase() === 'unknown' ? `${ADDED}${dayOf(ctx.now)}` : resolveDayArg(on!, ctx.now, { verbLabel: `awork ${label}`, flagName: '--on', allowedKeywords: ['today', 'yesterday'], usage });
    if (said!.length > MAX_CHARS) throw new WorkError(`awork ${label}: a Snap is the exact part: at most ${MAX_CHARS} characters.`);
    snap = { text: said!, place: null, version };
    source = { slug: `src-${digest('talk', where!, version)}`, kind: 'talk', repository: null, path: null, where: where! };
  }
  assertNoSecret(`awork ${label}`, [snap.text], ctx.secretTokens);

  const slug = `snap-${digest(source.slug, snap.version, snap.place ?? '', snap.text, isSaid ? ctx.me.slug : '')}`;
  const read = async (): Promise<SnapRow | undefined> => (await ctx.client.storedRows<SnapRow>('snap', { slug }))[0];
  await ctx.client.atOnce(async (now) => {
    if ((await ctx.client.storedRows('source', { slug: source.slug })).length === 0) await ctx.client.invokeMutation('add_source', source, now);
  });
  await ctx.client.atOnce(async (now) => {
    if (await read()) return;
    const params = { slug, ...snap, source: source.slug };
    if (isSaid) await ctx.client.invokeMutation('add_snap_of_words', { ...params, person: ctx.me.slug }, now);
    else await ctx.client.invokeMutation('add_snap', params, now);
  });
  return { ...(await read())!, ...(isSaid ? { said_by: ctx.me.slug } : {}) };
}

// ── awork part, awork parts ─────────────────────────────────────────────────

async function addPart(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--area', '--does']));
  const [name, does, areaRaw] = [positionals[0]?.trim(), oneFlag(flags, '--does')?.trim(), oneFlag(flags, '--area')];
  if (positionals.length !== 1 || !name || does === '' || !areaRaw) throw new UsageError(PART_USAGE);
  const areas = await ctx.client.storedRows<Named>('work_product_areas');
  const area = areas.find((a) => a.slug === normalizeAreaInput(areaRaw));
  if (!area) throw new WorkError(`awork part add: unknown Area "${areaRaw}". Areas: ${areas.map((a) => a.slug).join(', ')}`);
  const slug = `part-${slugifyWords(name)}`;
  await ctx.client.atOnce(async (now) => {
    if ((await ctx.client.storedRows('part', { slug })).length > 0) throw new WorkError(`awork part add: ${slug} is there already: awork ${slug}`);
    await ctx.client.invokeMutation('add_part', { slug, name, does: does ?? null, area: area.slug }, now);
  });
  return out('part_add', [`added ${slug} in ${area.slug}: ${name}${does ? `: ${does}` : ''}`], { slug, name, does: does ?? null, area: area.slug }, slug);
}

async function setPart(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--name', '--does', '--gone']));
  const gone = oneFlag(flags, '--gone');
  if (positionals.length !== 1 || flags.size === 0 || (gone !== undefined && gone !== 'yes' && gone !== 'no')) throw new UsageError(PART_USAGE);
  const set = await ctx.client.atOnce(async (now) => {
    const part = await partOrRefuse(ctx.client, 'part set', positionals[0]!);
    const next = {
      slug: part.slug,
      name: oneFlag(flags, '--name')?.trim() ?? part.name,
      does: oneFlag(flags, '--does')?.trim() ?? part.does ?? null,
      archived: (gone === undefined ? part.archived === true : gone === 'yes') || null,
    };
    if (!next.name || next.does === '') throw new UsageError(PART_USAGE);
    await ctx.client.invokeMutation('set_part', next, now);
    return next;
  });
  return out('part_set', [`set ${set.slug}: ${set.name}${set.does ? `: ${set.does}` : ''}${set.archived ? ' (gone)' : ''}`], set, set.slug);
}

async function setUses(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, bools, positionals } = parseFlags(args, new Set(['--how']), new Set(['--no-more']));
  const how = oneFlag(flags, '--how')?.trim() ?? null;
  const remove = bools.has('--no-more');
  if (positionals.length !== 2 || (remove && how)) throw new UsageError(PART_USAGE);
  const part = await partOrRefuse(ctx.client, 'part uses', positionals[0]!);
  const uses = await partOrRefuse(ctx.client, 'part uses', positionals[1]!);
  if (part.slug === uses.slug) throw new WorkError('awork part uses: a Part does not use itself.');
  await ctx.client.atOnce(async (now) => {
    const link = (await ctx.client.storedRows<UseRow>('part_uses')).find((u) => u.part === part.slug && u.uses === uses.slug);
    if (Boolean(link) !== remove) throw new WorkError(`awork part uses: ${part.slug} ${remove ? 'does not use' : 'uses'} ${uses.slug} already.`);
    await ctx.client.invokeMutation(remove ? 'unlink_part_uses' : 'link_part_uses', { part: part.slug, uses: uses.slug, ...(remove ? {} : { how }) }, now);
  });
  return out('part_uses', [`${part.slug} ${remove ? 'no longer uses' : 'uses'} ${uses.slug}${how ? ` (${how})` : ''}`], { part: part.slug, uses: uses.slug, how, removed: remove }, part.slug);
}

async function notePart(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args.length !== 2) throw new UsageError(PART_USAGE);
  const part = await partOrRefuse(ctx.client, 'part note', args[0]!);
  const note = await noteOrRefuse(ctx.client, 'part note', args[1]!);
  const notes = await ctx.client.storedRows<Named>('part_notes', { part: part.slug });
  if (!notes.some((n) => n.slug === note.slug)) await ctx.client.invokeMutation('link_note_about_part', { note: note.slug, part: part.slug });
  return out('part_note', [`${note.slug} is about ${part.slug}`], { part: part.slug, note: note.slug }, part.slug);
}

async function showPart(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(['--at', '--clone']));
  if (parsed.positionals.length !== 1) throw new UsageError(PART_USAGE);
  const [part, where, repos] = await Promise.all([partOrRefuse(client, 'part', parsed.positionals[0]!), look(client, 'part', parsed), repositories(client)]);
  const [links, notes, known] = await Promise.all([
    client.storedRows<UseRow>('part_uses'),
    client.storedRows<Named & { kind: string }>('part_notes', { part: part.slug }),
    knownFacts(client, where, part.slug),
  ]);
  const uses = links.filter((l) => l.part === part.slug);
  const usedBy = links.filter((l) => l.uses === part.slug);
  const facts = known.filter((f) => f.parts.includes(part.slug));
  const way = (slug: string, how?: string): string => `${slug}${how ? ` (${how})` : ''}`;
  const lines = [
    `${part.slug}  Part  ${part.name}${part.archived ? '  [gone]' : ''}`,
    `  product: ${part.area}`,
    ...(part.does ? [`  does: ${part.does}`] : []),
    ...(uses.length > 0 ? [`  uses: ${uses.map((l) => way(l.uses, l.how)).join(', ')}`] : []),
    ...(usedBy.length > 0 ? [`  used by: ${usedBy.map((l) => way(l.part, l.how)).join(', ')}`] : []),
    '',
    facts.length > 0 ? `Facts (${facts.length})` : 'No facts yet: awork fact add "<one sentence>" --about ' + part.slug + ' --file <path> --lines <12-14>',
    ...facts.flatMap((f) => factLines(f, where)),
    ...(notes.length > 0 ? ['', 'Decisions and ideas', ...notes.map((n) => `  ${n.slug}  [${n.kind}]  ${n.name}`)] : []),
    ...(facts.length > 0 ? ['', lookedLine(where, repos)] : []),
  ];
  return out('part', lines, { ...part, uses, used_by: usedBy, facts: facts.map(factJson), notes, compared_with: where?.commit ?? null }, part.slug);
}

async function listParts(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--area']));
  if (positionals.length > 0) throw new UsageError(PARTS_USAGE);
  const areaRaw = oneFlag(flags, '--area');
  const [all, links, facts] = await Promise.all([
    client.storedRows<PartRow>('parts'),
    client.storedRows<UseRow>('part_uses'),
    client.storedRows<FactOfPartRow>('facts'),
  ]);
  const parts = all.filter((p) => !p.archived && (areaRaw === undefined || p.area === normalizeAreaInput(areaRaw)));
  const rows = parts.map((p) => ({ ...p, uses: links.filter((l) => l.part === p.slug), facts: facts.filter((f) => f.part === p.slug).length }));
  const lines = rows.flatMap((p) => [
    `${p.slug}  ${p.name}${p.does ? `: ${p.does}` : ''}  (${p.facts === 1 ? '1 fact' : `${p.facts} facts`})`,
    ...p.uses.map((l) => `  uses ${l.uses}${l.how ? `: ${l.how}` : ''}`),
  ]);
  return out('parts', lines.length > 0 ? lines : ['No Parts yet: awork part add "<name>" --area <area> --does "<one line>"'], { parts: rows });
}

// ── awork fact, awork facts ─────────────────────────────────────────────────

async function addFact(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(['--about', '--replaces', '--why', ...PROOF_FLAGS]));
  const { flags, positionals } = parsed;
  const [name, abouts, oldRaw, why] = [positionals[0]?.trim(), flags.get('--about') ?? [], oneFlag(flags, '--replaces'), oneFlag(flags, '--why')?.trim()];
  if (positionals.length !== 1 || !name || abouts.length === 0 || (oldRaw === undefined) !== (why === undefined)) throw new UsageError(FACT_USAGE);
  const parts: string[] = [];
  for (const raw of abouts) {
    const { slug } = await partOrRefuse(ctx.client, 'fact add', raw);
    if (!parts.includes(slug)) parts.push(slug);
  }
  const old = oldRaw === undefined ? null : await factOrRefuse(ctx.client, 'fact add', oldRaw);
  const same = async (): Promise<void> => {
    if (old) assertHolds('fact add', (await factOrRefuse(ctx.client, 'fact add', old.slug)));
    const there = (await ctx.client.storedRows<FactOfPartRow>('facts')).find((f) => f.name.toLowerCase() === name.toLowerCase());
    if (there) throw new RefusedWithWays([`awork fact add: this sentence is there already: ${there.slug}`, `When it has a newer proof: awork fact still ${there.slug} --file <path> --lines <12-14>`]);
  };
  await same();
  const snap = await ensureSnap(ctx, 'fact add', FACT_USAGE, parsed);
  const base = `fact-${slugifyWords(name, 6)}`;
  const slug = await ctx.client.atOnce(async (now) => {
    await same();
    let free = base;
    for (let n = 2; (await ctx.client.storedRows('fact', { slug: free })).length > 0; n += 1) free = `${base}-${n}`;
    const params = { slug: free, name, part: parts[0]!, snap: snap.slug, person: ctx.me.slug };
    if (old) await ctx.client.invokeMutation('add_fact_in_place_of', { ...params, old: old.slug, why }, now);
    else await ctx.client.invokeMutation('add_fact', params, now);
    return free;
  });
  const completed = [`added ${slug} about ${parts[0]}`];
  for (const part of parts.slice(1)) await runStep(completed, `awork fact about ${slug} ${part}`, () => ctx.client.invokeMutation('link_fact_about_part', { fact: slug, part }));
  const lines = [`added ${slug} about ${parts.join(', ')}: ${name}`, `  ${snapLine(snap)}`, ...quoted(snap.text), ...(old ? [`it replaces ${old.slug}`] : [])];
  return out('fact_add', lines, { slug, name, about: parts, snap, replaces: old?.slug ?? null }, slug);
}

async function factStill(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(PROOF_FLAGS));
  if (parsed.positionals.length !== 1) throw new UsageError(FACT_USAGE);
  const fact = await factOrRefuse(ctx.client, 'fact still', parsed.positionals[0]!);
  assertHolds('fact still', fact);
  const snap = await ensureSnap(ctx, 'fact still', FACT_USAGE, parsed);
  await ctx.client.atOnce(async (now) => {
    assertHolds('fact still', await factOrRefuse(ctx.client, 'fact still', fact.slug));
    if ((await ctx.client.storedRows<SnapRow>('fact_snaps', { fact: fact.slug })).some((s) => s.slug === snap.slug)) {
      throw new WorkError(`awork fact still: ${fact.slug} stands on this Snap already.`);
    }
    await ctx.client.invokeMutation('add_fact_snap', { fact: fact.slug, snap: snap.slug }, now);
  });
  return out('fact_still', [`${fact.slug} is still true: ${fact.name}`, `  ${snapLine(snap)}`, ...quoted(snap.text)], { slug: fact.slug, snap }, fact.slug);
}

async function factAbout(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  if (args.length !== 2) throw new UsageError(FACT_USAGE);
  const fact = await factOrRefuse(ctx.client, 'fact about', args[0]!);
  const part = await partOrRefuse(ctx.client, 'fact about', args[1]!);
  const about = await ctx.client.storedRows<Named>('fact_parts', { fact: fact.slug });
  if (!about.some((p) => p.slug === part.slug)) await ctx.client.invokeMutation('link_fact_about_part', { fact: fact.slug, part: part.slug });
  return out('fact_about', [`${fact.slug} is about ${part.slug}`], { slug: fact.slug, part: part.slug }, fact.slug);
}

async function dropFact(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const { flags, positionals } = parseFlags(args, new Set(['--why']));
  const why = oneFlag(flags, '--why')?.trim();
  if (positionals.length !== 1 || !why) throw new UsageError(FACT_USAGE);
  const slug = await ctx.client.atOnce(async (now) => {
    const fact = await factOrRefuse(ctx.client, 'fact drop', positionals[0]!);
    assertHolds('fact drop', fact);
    await ctx.client.invokeMutation('archive_fact', { slug: fact.slug, why }, now);
    return fact.slug;
  });
  return out('fact_drop', [`${slug} no longer holds: ${why}`], { slug, why }, slug);
}

async function showFact(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(['--at', '--clone']));
  if (parsed.positionals.length !== 1) throw new UsageError(FACT_USAGE);
  const [fact, where, repos] = await Promise.all([factOrRefuse(client, 'fact', parsed.positionals[0]!), look(client, 'fact', parsed), repositories(client)]);
  const of = { fact: fact.slug };
  const [parts, snaps, [by], older, newer] = await Promise.all([
    client.storedRows<Named>('fact_parts', of),
    client.storedRows<SnapRow>('fact_snaps', of).then((rows) => withSpeakers(client, rows)),
    client.storedRows<Named>('fact_person', of),
    client.storedRows<Named>('fact_replaces', of),
    client.storedRows<Named>('fact_replaced_by', of),
  ]);
  const state = fact.archived ? null : stateOf(snaps, where);
  const lines = [
    `${fact.slug}  Fact  ${fact.name}${state ? mark(state, where, snaps[0]) : ''}`,
    ...(fact.archived ? [`  no longer holds: ${fact.why_archived ?? 'dropped'}`] : []),
    `  about: ${parts.map((p) => p.slug).join(', ')}`,
    `  added by: ${by?.slug ?? 'not known'}, last looked at on ${day(fact.checked_at)}`,
    ...older.map((f) => `  replaces: ${f.slug}  ${f.name}`),
    ...newer.map((f) => `  replaced by: ${f.slug}  ${f.name}`),
    ...snaps.flatMap((s) => ['', ...snapLines(s)]),
    ...(state === null || state === 'said' ? [] : ['', lookedLine(where, repos)]),
  ];
  return out('fact', lines, { ...fact, state, about: parts, by, replaces: older, replaced_by: newer, snaps, compared_with: where?.commit ?? null }, fact.slug);
}

async function listFacts(client: WorkClient, args: readonly string[]): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(['--part', '--at', '--clone']), new Set(['--to-check']));
  if (parsed.positionals.length > 0) throw new UsageError(FACTS_USAGE);
  const partRaw = oneFlag(parsed.flags, '--part');
  const part = partRaw === undefined ? null : await partOrRefuse(client, 'facts', partRaw);
  const [where, repos] = await Promise.all([look(client, 'facts', parsed), repositories(client)]);
  const toCheck = parsed.bools.has('--to-check');
  const known = await knownFacts(client, where, part?.slug);
  const facts = toCheck ? known.filter((f) => f.state === 'to check') : known;
  const unknown = known.filter((f) => f.state === 'unknown');
  const lines = [
    ...(facts.length > 0 ? facts.flatMap((f) => factLines(f, where)) : [toCheck ? 'No fact to check.' : 'No facts yet.']),
    ...(toCheck && unknown.length > 0 ? ['', `Not compared (${unknown.length}):`, ...unknown.flatMap((f) => factLines(f, where))] : []),
    ...(known.length > 0 ? ['', lookedLine(where, repos)] : []),
  ];
  return out('facts', lines, { facts: facts.map(factJson), not_compared: unknown.map((f) => f.slug), compared_with: where?.commit ?? null });
}

// ── awork snap ──────────────────────────────────────────────────────────────

async function addSnap(args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const parsed = parseFlags(args, new Set(['--for', ...PROOF_FLAGS]));
  const target = oneFlag(parsed.flags, '--for');
  if (parsed.positionals.length > 0 || !target) throw new UsageError(SNAP_USAGE);
  const note = await noteOrRefuse(ctx.client, 'snap add', target);
  const snap = await ensureSnap(ctx, 'snap add', SNAP_USAGE, parsed);
  const there = await ctx.client.storedRows<SnapRow>('note_snaps', { note: note.slug });
  if (!there.some((s) => s.slug === snap.slug)) await ctx.client.invokeMutation('link_note_from_snap', { note: note.slug, snap: snap.slug });
  return out('snap_add', [`${note.slug} stands on ${snap.slug}`, `  ${snapLine(snap)}`, ...quoted(snap.text)], { note: note.slug, snap }, note.slug);
}

async function showSnap(client: WorkClient, raw: string): Promise<CommandOutput> {
  const [snap] = await client.storedRows<SnapRow>('snap', { slug: slugIn('snap', raw) });
  if (!snap) throw new WorkError(`awork snap: no Snap "${raw}".`);
  const of = { snap: snap.slug };
  const [[person], facts, notes] = await Promise.all([
    client.storedRows<Named>('snap_person', of),
    client.storedRows<Named>('snap_facts', of),
    client.storedRows<Named>('snap_notes', of),
  ]);
  const lines = [
    `${snap.slug}  Snap  ${snapLine(snap)}`,
    ...(snap.repository ? [`  repository: ${snap.repository}`] : []),
    ...(person ? [`  said by: ${person.slug}`] : []),
    ...quoted(snap.text),
    ...[...facts, ...notes].map((x) => `  proves: ${x.slug}  ${x.name}`),
  ];
  return out('snap', lines, { ...snap, said_by: person?.slug ?? null, proves: [...facts, ...notes].map((x) => x.slug) }, snap.slug);
}

export async function dispatchFacts(verb: string, args: readonly string[], ctx: WorkWriteContext): Promise<CommandOutput> {
  const [sub, ...rest] = args;
  assertNoSecret('awork', args, ctx.secretTokens);
  switch (verb) {
    case 'parts':
      return listParts(ctx.client, args);
    case 'facts':
      return listFacts(ctx.client, args);
    case 'part':
      if (sub === 'add') return addPart(rest, ctx);
      if (sub === 'set') return setPart(rest, ctx);
      if (sub === 'uses') return setUses(rest, ctx);
      if (sub === 'note') return notePart(rest, ctx);
      return showPart(ctx.client, args);
    case 'fact':
      if (sub === 'add') return addFact(rest, ctx);
      if (sub === 'still') return factStill(rest, ctx);
      if (sub === 'about') return factAbout(rest, ctx);
      if (sub === 'drop') return dropFact(rest, ctx);
      return showFact(ctx.client, args);
    case 'snap':
      if (sub === 'add') return addSnap(rest, ctx);
      if (args.length !== 1) throw new UsageError(SNAP_USAGE);
      return showSnap(ctx.client, sub!);
  }
  throw new UsageError(FACTS_USAGE);
}
