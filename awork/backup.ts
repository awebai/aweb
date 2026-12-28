/**
 * The export and the restore of a whole base. `export.sh` and `restore.sh` start it, and say
 * what each one needs. It prints counts and names of kinds only, never a text or a key.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { gunzipSync, gzipSync } from 'node:zlib';
import { unsafeAddress } from './cli/src/env.ts';
import { printable } from './cli/src/plain.ts';

const HTTP_API = '0.14';
const GRAPH = process.env.AWORK_GRAPH || 'work';

class Refused extends Error {}

const refuse = (why: string): never => {
  throw new Refused(why);
};

const KEYS_REFUSED = 'After ten refused keys the server blocks your address for 15 minutes.';
const MAYBE_BLOCKED = 'If a key of yours was refused several times before this, your address may be blocked for 15 minutes.';

/** The rows of each kind that has any, by its name. */
type Counts = Map<string, number>;

const total = (counts: Counts): number => [...counts.values()].reduce((sum, n) => sum + n, 0);

function printCounts(counts: Counts): void {
  for (const [kind, n] of [...counts].sort(([a], [b]) => a.localeCompare(b))) console.log(`  ${String(n).padStart(6)}  ${kind}`);
}

/** The kinds whose counts are not the same, in words. */
function differences(wanted: Counts, found: Counts): string[] {
  return [...new Set([...wanted.keys(), ...found.keys()])]
    .filter((kind) => wanted.get(kind) !== found.get(kind))
    .map((kind) => `${kind}: ${wanted.get(kind) ?? 0} wanted, ${found.get(kind) ?? 0} found`);
}

// ── What a base and a file hold ──────────────────────────────────────────────

interface Snapshot {
  graph_manifest_version: number;
  datasets: { type_name: string; entity_count: number }[];
}

/** What the base says about itself: each kind that it knows, and the rows of each. */
function countsOf(snapshot: Snapshot): { known: Set<string>; counts: Counts } {
  if (!Array.isArray(snapshot?.datasets) || snapshot.datasets.length === 0) refuse('the base does not say what it holds.');
  return {
    known: new Set(snapshot.datasets.map((d) => d.type_name)),
    counts: new Map(snapshot.datasets.filter((d) => d.entity_count > 0).map((d) => [d.type_name, d.entity_count])),
  };
}

/** The rows of an export: one JSON object on each line, and a whole last line. */
function countsInRows(rows: string): Counts {
  if (!rows.endsWith('\n')) refuse('the last row is cut, or there is none.');
  const counts: Counts = new Map();
  for (const [i, line] of rows.slice(0, -1).split('\n').entries()) {
    let kind: unknown;
    try {
      const row = JSON.parse(line) as { type?: unknown; edge?: unknown } | null;
      kind = row?.type ?? row?.edge;
    } catch {
      // Said below, without the parser's words: they can hold a part of the text.
    }
    if (typeof kind !== 'string') return refuse(`row ${i + 1} is no row of a base.`);
    counts.set(kind, (counts.get(kind) ?? 0) + 1);
  }
  return counts;
}

function unpack(packed: Buffer): string {
  try {
    return gunzipSync(packed).toString('utf8');
  } catch {
    return refuse('the file is no whole gzip: it is empty, cut or broken.');
  }
}

// ── Keys, and the encryption ─────────────────────────────────────────────────

/** A file that a setting names, when it is a plain file and nobody else has one of the rights `closed`. */
function fileOf(setting: string, closed: number, rule: string): string | undefined {
  const file = process.env[setting];
  if (!file) return undefined;
  if (!existsSync(file)) refuse(`${setting} names no file.`);
  const stat = lstatSync(file);
  if (!stat.isFile() || (stat.mode & closed) !== 0) refuse(`${setting} must be a plain file ${rule}.`);
  return file;
}

const ownerOnly = (setting: string): string | undefined => fileOf(setting, 0o077, 'of mode 600');

const NO_AGE = 'the program age does not run: it takes age 1.4.0 or later on the PATH.';

/** `age`, which takes its input and gives its output in memory: it writes no file. */
function age(args: string[], input?: Buffer): { ok: boolean; out: Buffer; err: string } {
  const ran = spawnSync('age', args, { input, maxBuffer: 2 ** 31, env: { PATH: process.env.PATH } });
  // With an answer it ran: it can end before it has read all of its input.
  if (ran.status === null) refuse(NO_AGE);
  return { ok: ran.status === 0, out: ran.stdout, err: ran.stderr.toString('utf8') };
}

/** The public lines (`age1…`) of the holders, who are the only ones that can open an export. */
function holders(): string[] | undefined {
  const setting = 'AWORK_EXPORT_RECIPIENTS_FILE';
  // Who can add a line to this file can read each later export.
  const file = fileOf(setting, 0o022, 'that only its owner can change');
  if (!file) return undefined;
  const keys = new Set<string>();
  for (const [i, line] of readFileSync(file, 'utf8').split('\n').entries()) {
    const key = line.trim();
    if (key === '' || key.startsWith('#')) continue;
    // Without the line itself: it can be a private key.
    if (!/^age1[a-z0-9]+$/.test(key)) refuse(`${setting}: line ${i + 1} is no public line of age (age1…).`);
    keys.add(key);
  }
  if (keys.size === 0) refuse(`${setting} holds no public line of age (age1…).`);
  return [...keys];
}

const ENCRYPTED = Buffer.from('age-encryption.org/');

function decrypt(file: string): Buffer {
  if (!existsSync(file)) refuse(`there is no file ${file}`);
  const bytes = readFileSync(file);
  if (!bytes.subarray(0, ENCRYPTED.length).equals(ENCRYPTED)) return bytes;
  const identity = ownerOnly('AWORK_RESTORE_IDENTITY_FILE');
  if (!identity) return refuse('the file is encrypted: set AWORK_RESTORE_IDENTITY_FILE (a file of mode 600 with the private key of one of its holders).');
  if (!age(['--version']).ok) refuse(NO_AGE);
  const { ok, out, err } = age(['--decrypt', '--identity', identity], bytes);
  if (ok) return out;
  if (err.includes('no identity matched')) refuse('this private key does not open the file: it is not the key of one of its holders.');
  return refuse('age cannot open the file: it is cut or broken, or AWORK_RESTORE_IDENTITY_FILE holds no private key of age.');
}

// ── Export, from the running server ──────────────────────────────────────────

/** The key of the export: from the environment, or from a file that only its owner can read. */
function exportKey(): string {
  const file = process.env.AWORK_EXPORT_KEY ? undefined : ownerOnly('AWORK_EXPORT_KEY_FILE');
  const key = (file ? readFileSync(file, 'utf8') : process.env.AWORK_EXPORT_KEY)?.trim();
  if (!key) return refuse('set AWORK_EXPORT_KEY_FILE (a file of mode 600 with the key of act-export) or AWORK_EXPORT_KEY.');
  if (!/^[\x21-\x7e]+$/.test(key)) refuse('the key of the export must be one word.');
  return key;
}

const TURNS = 10;

async function exportBase(target: string, notEncrypted: boolean): Promise<void> {
  const keys = holders();
  if (notEncrypted && keys) refuse('it is one of the two: AWORK_EXPORT_RECIPIENTS_FILE or --not-encrypted.');
  if (!notEncrypted && !keys) {
    refuse('set AWORK_EXPORT_RECIPIENTS_FILE (a file with one public line of age, age1…, for each holder). Only --not-encrypted writes a file that everybody who gets it can read.');
  }
  const ending = keys ? '.jsonl.gz.age' : '.jsonl.gz';
  if (!target.endsWith(ending)) refuse(`the name of the new file must end with ${ending}`);
  if (keys && !age(['--version']).ok) refuse(NO_AGE);
  const url = (process.env.AWORK_URL ?? '').replace(/\/+$/, '');
  if (!url) refuse('set AWORK_URL to the address of the server.');
  const unsafe = unsafeAddress(url);
  if (unsafe) refuse(unsafe);
  if (existsSync(target)) refuse(`${target} is there already; an export writes over nothing.`);
  const key = exportKey();
  const started = performance.now();

  const ask = async (route: string, body?: object): Promise<Response> => {
    let res: Response;
    try {
      res = await fetch(`${url}/graphs/${GRAPH}/${route}`, {
        method: body ? 'POST' : 'GET',
        headers: { 'Omnigraph-Http-Api': HTTP_API, 'content-type': 'application/json', authorization: `Bearer ${key}` },
        ...(body ? { body: JSON.stringify(body) } : {}),
        // Another address would get the key.
        redirect: 'error',
        signal: AbortSignal.timeout(600_000),
      });
    } catch {
      return refuse(`the server does not answer.\n${MAYBE_BLOCKED}`);
    }
    if (res.status === 401) refuse(`the server does not know this key.\n${KEYS_REFUSED}`);
    if (res.status === 403) refuse('this key may not export: it takes the key of act-export.');
    return res;
  };
  const snapshot = async (): Promise<Snapshot> => {
    const res = await ask('snapshot?branch=main');
    return res.ok ? ((await res.json()) as Snapshot) : refuse(`the server gives no counts (HTTP ${res.status}).\n${MAYBE_BLOCKED}`);
  };

  for (let turn = 1; ; turn += 1) {
    if (turn > TURNS) refuse('the base changed in each of the tries, or the server was busy; run it again.');
    if (turn > 1) await sleep(200 + Math.random() * 800);
    // The export is one state of the base, but it does not say which. It is the state of the counts
    // when nothing was written from before the first count until after the export.
    const before = await snapshot();
    const res = await ask('export', { branch: 'main' });
    // The server makes one export at a time.
    if (res.status === 413 || res.status === 429) continue;
    if (!res.ok) refuse(`the server gives no export (HTTP ${res.status}).\n${MAYBE_BLOCKED}`);
    let rows: string;
    try {
      rows = Buffer.from(await res.arrayBuffer()).toString('utf8');
    } catch {
      return refuse('the export stopped before its end.');
    }
    if ((await snapshot()).graph_manifest_version !== before.graph_manifest_version) continue;

    const { counts } = countsOf(before);
    if (total(counts) === 0) refuse('the base is empty: there is nothing to export.');
    let bytes: Buffer = gzipSync(rows);
    // Before the encryption: after it, nobody here can look into the file. Up to there the rows are
    // in memory only, so an export that stops leaves no text on the disk.
    const wrong = differences(counts, countsInRows(unpack(bytes)));
    if (wrong.length > 0) refuse(`the export is not whole. ${wrong.join('; ')}`);
    if (keys) {
      const ran = age(['--encrypt', ...keys.flatMap((key) => ['--recipient', key])], bytes);
      // It knows the public lines only, so its words hold no secret and no text of the base.
      if (!ran.ok) {
        const lines = ran.err.split('\n');
        refuse(`the export is not encrypted, and no file is written. ${lines.find((line) => line.startsWith('age: error: ')) ?? lines[0]}`);
      }
      bytes = ran.out;
    }
    const part = `${target}.part-${process.pid}`;
    try {
      writeFileSync(part, bytes, { mode: 0o600, flag: 'wx' });
      if (!readFileSync(part).equals(bytes)) refuse('the file on the disk is not what was written.');
      renameSync(part, target);
    } finally {
      rmSync(part, { force: true });
    }
    printCounts(counts);
    console.log(
      `Exported ${total(counts)} rows, whole, ${keys ? `encrypted for ${keys.length} holder${keys.length === 1 ? '' : 's'}` : 'NOT encrypted'}, in ${((performance.now() - started) / 1000).toFixed(1)} s: ${target} (${lstatSync(target).size} bytes)`,
    );
    return;
  }
}

// ── Restore, into the folder of an empty base ────────────────────────────────

function restoreBase(file: string, base: string, work: string): void {
  const admin = process.env.AWORK_ADMIN;
  if (!admin) return refuse('set AWORK_ADMIN to the actor of an admin (graph/policies), for example act-admin-ana.');
  const omnigraph = (...args: string[]): { ok: boolean; out: string; err: string } => {
    const ran = spawnSync('omnigraph', args, {
      encoding: 'utf8',
      maxBuffer: 2 ** 28,
      // Nothing of the person who runs this: no settings, no key.
      env: { PATH: process.env.PATH, HOME: work, OMNIGRAPH_HOME: work },
    });
    if (ran.error) refuse('the program omnigraph does not start.');
    return { ok: ran.status === 0, out: ran.stdout, err: ran.stderr };
  };
  /** The engine's name for a fault. The rest of its words can hold a text of the base. */
  const fault = ({ out, err }: { out: string; err: string }): string =>
    /\[[a-z_]+\]|resource limit exceeded|unknown (?:node|edge) type|@\w+ violation on \w+/.exec(`${err}\n${out}`)?.[0] ?? 'its words are not shown';
  const json = <T>(...args: string[]): T => {
    const ran = omnigraph(...args, '--target', base, '--json');
    if (!ran.ok) refuse(`${base} cannot be read as a base (${fault(ran)}).`);
    return JSON.parse(ran.out) as T;
  };
  const holds = () => countsOf(json<Snapshot>('snapshot', '--graph', GRAPH, '--branch', 'main'));

  /**
   * A direct write takes the lock of the base and keeps it. After a good one, exactly that lock is
   * freed. After a bad one it stays: the base can hold a part of the write, and no server may start.
   */
  const write = (what: string, ...args: string[]): void => {
    const ran = omnigraph(...args, '--target', base, '--graph', GRAPH, '--branch', 'main', '--claim', '--as', admin);
    const lock = /cluster admission retained: .*lock_id=([0-9A-Za-z]+)/.exec(ran.err)?.[1];
    if (!ran.ok) {
      refuse(`the engine refused ${what} (${fault(ran)}).${lock ? ` Do not use this base: make a new empty one. Its lock ${lock} stays.` : ''}`);
    }
    if (lock && !omnigraph('cluster', 'force-unlock', lock, '--target', base).ok) refuse(`the lock ${lock} of the base could not be freed.`);
  };

  const rows = unpack(decrypt(file));
  const wanted = countsInRows(rows);

  if (!existsSync(base)) refuse(`there is no folder ${base}`);
  const { lock_id: lock } = json<{ lock_id: string | null }>('cluster', 'status');
  if (lock) refuse(`the base is locked (${lock}): stop its server first. With no server, an earlier load did not end.`);
  // Asked first, because a refused load keeps the lock of the base.
  const may = omnigraph('policy', 'explain', '--target', base, '--graph', GRAPH, '--actor', admin, '--action', 'branch-claim', '--target-branch', 'main');
  if (!/^decision: allow$/m.test(may.out)) refuse(`${admin} is no admin of this base: it may not load into it.`);
  const { known, counts: there } = holds();
  if (total(there) > 0) refuse(`the base is not empty: it holds ${total(there)} rows. A restore goes into an empty base only.`);
  const strange = [...wanted.keys()].filter((kind) => !known.has(kind));
  if (strange.length > 0) refuse(`the base has another shape than the file: it does not know ${strange.join(', ')}.`);

  const plain = path.join(work, 'rows.jsonl');
  writeFileSync(plain, rows, { mode: 0o600, flag: 'wx' });
  // `overwrite`, because a load that adds takes 8192 rows of a kind at most. The base is empty (above).
  // The engine's own limits are 32 MiB for the file and for its rows in memory, which take more room.
  const room = Math.max(4 * Buffer.byteLength(rows), 2 ** 25);
  write('the load', 'load', '--data', plain, '--mode', 'overwrite', '--yes', '--set', `load_source_max_bytes=${room}`, '--set', `write_max_bytes=${room}`);
  const wrong = differences(wanted, holds().counts);
  if (wrong.length > 0) refuse(`the base is not the same as the file: do not use it. ${wrong.join('; ')}`);
  // A load makes no index. Without them each read is right, but slower.
  write('to build the indexes', 'index', 'build');

  printCounts(wanted);
  console.log(`Restored ${total(wanted)} rows, the same counts as in the file. The lock is free: the server can start.`);
}

const [verb, ...args] = process.argv.slice(2);
try {
  if (verb === 'export' && args.length === 1) await exportBase(args[0]!, false);
  else if (verb === 'export' && args.length === 2 && args[0] === '--not-encrypted') await exportBase(args[1]!, true);
  else if (verb === 'restore' && args.length === 3) restoreBase(args[0]!, path.resolve(args[1]!), args[2]!);
  else refuse('start it with export.sh or restore.sh.');
} catch (err) {
  // Any other error can hold a text of the base.
  console.error(printable(`${verb ?? 'backup'}: ${err instanceof Refused ? err.message : 'stopped by an error that was not expected.'}`));
  process.exitCode = 1;
}
