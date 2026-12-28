/** What the tests share: one `awork` command as one person, and the rows that it left. */
import { runCli } from '../cli/src/cli.ts';
import { WorkClient, type Params } from '../cli/src/client.ts';

export type Who = 'ana' | 'ben' | 'cora';

function fromRunner(name: 'AWORK_TEST_URL' | 'AWORK_TEST_HOME'): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set: start the tests with run-unit.sh`);
  return value;
}

const url = fromRunner('AWORK_TEST_URL');
const home = fromRunner('AWORK_TEST_HOME');

export interface Ran {
  code: number;
  /** stdout and stderr. */
  out: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json: any;
}

async function runAs(key: string | undefined, args: readonly string[], env: NodeJS.ProcessEnv): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const code = await runCli(args, {
    env: { HOME: home, AWORK_URL: url, ...(key === undefined ? {} : { AWORK_KEY: key }), ...env },
    stdout: (chunk) => (stdout += chunk),
    stderr: (chunk) => (stderr += chunk),
    stdin: '',
  });
  return { code, stdout, stderr };
}

/** Runs one command with a key, and with nothing else of the environment. */
export async function withKey(key: string | undefined, args: readonly string[], env: NodeJS.ProcessEnv = {}): Promise<Ran> {
  const { code, stdout, stderr } = await runAs(key, [...args, '--json'], env);
  return { code, out: stdout + stderr, json: code === 0 ? JSON.parse(stdout) : undefined };
}

/** What a person reads: the output without --json. */
export async function printed(who: Who, args: readonly string[]): Promise<string> {
  const { code, stdout, stderr } = await runAs(`dev-${who}`, args, {});
  if (code !== 0) throw new Error(`awork ${args.join(' ')} (as ${who}) ended with ${code}: ${stderr}`);
  return stdout;
}

/** `awork <args>` as one person; `agent` is the name of the agent that runs it for them. */
export function awork(who: Who, args: readonly string[], agent?: string): Promise<Ran> {
  return withKey(`dev-${who}`, args, agent === undefined ? {} : { AWORK_AGENT: agent });
}

/** The same, for a step that a test only needs: it throws when the command does not pass. */
export async function must(who: Who, args: readonly string[], agent?: string): Promise<Ran> {
  const ran = await awork(who, args, agent);
  if (ran.code !== 0) throw new Error(`awork ${args.join(' ')} (as ${who}) ended with ${ran.code}: ${ran.out}`);
  return ran;
}

/** The rows of one stored read. */
export function rows<T = Record<string, unknown>>(query: string, params: Params = {}): Promise<T[]> {
  return new WorkClient({ url, graph: 'work', token: 'dev-ana', branch: 'main', timeoutMs: 15_000 }).storedRows<T>(query, params);
}

/**
 * `awork <args>` as one person, with `act` just before its write number `nth`: the program has
 * checked everything, and then the base changes. `of: 'requests'` counts its reads too.
 */
export async function aworkWith(
  act: () => Promise<unknown>,
  who: Who,
  args: readonly string[],
  nth = 1,
  of: 'writes' | 'requests' = 'writes',
): Promise<Ran & { acted: boolean }> {
  const real = globalThis.fetch;
  let seen = 0;
  globalThis.fetch = async (input, init) => {
    if (of === 'requests' || String(input).endsWith('/if-graph-commit')) {
      seen += 1;
      if (seen === nth) {
        const patched = globalThis.fetch;
        globalThis.fetch = real;
        await act();
        globalThis.fetch = patched;
      }
    }
    return real(input, init);
  };
  try {
    return { ...(await awork(who, args)), acted: seen >= nth };
  } finally {
    globalThis.fetch = real;
  }
}

let count = 0;
/** A name that no other test has. */
export const unique = (what: string): string => `${what} ${process.pid} ${(count += 1)}`;

/** A new Task in the inbox, held by `who`. */
export async function newTask(who: Who): Promise<string> {
  return (await must(who, ['add', '--area', 'area-kite', unique('Task')])).json.slug;
}

/** A new Project, held by `who`. */
export async function newProject(who: Who): Promise<string> {
  return (await must(who, ['project', 'add', '--area', 'area-kite', unique('Project')])).json.slug;
}

/** A Task that an agent of `who` started. */
export async function startedTask(who: Who, agent: string): Promise<string> {
  const task = await newTask(who);
  await must(who, ['next', task]);
  await must(who, ['start', task], agent);
  return task;
}

/** A decision of the part product about `about`, with the yes of Ben and Cora. */
export async function decisionOfTwo(about: string, ...more: string[]): Promise<string> {
  const words = ['--about', about, '--date', '2026-01-15', '--words', 'x', '--means', unique('Rule'), '--source', 'a test'];
  const { json } = await must('ben', ['propose', '--part', 'product', ...words, ...more]);
  return (await must('cora', ['confirm', json.slug])).json.note;
}

export async function taskNow(slug: string): Promise<Record<string, unknown>> {
  const [task] = await rows('task', { slug });
  if (!task) throw new Error(`no Task ${slug}`);
  return task;
}

export const personsOf = async (query: string, params: Params): Promise<string[]> =>
  (await rows<{ person: string }>(query, params)).map((r) => r.person).sort();
