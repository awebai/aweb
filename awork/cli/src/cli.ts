/**
 * The entry of `awork`: it reads the arguments, runs one verb, and prints plain text or
 * `--json`. The key never reaches stdout, stderr or the log. When the base cannot be reached it
 * says so and exits 3. Each call appends one line to the log (`log.ts`).
 */
import { performance } from 'node:perf_hooks';
import {
  WorkClient,
  RefusedWithWays,
  WorkError,
  UnreachableError,
  UsageError,
  redactSecrets,
  singleLine,
} from './client.ts';
import type { CommandOutput } from './commands.ts';
import { resolveDayArg } from './day-arg.ts';
import { loadConfig, openKeyFile, resolveNow, unsafeAddress } from './env.ts';
import { FACT_VERBS, dispatchFacts, isFactVerb, verbOfSlug } from './facts.ts';
import { appendLog, detectCaller } from './log.ts';
import { inOneLine, printable, printableJson } from './plain.ts';
import { EXIT_ERROR, EXIT_OK, EXIT_UNREACHABLE, EXIT_USAGE, HELP, MAYBE_BLOCKED, UNREACHABLE_MESSAGE } from './verbs.ts';
import { cmdWorkItem } from './work-item.ts';
import { cmdWorkNeeds, cmdWorkNew } from './work-new.ts';
import { dispatchWorkWrite, isWorkWriteVerb } from './work-write.ts';
import {
  cmdWorkActive,
  cmdWorkAll,
  cmdWorkArea,
  cmdWorkDone,
  cmdWorkFind,
  cmdWorkFor,
  cmdWorkGoals,
  cmdWorkIdeas,
  cmdWorkShow,
  cmdWorkStale,
  cmdWorkUrgent,
} from './work.ts';

export interface RunOptions {
  env?: NodeJS.ProcessEnv;
  now?: Date;
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  stdin?: string | (() => Promise<string>);
}

async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** `--json` can stand anywhere before a `--`; everything else goes to the verb as it is. */
function parseGlobalArgs(argv: readonly string[]): { json: boolean; args: string[] } {
  const end = argv.indexOf('--');
  const flags = end < 0 ? argv : argv.slice(0, end);
  const rest = end < 0 ? [] : argv.slice(end + 1);
  return { json: flags.includes('--json'), args: [...flags.filter((a) => a !== '--json'), ...rest] };
}

type WorkReadCommand =
  | { mode: 'area'; area: string }
  | { mode: 'all' }
  | { mode: 'active' }
  | { mode: 'urgent' }
  | { mode: 'done'; day: string }
  | { mode: 'show'; slug: string };

const DONE_USAGE = 'usage: awork --done <YYYY-MM-DD|today|yesterday> [--json]';
const READ_USAGE =
  'usage: awork --area <area> | awork --all | awork --active | awork --urgent | awork --done <YYYY-MM-DD|today|yesterday> | awork <slug> (all verbs: awork help)';

function parseWorkReadArgs(args: readonly string[]): WorkReadCommand {
  const [first, ...rest] = args;
  if (first === undefined) throw new UsageError(READ_USAGE);
  if (first === '--all' || first === '--active' || first === '--urgent') {
    if (rest.length > 0) throw new UsageError(`usage: awork ${first} [--json]`);
    return { mode: first.slice(2) as 'all' | 'active' | 'urgent' };
  }
  for (const flag of ['--done', '--area'] as const) {
    const inline = first.startsWith(`${flag}=`);
    if (first !== flag && !inline) continue;
    const value = inline ? first.slice(flag.length + 1) : rest[0];
    if (!value || value.startsWith('--') || rest.length > (inline ? 0 : 1)) {
      throw new UsageError(flag === '--done' ? DONE_USAGE : 'usage: awork --area <area> [--json]');
    }
    return flag === '--done' ? { mode: 'done', day: value } : { mode: 'area', area: value };
  }
  if (first.startsWith('-')) throw new UsageError(`awork: unknown option "${first}" (${READ_USAGE})`);
  if (rest.length > 0) throw new UsageError(READ_USAGE);
  return { mode: 'show', slug: first };
}

interface DispatchContext {
  /** `--json`: only the JSON of the result is printed. */
  json: boolean;
  now: Date;
  env: NodeJS.ProcessEnv;
  secretTokens: readonly (string | undefined)[];
  getClient: () => WorkClient;
  readStdin: () => Promise<string>;
}

async function cmdMe(client: WorkClient): Promise<CommandOutput> {
  const me = await client.me();
  return {
    text: `${me.name} (${me.slug})${me.holds_hosted ? '  holds the hosted service' : ''}`,
    json: me,
    exitCode: EXIT_OK,
    logTarget: 'me',
  };
}

async function dispatch(args: readonly string[], ctx: DispatchContext): Promise<CommandOutput> {
  const [verb, ...rest] = args;
  const { now, env } = ctx;
  if (verb === undefined || verb === 'help' || verb === '-h' || verb === '--help') {
    return { text: HELP, json: { help: HELP }, exitCode: EXIT_OK, logTarget: 'help' };
  }

  const client = ctx.getClient();
  const writes = isWorkWriteVerb(verb);
  const ofSlug = writes || isFactVerb(verb) ? null : await verbOfSlug(client, verb);
  if (writes || ofSlug || isFactVerb(verb)) {
    const write = { client, me: await client.me(), now, env, secretTokens: ctx.secretTokens, readStdin: ctx.readStdin };
    if (ofSlug) return dispatchFacts(ofSlug, args, write);
    return writes ? dispatchWorkWrite(verb, rest, write) : dispatchFacts(verb, rest, write);
  }
  switch (verb) {
    case 'me':
      if (rest.length > 0) throw new UsageError('usage: awork me [--json]');
      return cmdMe(client);
    case 'needs':
      return cmdWorkNeeds(client, rest);
    case 'new':
      return cmdWorkNew(client, rest);
    case 'find':
      return cmdWorkFind(client, rest);
    case 'ideas':
      return cmdWorkIdeas(client, rest, now);
    case 'goals':
      return cmdWorkGoals(client, rest, now);
    case 'for':
      return cmdWorkFor(client, rest, now, ctx.json);
    case 'item':
      return cmdWorkItem(client, rest);
    case 'stale':
      return cmdWorkStale(client, rest, now);
  }
  const cmd = parseWorkReadArgs(args);
  switch (cmd.mode) {
    case 'all':
      return cmdWorkAll(client, now);
    case 'active':
      return cmdWorkActive(client, now);
    case 'urgent':
      return cmdWorkUrgent(client, now);
    case 'area':
      return cmdWorkArea(client, cmd.area, now);
    case 'show':
      return cmdWorkShow(client, cmd.slug);
    case 'done':
      return cmdWorkDone(
        client,
        resolveDayArg(cmd.day, now, {
          verbLabel: 'awork --done',
          flagName: '--done',
          allowedKeywords: ['today', 'yesterday'],
          usage: DONE_USAGE,
        }),
      );
  }
}

export async function runCli(argv: readonly string[], opts: RunOptions = {}): Promise<number> {
  const started = performance.now();
  const env = opts.env ?? process.env;
  const now = resolveNow(env, opts.now);
  const writeOut = opts.stdout ?? ((s: string) => { process.stdout.write(s); });
  const writeErr = opts.stderr ?? ((s: string) => { process.stderr.write(s); });
  const readStdin = (): Promise<string> => {
    if (typeof opts.stdin === 'string') return Promise.resolve(opts.stdin);
    if (typeof opts.stdin === 'function') return opts.stdin();
    return readProcessStdin();
  };

  const config = loadConfig(env);
  const secretTokens = [config?.token];
  const { json, args } = parseGlobalArgs(argv);
  const verbs = ['me', 'new', 'needs', 'find', 'ideas', 'goals', 'for', 'item', 'stale', 'help', ...FACT_VERBS];
  // The log gets a verb that is known, never what a caller typed.
  const verbForLog = isWorkWriteVerb(args[0]) || verbs.includes(args[0] ?? '') ? args[0]! : 'read';
  let logTarget = '-';
  let exitCode = EXIT_OK;
  const clean = (text: string): string => printable(redactSecrets(text, secretTokens));
  const say = (message: string): void => writeErr(`${clean(singleLine(message))}\n`);

  try {
    const result = await dispatch(args, {
      json,
      now,
      env,
      secretTokens,
      getClient: () => {
        const open = openKeyFile(env);
        if (open) throw new RefusedWithWays(['awork: other users of this machine can open the file with your key. Close it:', `chmod 600 '${open}'`]);
        if (!config) throw new UnreachableError('missing AWORK_URL or AWORK_KEY');
        const unsafe = unsafeAddress(config.url);
        if (unsafe) throw new WorkError(`awork: ${unsafe}`);
        return new WorkClient(config);
      },
      readStdin,
    });
    logTarget = result.logTarget;
    exitCode = result.exitCode;
    if (json) {
      writeOut(printableJson(redactSecrets(`${JSON.stringify(result.json, null, 2)}\n`, secretTokens)));
    } else if (result.text.length > 0 || !result.silentWhenEmpty) {
      writeOut(clean(`${result.text}\n`));
    }
  } catch (err) {
    if (err instanceof UnreachableError) {
      exitCode = EXIT_UNREACHABLE;
      say(UNREACHABLE_MESSAGE);
      if (config) say(MAYBE_BLOCKED);
    } else if (err instanceof UsageError) {
      exitCode = EXIT_USAGE;
      say(err.message);
    } else if (err instanceof RefusedWithWays) {
      exitCode = EXIT_ERROR;
      for (const line of err.lines) writeErr(`${clean(inOneLine(line))}\n`);
    } else if (err instanceof WorkError) {
      exitCode = EXIT_ERROR;
      say(err.message);
    } else {
      exitCode = EXIT_ERROR;
      say(`awork: ${err instanceof Error ? err.message : String(err)}`);
    }
  } finally {
    appendLog(
      {
        at: new Date(),
        caller: detectCaller(env, secretTokens),
        verb: verbForLog,
        target: redactSecrets(logTarget, secretTokens),
        ms: performance.now() - started,
        exitCode,
      },
      env,
    );
  }

  return exitCode;
}
