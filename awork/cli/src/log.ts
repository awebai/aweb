/**
 * Call logging and caller identification: which agent calls, for a log, for a Task's "started by"
 * and for its "added by". It is a name and never a right: the person comes from the key.
 *
 * AWORK_AGENT is the agent's name. Give each agent a name of its own that stays, such as `fox-1`:
 * a started Task is held by that name, so two agents with one name look the same.
 *
 * When it is not set, the name comes from the variables of OATS, a program that runs agents:
 * OATS_INSTANCE is the one agent, and OATS_INSTANCE_HOME its folder
 * (<anything>/agents/<soul>/instances/<instance>); a "soul" is a role that agents are made from.
 * Its hooks also get OATS_AGENT (the soul's name) and OATS_SOUL (the soul's folder).
 *
 * Each call appends one TSV line to ~/.local/state/awork/awork.log (or
 * AWORK_LOG_FILE): timestamp, caller, verb, what it was about, elapsed ms, and exit code. That is
 * a kind, or the slug that was written; never a name, a text or a searched word.
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { redactSecrets } from './client.ts';
import { printable } from './plain.ts';

type SecretTokens = string | readonly (string | undefined)[];

function sanitizeToken(raw: string): string {
  return printable(raw.trim().replace(/\s+/g, '_')).slice(0, 120);
}

function roleFromInstanceHome(home: string): string {
  const parent = path.dirname(home.replace(/\/+$/, ''));
  return path.basename(parent) === 'instances' ? path.basename(path.dirname(parent)) : '';
}

function roleFromSoulFolder(folder: string): string {
  const clean = folder.replace(/\/+$/, '');
  const parent = path.dirname(clean);
  // The folder can be one version of the soul: agents/<soul>/souls/<commit>.
  return path.basename(parent) === 'souls' ? path.basename(path.dirname(parent)) : path.basename(clean);
}

/** The agent that calls, and its role; both empty for a person at a terminal. */
function callingAgent(env: NodeJS.ProcessEnv, secretTokens?: SecretTokens): { agent: string; role: string } {
  const read = (name: string): string => redactSecrets(env[name] ?? '', secretTokens).trim();
  const own = read('AWORK_AGENT');
  if (own) return { agent: sanitizeToken(own), role: sanitizeToken(own) };
  const home = read('OATS_INSTANCE_HOME').replace(/\/+$/, '');
  const agent = read('OATS_INSTANCE') || (path.basename(path.dirname(home)) === 'instances' ? path.basename(home) : '');
  const role = read('OATS_AGENT') || roleFromInstanceHome(home) || roleFromSoulFolder(read('OATS_SOUL'));
  return { agent: sanitizeToken(agent), role: sanitizeToken(role) };
}

/** The name of the one agent that calls, or null for a person at a terminal. */
export function detectAgent(env: NodeJS.ProcessEnv = process.env, secretTokens?: SecretTokens): string | null {
  return callingAgent(env, secretTokens).agent || null;
}

/** The role of the agent that calls (with AWORK_AGENT: its name), or null. */
export function detectRole(env: NodeJS.ProcessEnv = process.env, secretTokens?: SecretTokens): string | null {
  return callingAgent(env, secretTokens).role || null;
}

/** The caller for the log: `<role>/<agent>`, or the one that is known, or `unknown`. */
export function detectCaller(env: NodeJS.ProcessEnv = process.env, secretTokens?: SecretTokens): string {
  const { agent, role } = callingAgent(env, secretTokens);
  return role && agent && role !== agent ? `${role}/${agent}` : agent || role || 'unknown';
}

export interface LogEntry {
  at: Date;
  caller: string;
  verb: string;
  /** A kind, or the slug that was written; '-' when there is none. Never a text or a searched word. */
  target: string;
  ms: number;
  exitCode: number;
}

export function defaultLogFile(env: NodeJS.ProcessEnv = process.env): string {
  if (env.AWORK_LOG_FILE) return env.AWORK_LOG_FILE;
  const home = env.HOME || os.homedir();
  return path.join(home, '.local', 'state', 'awork', 'awork.log');
}

export function formatLogLine(entry: LogEntry): string {
  const target = entry.target ? sanitizeToken(entry.target) : '-';
  const verb = entry.verb ? sanitizeToken(entry.verb) : '-';
  const caller = entry.caller ? sanitizeToken(entry.caller) : 'unknown';
  const ms = Math.max(0, Math.round(entry.ms));
  return `${entry.at.toISOString()}\tcaller=${caller}\tverb=${verb}\ttarget=${target}\tms=${ms}\texit=${entry.exitCode}\n`;
}

export function appendLog(entry: LogEntry, env: NodeJS.ProcessEnv = process.env): void {
  const filePath = defaultLogFile(env);
  try {
    mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    appendFileSync(filePath, formatLogLine(entry), { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Logging must never break a read command.
  }
}
