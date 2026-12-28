/**
 * Configuration loader for `awork`.
 *
 * Reads AWORK_URL and AWORK_KEY (and optional AWORK_GRAPH, AWORK_BRANCH, AWORK_TIMEOUT_MS)
 * from the process environment first, falling back to ~/.config/awork/awork.env
 * (overrideable via AWORK_ENV_FILE). Process env always wins over the file.
 *
 * AWORK_KEY is the person's own key, for reads and writes. The server says whose it is.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface WorkConfig {
  url: string;
  graph: string;
  token: string;
  branch: string;
  timeoutMs: number;
}

export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const stripped = line.startsWith('export ') ? line.slice('export '.length).trim() : line;
    const eq = stripped.indexOf('=');
    if (eq <= 0) continue;
    const key = stripped.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = stripped.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    out[key] = value;
  }
  return out;
}

export function defaultEnvFile(env: NodeJS.ProcessEnv = process.env): string {
  if (env.AWORK_ENV_FILE) return env.AWORK_ENV_FILE;
  const home = env.HOME || os.homedir();
  return path.join(home, '.config', 'awork', 'awork.env');
}

function readEnvFile(file: string): Record<string, string> {
  if (!existsSync(file)) return {};
  try {
    return parseEnvFile(readFileSync(file, 'utf8'));
  } catch {
    return {};
  }
}

/** The settings file, when it holds a key and other users of the machine can open it. */
export function openKeyFile(env: NodeJS.ProcessEnv = process.env): string | null {
  const file = defaultEnvFile(env);
  // Windows has no such rights: there each file looks open.
  if (process.platform === 'win32' || !readEnvFile(file).AWORK_KEY) return null;
  return (statSync(file).mode & 0o077) === 0 ? null : file;
}

/** Why a key does not go to this address, or null. It travels encrypted, or it does not leave the machine. */
export function unsafeAddress(url: string): string | null {
  const at = URL.canParse(url) ? new URL(url) : null;
  if (at?.protocol === 'https:') return null;
  if (at?.protocol === 'http:' && /^(?:localhost|\[::1\]|127(?:\.\d+){3})$/.test(at.hostname)) return null;
  return 'AWORK_URL must start with https://, because your key goes there. Only a server on this machine (localhost) can have http://.';
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): WorkConfig | null {
  const fileVars = readEnvFile(defaultEnvFile(env));

  const pick = (key: string): string => (env[key] ?? fileVars[key] ?? '').trim();
  const url = pick('AWORK_URL').replace(/\/+$/, '');
  const token = pick('AWORK_KEY');
  if (!url || !token) return null;

  const graph = pick('AWORK_GRAPH') || 'work';
  const branch = pick('AWORK_BRANCH') || 'main';
  const rawTimeout = Number(pick('AWORK_TIMEOUT_MS'));
  const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : 15_000;

  return { url, graph, token, branch, timeoutMs };
}

export function resolveNow(env: NodeJS.ProcessEnv = process.env, explicitNow?: Date): Date {
  if (explicitNow) return explicitNow;
  const raw = env.AWORK_NOW?.trim();
  if (!raw) return new Date();
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return new Date();
  return parsed;
}
