/**
 * HTTP client for `awork`, on the contract of the graph server (`HTTP_API`).
 *
 * Every HTTP call runs under one AbortController timeout spanning both headers
 * and body consumption so stalled responses abort cleanly without keeping Node
 * alive. Transport, timeout, routing, and 5xx failures become `UnreachableError`.
 *
 * Every stored read passes through `lookupReadQuery()` before POST, requiring the
 * server's catalog to positively mark `mutation === false`.
 *
 * Several persons write from several machines at one time, so a write that rests on
 * something it read goes through `atOnce()`: the server takes it only when nothing
 * was written in between, and else everything is read again.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import type { WorkConfig } from './env.ts';
import { inOneLine } from './plain.ts';

/** The contract version that every request names; the server refuses another one. */
export const HTTP_API = '0.14';

export type Params = Record<string, unknown>;

export interface ServedRows<T = Record<string, unknown>> {
  query_name: string;
  target: { branch: string | null; snapshot: string | null };
  row_count: number;
  columns: string[];
  rows: T[];
  graph_commit_id?: string;
}

/** A person of the base. */
export interface PersonRow {
  slug: string;
  name: string;
  holds_hosted?: boolean;
}

/**
 * A DateTime read from the graph, as an instant. The server's UTC output has no trailing
 * `Z`, and JavaScript reads a zone-less timestamp as LOCAL time; this puts the zone back.
 */
export function utcIso(value: string | null | undefined): string | null {
  if (value === null || value === undefined || value === '') return null;
  return /(?:[zZ]|[+-]\d\d:?\d\d)$/.test(value) || !value.includes('T') ? value : `${value}Z`;
}

export interface CatalogParam {
  name: string;
  kind?: string;
  type?: string;
  nullable?: boolean;
  item_kind?: string;
}

export interface CatalogEntry {
  name: string;
  tool_name?: string;
  description?: string;
  mutation?: boolean;
  params: CatalogParam[];
}

export class UnreachableError extends Error {
  constructor(message = 'graph unreachable') {
    super(message);
    this.name = 'UnreachableError';
  }
}

export class WorkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkError';
  }
}

/** A refusal that says what to do instead. It prints line by line; every other error is one line. */
export class RefusedWithWays extends WorkError {
  readonly lines: readonly string[];

  constructor(lines: readonly string[]) {
    super(lines.join('\n'));
    this.lines = lines;
  }
}

/** A conditional write that did not land, because something was written since the read. */
export class MovedError extends WorkError {
  constructor() {
    super('awork: the base changed while this was written; run it again.');
    this.name = 'MovedError';
  }
}

/** The server does not know the key (401). */
export class KeyRefusedError extends RefusedWithWays {
  constructor() {
    super([
      'awork: the server refuses this key (check AWORK_KEY).',
      'After ten refused keys the server blocks your address for 15 minutes.',
    ]);
  }
}

export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

/** Collapse any line breaks so errors always print on a single line. */
export function singleLine(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
}

/** Redact any configured bearer token(s) from a string before printing. */
export function redactSecrets(text: string, tokens?: string | readonly (string | undefined)[]): string {
  if (!tokens) return text;
  const list = typeof tokens === 'string' ? [tokens] : tokens;
  let out = text;
  for (const token of list) {
    if (token) out = out.split(token).join('[REDACTED]');
  }
  return out;
}

/** The fields that can have more than one line. */
const TEXTS: ReadonlySet<string> = new Set(['body', 'brief', 'outcome', 'text']);

/** A row as it is read: what is unknown is left out, and a name or other words of one line have one line. */
export function readRow<T>(row: unknown): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row as Record<string, unknown>)) {
    if (v === null || v === undefined) continue;
    if (TEXTS.has(k)) out[k] = v;
    else if (Array.isArray(v)) out[k] = v.map((one: unknown) => (typeof one === 'string' ? inOneLine(one) : one));
    else out[k] = typeof v === 'string' ? inOneLine(v) : v;
  }
  return out as T;
}

/** Normalize a UTC DateTime string coming back from Omnigraph (adds trailing Z). */
export function normalizeIso(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(value)) {
    return utcIso(value) ?? value;
  }
  return value;
}

function parseJsonBody(body: string): unknown {
  try {
    return JSON.parse(body) as unknown;
  } catch {
    return undefined;
  }
}

function isServiceFailure(status: number, body: string): boolean {
  if (status === 0 || status === 403 || status === 405 || status === 408 || status === 429 || status >= 500) {
    return true;
  }
  if (status === 400) {
    const parsed = parseJsonBody(body) as { code?: unknown } | undefined;
    if (parsed?.code === 'api_contract_mismatch') return true;
  }
  return false;
}

function extractServerError(body: string, status: number): string {
  const parsed = parseJsonBody(body) as { error?: unknown } | undefined;
  if (typeof parsed?.error === 'string' && parsed.error.trim()) {
    return singleLine(parsed.error);
  }
  const compact = singleLine(body);
  return compact ? `HTTP ${status}: ${compact.slice(0, 200)}` : `HTTP ${status}`;
}

/** So many times `atOnce` starts again before it gives up. */
const MAX_TURNS = 40;

export class WorkClient {
  readonly config: WorkConfig;
  private cachedCatalog: CatalogEntry[] | undefined;
  private cachedPerson: Promise<PersonRow> | undefined;
  private firstRequest: Promise<unknown> | undefined;
  private keyRefused = false;

  constructor(config: WorkConfig) {
    this.config = config;
  }

  private headers(): Record<string, string> {
    return {
      'content-type': 'application/json',
      'Omnigraph-Http-Api': HTTP_API,
      authorization: `Bearer ${this.config.token}`,
    };
  }

  /**
   * One request. The first one of a client goes alone, and after a refused key none goes: one
   * command can ask ten things at one time, and a server blocks an address after a few refused keys.
   */
  private async send(pathname: string, init: RequestInit): Promise<{ status: number; body: string }> {
    if (!this.firstRequest) {
      const sent = this.request(pathname, init);
      this.firstRequest = sent.catch(() => undefined);
      return sent;
    }
    await this.firstRequest;
    if (this.keyRefused) throw new KeyRefusedError();
    return this.request(pathname, init);
  }

  /**
   * Fetch with a single AbortController timeout spanning both headers and body
   * read so a stalled response aborts the underlying request and never lingers.
   */
  private async request(pathname: string, init: RequestInit): Promise<{ status: number; body: string }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);
    let res: Response;
    let body: string;
    try {
      res = await fetch(`${this.config.url}${pathname}`, {
        ...init,
        headers: { ...this.headers(), ...(init.headers as Record<string, string> | undefined) },
        // Another address would get the key.
        redirect: 'error',
        signal: controller.signal,
      });
      body = await res.text();
    } catch {
      throw new UnreachableError();
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 401) {
      this.keyRefused = true;
      throw new KeyRefusedError();
    }
    return { status: res.status, body };
  }

  private async fetchRaw(pathname: string, init: RequestInit = {}): Promise<{ status: number; body: string }> {
    const answer = await this.send(pathname, init);
    if (isServiceFailure(answer.status, answer.body)) throw new UnreachableError();
    return answer;
  }

  /** List served stored queries from GET /graphs/{graph}/queries. */
  async catalog(): Promise<CatalogEntry[]> {
    if (this.cachedCatalog) return this.cachedCatalog;
    const { status, body } = await this.fetchRaw(`/graphs/${this.config.graph}/queries`, { method: 'GET' });
    if (status < 200 || status >= 300) {
      // 404 or unexpected error on the catalog route means wrong base path or missing graph.
      throw new UnreachableError();
    }
    const parsed = parseJsonBody(body) as { queries?: unknown } | undefined;
    if (!parsed || !Array.isArray(parsed.queries)) {
      throw new UnreachableError();
    }
    this.cachedCatalog = parsed.queries as CatalogEntry[];
    return this.cachedCatalog;
  }

  /**
   * Look up a stored query in the served catalog and enforce `mutation === false`
   * positively before any POST. Refuses mutations and entries lacking an explicit
   * `mutation: false` flag.
   */
  async lookupReadQuery(name: string): Promise<CatalogEntry> {
    const entries = await this.catalog();
    const entry = entries.find((q) => q.name === name);
    if (!entry) {
      throw new WorkError(`awork: the base has no read "${name}" (its shape is older than this program?).`);
    }
    if (entry.mutation !== false) {
      throw new WorkError(`awork: "${entry.name}" is a write, not a read.`);
    }
    return entry;
  }

  /**
   * Shared HTTP POST helper for catalog-verified stored queries and mutations.
   * Callers must enforce their own lock (`lookupReadQuery` vs `mutation === true`)
   * before calling this helper.
   */
  private async postStored(
    entry: CatalogEntry,
    params: Params,
    mode: 'read' | 'write',
    at?: string,
  ): Promise<unknown> {
    const route = `/graphs/${this.config.graph}/queries/${encodeURIComponent(entry.name)}`;
    const { status, body } = await this.send(at === undefined ? route : `${route}/if-graph-commit`, {
      method: 'POST',
      headers: at === undefined ? {} : { 'Omnigraph-If-Graph-Commit': at },
      body: JSON.stringify({ params, branch: this.config.branch }),
    });

    if (at !== undefined && status === 412) throw new MovedError();
    if (mode === 'write' && status === 403) {
      throw new WorkError('awork: this key may not write here.');
    }
    // The limit of the server, or a lower one of the proxy before it.
    if (status === 413) throw new WorkError('awork: this text is too large for the server (at most 1 MB in one request). Nothing was written.');
    if (isServiceFailure(status, body) || status === 404) {
      throw new UnreachableError();
    }
    if (status < 200 || status >= 300) {
      const msg = extractServerError(body, status);
      throw new WorkError(`awork: ${entry.name}: ${redactSecrets(msg, this.config.token)}`);
    }
    return parseJsonBody(body);
  }

  /** Run a served stored read query after positively confirming `mutation === false`. */
  async invokeStored<T = Record<string, unknown>>(name: string, params: Params = {}): Promise<ServedRows<T>> {
    const entry = await this.lookupReadQuery(name);
    const parsed = (await this.postStored(entry, params, 'read')) as ServedRows<T> | undefined;
    if (!parsed || !Array.isArray(parsed.rows)) {
      throw new UnreachableError();
    }
    const rows = parsed.rows.map((row) => readRow<T>(row));
    return { ...parsed, rows };
  }

  async storedRows<T = Record<string, unknown>>(name: string, params: Params = {}): Promise<T[]> {
    return (await this.invokeStored<T>(name, params)).rows;
  }

  /**
   * Run a served stored mutation query (`mutation === true`). With `at` (a commit that
   * `atOnce` gives), the server takes it only when nothing was written since that commit.
   */
  async invokeMutation(name: string, params: Params = {}, at?: string): Promise<Record<string, unknown>> {
    const entries = await this.catalog();
    const entry = entries.find((q) => q.name === name);
    if (!entry) {
      throw new WorkError(`awork: unknown mutation "${name}".`);
    }
    if (entry.mutation !== true) {
      throw new WorkError(`awork: "${name}" is not a stored mutation.`);
    }
    const parsed = await this.postStored(entry, params, 'write', at);
    return (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>;
  }

  /**
   * Do something that rests on what it reads. `act` gets the commit of now: it reads, checks,
   * and gives that commit to its ONE write that must not come second. When something was
   * written in between, the server refuses the write and `act` runs again from its first read.
   */
  async atOnce<T>(act: (at: string) => Promise<T>): Promise<T> {
    for (let turn = 1; ; turn += 1) {
      const at = (await this.invokeStored('work_persons')).graph_commit_id;
      if (!at) throw new UnreachableError();
      try {
        return await act(at);
      } catch (err) {
        if (!(err instanceof MovedError) || turn >= MAX_TURNS) throw err;
        await sleep(Math.random() * Math.min(1000, 40 * turn));
      }
    }
  }

  /** The person whose key this is. The server says it: no flag and no setting can. */
  me(): Promise<PersonRow> {
    this.cachedPerson ??= this.readMe();
    return this.cachedPerson;
  }

  private async readMe(): Promise<PersonRow> {
    const { status, body } = await this.fetchRaw(`/graphs/${this.config.graph}/access`, { method: 'GET' });
    if (status < 200 || status >= 300) throw new UnreachableError();
    const actor = (parseJsonBody(body) as { actor_id?: unknown } | undefined)?.actor_id;
    if (typeof actor !== 'string') throw new UnreachableError();
    const slug = actor.replace(/^act-/, 'per-');
    const [person] = await this.storedRows<PersonRow>('person', { slug });
    if (!person) throw new WorkError(`awork: this key signs in as ${actor}, and the base has no person ${slug}.`);
    return person;
  }

  /** Execute an inline read-only GQ query against POST /graphs/{graph}/query. */
  async readQuery<T = Record<string, unknown>>(query: string, params: Params = {}): Promise<T[]> {
    const { status, body } = await this.fetchRaw(`/graphs/${this.config.graph}/query`, {
      method: 'POST',
      body: JSON.stringify({ query, params, branch: this.config.branch }),
    });
    if (status === 404) {
      throw new UnreachableError();
    }
    if (status < 200 || status >= 300) {
      throw new WorkError(`awork: query failed: ${redactSecrets(extractServerError(body, status), this.config.token)}`);
    }
    const parsed = parseJsonBody(body) as ServedRows<T> | undefined;
    if (!parsed || !Array.isArray(parsed.rows)) {
      throw new UnreachableError();
    }
    return parsed.rows.map((row) => readRow<T>(row));
  }
}
