import { readBoundedResponse } from "../api/response.js";
import type { ResolveTxt } from "./registry.js";

/** A failed registry, or DNS name, is not asked again for this long, and the time that others may take is counted over it. */
const WINDOW_MS = 30_000;
/** The time in one window for all registries of strangers and their DNS together, and for each home of a sender that was accepted. */
const OTHERS_TIME_MS = 10_000;
const OTHERS_READ_MS = 5_000;
const OWN_READ_MS = 10_000;
const OTHERS_MAX_BYTES = 2 * 1024 * 1024;
const OWN_MAX_BYTES = 10 * 1024 * 1024;
const STRANGERS_AT_ONCE = 4;
const REMEMBERED_MAX = 1_000;

/**
 * A question that was left out, or cut short, because a limit was used up. It
 * says nothing of the registry: one that was not asked is not silent.
 */
export class NotAsked extends Error {}

/**
 * Every question that the check of a sender asks a registry or DNS. A sender
 * names the registry that is asked, so one that does not answer must not hold
 * the messages of others: a question has a limit that covers the whole answer,
 * the registries of strangers share one, and one that failed is not asked again
 * at once. The reader's own registries, and the homes of the senders that it has
 * accepted, are outside what strangers share: each of them has its own time.
 */
export class RegistryReads {
  private readonly strangers: Spent = { since: 0, ms: 0 };
  private readonly homes = new Map<string, Spent>();
  private running = 0;
  private readonly waiting: Array<() => void> = [];
  private readonly failedAt = new Map<string, number>();

  constructor(
    private readonly fetchImpl: typeof fetch,
    private readonly resolveTxtImpl: ResolveTxt,
    private readonly now: () => number,
    private readonly own: ReadonlySet<string>,
  ) {}

  /** registryURL is the home of a sender that the reader has accepted. */
  asHome(registryURL: string): void {
    const { origin } = new URL(registryURL);
    if (!this.homes.has(origin)) this.homes.set(origin, { since: 0, ms: 0 });
  }

  /** As fetch, with the answer read whole. A status is the answer's; what throws is a registry that could not be read, or NotAsked. */
  readonly fetch: typeof fetch = async (input, init) => {
    const { origin } = new URL(input instanceof Request ? input.url : String(input));
    const maxBytes = this.own.has(origin) ? OWN_MAX_BYTES : OTHERS_MAX_BYTES;
    return this.ask(origin, async (signal) => {
      const response = await this.fetchImpl(input, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal });
      const text = await readBoundedResponse(response, maxBytes);
      return new Response([101, 204, 205, 304].includes(response.status) ? null : text, { status: response.status, headers: { "Content-Type": response.headers.get("Content-Type") ?? "" } });
    }, ({ status }) => status >= 500 || status === 429);
  };

  readonly resolveTxt: ResolveTxt = (name) => this.ask(`dns:${name}`, () => this.resolveTxtImpl(name), () => false);

  /** The answer of origin was read, and is none: it is not asked again at once. */
  failed(who: string): void {
    this.failedAt.delete(who);
    if (this.failedAt.size >= REMEMBERED_MAX) this.failedAt.delete(this.failedAt.keys().next().value!);
    this.failedAt.set(who, this.now());
  }

  private async ask<T>(who: string, question: (signal: AbortSignal) => Promise<T>, silent: (answer: T) => boolean): Promise<T> {
    const own = this.own.has(who), home = this.homes.get(who), stranger = !own && !home;
    if (stranger) await this.turn();
    const started = this.now();
    try {
      const failedAt = this.failedAt.get(who);
      if (failedAt !== undefined && started - failedAt < WINDOW_MS) throw new Error(`${who} did not answer a moment ago`);
      const spent = own ? undefined : home ?? this.strangers;
      if (spent && started - spent.since >= WINDOW_MS) Object.assign(spent, { since: started, ms: 0 });
      const whole = own ? OWN_READ_MS : OTHERS_READ_MS;
      const limit = Math.min(whole, spent ? OTHERS_TIME_MS - spent.ms : whole);
      if (limit <= 0) throw new NotAsked(`${who} is not asked: ${home ? "it" : "the registries of strangers"} took all the time there is for now`);
      try {
        return await this.within(who, own, limit, limit < whole, question, silent);
      } finally {
        if (spent) spent.ms += Math.max(0, this.now() - started);
      }
    } finally {
      if (stranger) {
        this.running -= 1;
        this.waiting.shift()?.();
      }
    }
  }

  private async within<T>(who: string, own: boolean, limit: number, cutShort: boolean, question: (signal: AbortSignal) => Promise<T>, silent: (answer: T) => boolean): Promise<T> {
    const controller = new AbortController();
    let late: Error | undefined, timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        late = cutShort ? new NotAsked(`${who} had only the time that was left`) : new Error(`${who} did not answer in ${limit / 1000} s`);
        controller.abort(late);
        reject(late);
      }, limit);
    });
    try {
      const answer = await Promise.race([question(controller.signal), timeout]);
      if (!own && silent(answer)) this.failed(who);
      return answer;
    } catch (error) {
      if (late && cutShort) throw late;
      // The reader's own registry is given up for a while only when it took all its time.
      if (late || (!own && !isDNSAnswer(error))) this.failed(who);
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  private async turn(): Promise<void> {
    while (this.running >= STRANGERS_AT_ONCE) await new Promise<void>((resolve) => this.waiting.push(resolve));
    this.running += 1;
  }
}

/** The time that questions took in the window that began at since. */
interface Spent { since: number; ms: number }

/** DNS says that there is no such record: that is an answer. */
function isDNSAnswer(error: unknown): boolean {
  return ["ENOTFOUND", "ENODATA", "ENOENT"].includes((error as { code?: string } | null)?.code ?? "");
}
