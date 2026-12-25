import { readBoundedResponse } from "../api/response.js";
import type { ResolveTxt } from "./registry.js";

/** A failed registry, or DNS name, is not asked again for this long, and the time that others may take is counted over it. */
const WINDOW_MS = 30_000;
/** The time that all registries of others, and their DNS, may take together in one window. */
const OTHERS_TIME_MS = 10_000;
const OTHERS_READ_MS = 5_000;
const OWN_READ_MS = 10_000;
const OTHERS_MAX_BYTES = 2 * 1024 * 1024;
const OWN_MAX_BYTES = 10 * 1024 * 1024;
const OTHERS_AT_ONCE = 4;
const REMEMBERED_MAX = 1_000;

/**
 * Every question that the check of a sender asks a registry or DNS. A sender
 * names the registry that is asked, so one that does not answer must not hold
 * the messages of others: a question has a limit that covers the whole answer,
 * the registries of others share one, and one that failed is not asked again at
 * once. The reader's own registries are outside what others share.
 */
export class RegistryReads {
  private windowStart = 0;
  private othersSpent = 0;
  private othersRunning = 0;
  private readonly waiting: Array<() => void> = [];
  private readonly failedAt = new Map<string, number>();

  constructor(
    private readonly fetchImpl: typeof fetch,
    private readonly resolveTxtImpl: ResolveTxt,
    private readonly now: () => number,
    private readonly own: ReadonlySet<string>,
  ) {}

  /** As fetch, with the answer read whole. A status is the answer's; what throws is a registry that cannot be read. */
  readonly fetch: typeof fetch = async (input, init) => {
    const { origin } = new URL(input instanceof Request ? input.url : String(input));
    const own = this.own.has(origin);
    return this.ask(origin, own, own ? OWN_READ_MS : OTHERS_READ_MS, async (signal) => {
      const response = await this.fetchImpl(input, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal });
      const text = await readBoundedResponse(response, own ? OWN_MAX_BYTES : OTHERS_MAX_BYTES);
      return new Response([101, 204, 205, 304].includes(response.status) ? null : text, { status: response.status, headers: { "Content-Type": response.headers.get("Content-Type") ?? "" } });
    }, ({ status }) => status >= 500 || status === 429);
  };

  readonly resolveTxt: ResolveTxt = (name) => this.ask(`dns:${name}`, false, OTHERS_READ_MS, () => this.resolveTxtImpl(name), () => false);

  /** The answer of origin was read, and is none: it is not asked again at once. */
  failed(origin: string): void {
    this.failedAt.delete(origin);
    if (this.failedAt.size >= REMEMBERED_MAX) this.failedAt.delete(this.failedAt.keys().next().value!);
    this.failedAt.set(origin, this.now());
  }

  private async ask<T>(who: string, own: boolean, limit: number, question: (signal: AbortSignal) => Promise<T>, silent: (answer: T) => boolean): Promise<T> {
    if (!own) await this.turn();
    const started = this.now();
    try {
      const failedAt = this.failedAt.get(who);
      if (failedAt !== undefined && started - failedAt < WINDOW_MS) throw new Error(`${who} did not answer a moment ago`);
      if (!own) {
        if (started - this.windowStart >= WINDOW_MS) [this.windowStart, this.othersSpent] = [started, 0];
        limit = Math.min(limit, OTHERS_TIME_MS - this.othersSpent);
        if (limit <= 0) throw new Error(`${who} is not asked: the registries of other senders took all the time there is for now`);
      }
      return await this.within(who, own, limit, question, silent);
    } finally {
      if (!own) {
        this.othersSpent += Math.max(0, this.now() - started);
        this.othersRunning -= 1;
        this.waiting.shift()?.();
      }
    }
  }

  private async within<T>(who: string, own: boolean, limit: number, question: (signal: AbortSignal) => Promise<T>, silent: (answer: T) => boolean): Promise<T> {
    const controller = new AbortController();
    let late = false, timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        late = true;
        const error = new Error(`${who} did not answer in ${Math.ceil(limit / 1000)} s`);
        controller.abort(error);
        reject(error);
      }, limit);
    });
    try {
      const answer = await Promise.race([question(controller.signal), timeout]);
      if (!own && silent(answer)) this.failed(who);
      return answer;
    } catch (error) {
      // The reader's own registry is given up for a while only when it took all its time.
      if (late || (!own && !isDNSAnswer(error))) this.failed(who);
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  private async turn(): Promise<void> {
    while (this.othersRunning >= OTHERS_AT_ONCE) await new Promise<void>((resolve) => this.waiting.push(resolve));
    this.othersRunning += 1;
  }
}

/** DNS says that there is no such record: that is an answer. */
function isDNSAnswer(error: unknown): boolean {
  return ["ENOTFOUND", "ENODATA", "ENOENT"].includes((error as { code?: string } | null)?.code ?? "");
}
