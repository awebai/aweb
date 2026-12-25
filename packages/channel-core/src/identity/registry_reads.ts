import { readBoundedResponse, ResponseTooLargeError } from "../api/response.js";
import { KeptAnswers } from "./kept_answers.js";
import { Listening } from "./listening.js";
import type { ResolveTxt } from "./registry.js";

/** A failed question is not asked again for this long, nor anything of a registry that took all its time, and the time that others may take is counted over it. */
const WINDOW_MS = 30_000;
/** The time in one window for the registries of strangers and their DNS together, and as much for each sender that was accepted, at their home. */
const OTHERS_TIME_MS = 10_000;
const OTHERS_READ_MS = 5_000;
const OWN_READ_MS = 10_000;
const OTHERS_MAX_BYTES = 64 * 1024;
/** Of an ID's log: about 200 changes of key, whose signatures take about a second to check. */
const OTHERS_LOG_MAX_BYTES = 128 * 1024;
const OWN_MAX_BYTES = 10 * 1024 * 1024;
/** Held up for longer than this, the reader cannot say that nothing came; it then listens as long again. */
const HELD_UP_MS = 1_000;
const STRANGERS_AT_ONCE = 4;
const ACCEPTED_AT_ONCE = 64;

/**
 * A question that was left out, or not followed to its end, because a limit of
 * ours was used up: the time for it, how much is read, or how long it is checked;
 * or because the reader itself was held up and did not listen. It says nothing of the registry: one that was not asked is not silent.
 */
export class NotAsked extends Error {}

/** Whether a failed read was an answer: a registry that is silent gives none, a server error or "later". */
export function answered(error: unknown): boolean {
  const status = (error as { statusCode?: unknown } | null)?.statusCode;
  return typeof status === "number" && !isSilent(status);
}

function isSilent(status: number): boolean {
  return status >= 500 || status === 429;
}

/**
 * Every question that the check of a sender asks a registry or DNS. A sender
 * names the registry that is asked, so one that does not answer must not hold
 * the messages of others: a question has a limit that covers the whole answer
 * and what is done to understand it, the registries of strangers share one, and
 * one that failed is not asked again at once. The reader's own registries are
 * outside what others share. What is asked about a sender that the reader has
 * accepted, at their home, has a time that nobody else uses, and questions about
 * others to the same registry say nothing of it: silent is only what it gave to
 * a question about that ID.
 */
export class RegistryReads {
  /** For all that is remembered of answers, here and by those that ask. */
  readonly kept = new KeptAnswers();
  private readonly strangers = { spent: new Spent(), places: new Places(STRANGERS_AT_ONCE) };
  private readonly acceptedPlaces = new Places(ACCEPTED_AT_ONCE);
  /** By a registry and an ID whose home it is. */
  private readonly homes = this.kept.map<Spent>();
  /** By registry or DNS name: when it last took all its time and gave nothing. */
  private readonly silent = this.kept.map<number>();
  /** By registry and what was asked about: how that question failed. */
  private readonly unanswered = this.kept.map<{ at: number; error: Error }>(({ error }) => error.message.length);
  /** The same question to another's registry, asked by several at a time, is asked once. */
  private readonly open = new Map<string, Promise<unknown>>();

  constructor(
    private readonly fetchImpl: typeof fetch,
    private readonly resolveTxtImpl: ResolveTxt,
    private readonly now: () => number,
    private readonly own: ReadonlySet<string>,
  ) {}

  /** registryURL is the home of stableID, whom the reader has accepted. */
  asHome(registryURL: string, stableID: string): void {
    const key = `${new URL(registryURL).origin} ${stableID}`;
    this.homes.set(key, this.homes.get(key) ?? new Spent());
  }

  /**
   * What understand makes of the answer at url, all in the time of the question.
   * What it throws means that the registry gave none, but for a refusal
   * (answered); NotAsked, that it was not asked. One that is asked alone serves
   * nobody else.
   */
  async read<T>(url: string, headers: Record<string, string>, understand: (answer: Response, signal: AbortSignal) => Promise<T>, alone = false): Promise<T> {
    const ask = () => this.askAt(url, { method: "GET", redirect: "error", headers }, understand, () => false);
    if (alone || this.own.has(new URL(url).origin)) return ask();
    const key = `${url} ${JSON.stringify(headers)}`;
    let asked = this.open.get(key) as Promise<T> | undefined;
    if (!asked) {
      asked = ask().finally(() => this.open.delete(key));
      this.open.set(key, asked);
    }
    return asked;
  }

  /** As fetch, with the answer read whole. A status is the answer's. */
  readonly fetch: typeof fetch = async (input, init) =>
    this.askAt(input instanceof Request ? input.url : String(input), init, async (answer) => answer, ({ status }) => isSilent(status));

  readonly resolveTxt: ResolveTxt = (name) => this.ask(`dns:${name}`, name, () => this.resolveTxtImpl(name), () => false);

  private askAt<T>(address: string, init: RequestInit | undefined, understand: (answer: Response, signal: AbortSignal) => Promise<T>, isNone: (answer: T) => boolean): Promise<T> {
    const url = new URL(address);
    const maxBytes = this.own.has(url.origin) ? OWN_MAX_BYTES : url.pathname.endsWith("/log") ? OTHERS_LOG_MAX_BYTES : OTHERS_MAX_BYTES;
    return this.ask(url.origin, askedAbout(url), async (signal, read) => {
      const response = await this.fetchImpl(address, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal });
      const text = await readBoundedResponse(response, maxBytes);
      read();
      return understand(new Response([101, 204, 205, 304].includes(response.status) ? null : text,
        { status: response.status, headers: { "Content-Type": response.headers.get("Content-Type") ?? "" } }), signal);
    }, isNone);
  }

  private failed(who: string, about: string, error: Error, whole = false): void {
    // Of the reader's own registry, only what took all its time is not asked again at once.
    if (this.own.has(who) && !whole && !(error instanceof NotAsked)) return;
    this.unanswered.set(`${who} ${about}`, { at: this.now(), error });
    if (whole) this.silent.set(who, this.now());
  }

  private async ask<T>(who: string, about: string, question: (signal: AbortSignal, read: () => void) => Promise<T>, isNone: (answer: T) => boolean): Promise<T> {
    const own = this.own.has(who), home = this.homes.get(`${who} ${about}`);
    const places = own ? undefined : home ? this.acceptedPlaces : this.strangers.places;
    await places?.take();
    const started = this.now();
    try {
      const lately = (at: number | undefined) => at !== undefined && started - at < WINDOW_MS;
      const before = this.unanswered.get(`${who} ${about}`);
      if (before && lately(before.at)) throw before.error;
      // What failed about another ID says nothing of this one at its home.
      if (!home && lately(this.silent.get(who))) throw new NotAsked(`${who} is not asked: it did not answer another question a moment ago`);
      const spent = own ? undefined : home ?? this.strangers.spent;
      const whole = own ? OWN_READ_MS : OTHERS_READ_MS;
      const limit = Math.min(whole, spent ? OTHERS_TIME_MS - spent.at(started) : whole);
      if (limit <= 0) throw new NotAsked(`${who} is not asked: ${home ? "it" : "the registries of strangers"} took all the time there is for now`);
      spent?.begin(started);
      try {
        return await this.within(who, about, limit, limit < whole, question, isNone);
      } finally {
        spent?.end(this.now());
      }
    } finally {
      places?.leave();
    }
  }

  private async within<T>(who: string, about: string, limit: number, cutShort: boolean, question: (signal: AbortSignal, read: () => void) => Promise<T>, isNone: (answer: T) => boolean): Promise<T> {
    const controller = new AbortController(), started = this.now(), watch = listening.begin();
    // Its timer stands still on a machine that sleeps, and the clock goes on.
    const heldUp = () => watch.heldUp() > HELD_UP_MS || this.now() - started > limit + HELD_UP_MS;
    let late: Error | undefined, read = false, again = false, timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      const up = () => {
        // What came while nobody listened is still read: the answer first, then the clock.
        if (!cutShort && !again && heldUp()) {
          again = true;
          timer = setTimeout(up, HELD_UP_MS);
          return;
        }
        late = cutShort ? new NotAsked(`${who} had only the time that was left`)
          : again ? new NotAsked(`the reader was held up while it asked ${who}`)
          : read ? new NotAsked(`the answer of ${who} takes longer to check than there is time`) : new Error(`${who} did not answer in ${limit / 1000} s`);
        controller.abort(late);
        reject(late);
      };
      timer = setTimeout(up, limit);
    });
    try {
      const answer = await Promise.race([question(controller.signal, () => { read = true; }), timeout]);
      if (isNone(answer)) this.failed(who, about, new Error(`${who} did not answer a moment ago`));
      return answer;
    } catch (error) {
      if (isDNSAnswer(error) || answered(error)) throw error;
      // The next look asks again.
      if (late instanceof NotAsked) throw late;
      if (!late && !(error instanceof ResponseTooLargeError) && heldUp()) throw new NotAsked(`the reader was held up while it asked ${who}`);
      const failure = error instanceof ResponseTooLargeError ? new NotAsked(`the answer of ${who} is longer than the limit to what is read of it`)
        : error instanceof Error ? error : new Error(String(error));
      this.failed(who, about, failure, !!late);
      throw failure;
    } finally {
      clearTimeout(timer);
      watch.end();
    }
  }
}

const listening = new Listening();

/** The time in one window in which there was a question open. Questions side by side take it once. */
class Spent {
  private since = -Infinity;
  private ms = 0;
  private open = 0;
  private from = 0;

  at(now: number): number {
    if (now - this.since >= WINDOW_MS) {
      this.since = this.from = now;
      this.ms = 0;
    }
    return this.ms + (this.open ? Math.max(0, now - this.from) : 0);
  }

  begin(now: number): void {
    if (this.open++ === 0) this.from = now;
  }

  end(now: number): void {
    if (--this.open === 0) this.ms += Math.max(0, now - this.from);
  }
}

/** So many at once; who waited longest is next. */
class Places {
  private taken = 0;
  private readonly waiting: Array<() => void> = [];

  constructor(private readonly most: number) {}

  async take(): Promise<void> {
    if (this.taken < this.most) this.taken += 1;
    else await new Promise<void>((resolve) => this.waiting.push(resolve));
  }

  leave(): void {
    const next = this.waiting.shift();
    if (next) next();
    else this.taken -= 1;
  }
}

/** The ID that a registry is asked about, or else the question itself. */
function askedAbout({ pathname }: URL): string {
  const id = /^\/v1\/did\/([^/]+)\//.exec(pathname)?.[1];
  return id ? decodeURIComponent(id) : pathname;
}

/** DNS says that there is no such record: that is an answer. */
function isDNSAnswer(error: unknown): boolean {
  return ["ENOTFOUND", "ENODATA", "ENOENT"].includes((error as { code?: string } | null)?.code ?? "");
}
