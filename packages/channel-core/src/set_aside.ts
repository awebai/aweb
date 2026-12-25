import { createHash } from "node:crypto";

/** A message that was not shown: its sender is not confirmed, or it cannot be opened. */
export interface HeldMessage {
  kind: "mail" | "chat";
  /** Of a chat, its session. */
  conversationID: string;
  messageID: string;
  /** Whom the row names, for telling one sender's messages from another's. */
  sender: string;
  /** It will hardly come out: a sender who is contradicted, or a text that cannot be opened. */
  refused: boolean;
}

/** Where what is held is kept over a restart (DeliveryStore). */
export interface HeldRecord {
  heldKeys(): string[];
  hold(key: string): void;
  release(key: string): void;
  save(): Promise<void>;
}

export interface SetAsideOptions {
  record: HeldRecord;
  /**
   * Does for one message what its event did. A message that is held again is
   * added again. False when it could not be tried, since its event is at work.
   */
  attempt(message: HeldMessage): Promise<boolean>;
  /** A page of the reader's unread mail, as it would be held, newest first. */
  unread(cursor?: string): Promise<{ messages: HeldMessage[]; next?: string }>;
  /** One line for the agent. It throws while the agent cannot be told. */
  tell(line: string): Promise<void>;
  /** The commands that list what waits. */
  command: string;
  log(message: string): void;
  now?: () => number;
}

export const ROUND_MS = 10_000;
/** What one round may take: so many senders, and so much time. */
const ROUND_SENDERS = 16;
const ROUND_TIME_MS = 10_000;
const ROUND_PAGES = 4;
const WAITING_DELAYS_MS = [10_000, 10 * 60_000] as const;
const REFUSED_DELAYS_MS = [30 * 60_000, 6 * 60 * 60_000] as const;
const TOLD_AGAIN_MS = 60 * 60_000;
export const HELD_MAX = 1_000;
export const HELD_OF_ONE_SENDER_MAX = 100;

interface Sender {
  messages: Map<string, HeldMessage>;
  /** More of theirs waits than is kept here; the unread mail has it. */
  more: boolean;
  refused: boolean;
  delay: number;
  due: number;
  tried: number;
}

export function senderKey(row: { from_did?: string; from_stable_id?: string; from_address?: string }): string {
  return createHash("sha256").update(JSON.stringify([row.from_did ?? "", row.from_stable_id ?? "", row.from_address ?? ""])).digest("hex").slice(0, 24);
}

/**
 * Messages that were not shown, beside the queue of the others. They stay unread
 * at the service and are tried again: one question for each sender, whoever waited
 * longest first, with a bound for each round. The agent is told once that they wait.
 */
export class SetAside {
  private readonly senders = new Map<string, Sender>();
  private readonly told = { waiting: { some: false, at: -Infinity }, refused: { some: false, at: -Infinity } };
  private readonly now: () => number;
  private trying: { id: string; heldAgain: boolean } | undefined;

  constructor(private readonly options: SetAsideOptions) {
    this.now = options.now ?? Date.now;
    for (const key of options.record.heldKeys()) {
      const message = parseKey(key);
      if (message) this.put(message);
      else options.record.release(key);
    }
  }

  /** Whether anything waits. */
  get size(): number {
    return [...this.senders.values()].reduce((sum, { messages, more }) => sum + messages.size + (more ? 1 : 0), 0);
  }

  /** Durable when it returns: only then may the event count as applied. */
  async add(message: HeldMessage): Promise<void> {
    if (this.trying?.id === messageKey(message)) this.trying.heldAgain = true;
    if (this.put(message)) await this.options.record.save();
  }

  /** The agent is told, and some of what waits is tried again. */
  async round(): Promise<void> {
    await this.tell();
    const started = this.now(), inTime = () => this.now() - started < ROUND_TIME_MS;
    const due = [...this.senders].filter(([, sender]) => sender.due <= started).sort(([, a], [, b]) => a.tried - b.tried).slice(0, ROUND_SENDERS);
    let changed = false;
    try {
      for (const [key, sender] of due) {
        if (!inTime()) break;
        sender.tried = this.now();
        // Who comes out with one message has the others tried at once.
        while (inTime()) {
          if (sender.messages.size === 0 && sender.more) await this.refill(key, sender);
          const [id, message] = sender.messages.entries().next().value ?? [];
          if (!id || !message) break;
          this.trying = { id, heldAgain: false };
          const tried = await this.options.attempt(message);
          const heldAgain = this.trying.heldAgain || !tried;
          // Held again, it goes behind the others: one that never comes out holds none of them.
          const now = sender.messages.get(id) ?? message;
          sender.messages.delete(id);
          if (heldAgain) {
            sender.messages.set(id, now);
            sender.delay = Math.min(sender.delay * 2, delays(sender)[1]);
            sender.due = this.now() + sender.delay;
            this.options.record.hold(recordKey(now)); // It is not old while it is tried.
            changed = true;
            break;
          }
          this.options.record.release(recordKey(now));
          changed = true;
          sender.delay = delays(sender)[0];
          sender.due = this.now();
        }
        if (sender.messages.size === 0 && !sender.more) this.senders.delete(key);
      }
    } catch (error) {
      // The agent or the service cannot take a message now: the next round goes on here.
      this.options.log(`aweb: messages that wait are tried again later: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      this.trying = undefined;
      this.count(); // Nothing left is a new start, also between two lines.
      if (changed) await this.options.record.save();
    }
  }

  /** Rounds, until the signal ends them. */
  async run(signal: AbortSignal, everyMs = ROUND_MS): Promise<void> {
    while (!signal.aborted) {
      await new Promise<void>((resolve) => {
        const done = () => { clearTimeout(timer); signal.removeEventListener("abort", done); resolve(); };
        const timer = setTimeout(done, everyMs);
        signal.addEventListener("abort", done, { once: true });
      });
      if (signal.aborted) return;
      try { await this.round(); } catch (error) {
        this.options.log(`aweb: messages that wait: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  private put(message: HeldMessage): boolean {
    const id = messageKey(message);
    let sender = this.senders.get(message.sender);
    if (!sender) {
      // The senders with the most give room, and then those who were refused.
      if (this.size >= HELD_MAX && !this.makeRoom()) return false;
      const [delay] = delays(message);
      sender = { messages: new Map(), more: false, refused: message.refused, delay, due: this.now() + delay, tried: 0 };
      this.senders.set(message.sender, sender);
    }
    const before = sender.messages.get(id);
    if (before?.refused === message.refused) return false;
    if (before) this.options.record.release(recordKey(before));
    else if (message.messageID === "" || sender.messages.size >= HELD_OF_ONE_SENDER_MAX || (this.size >= HELD_MAX && !this.makeRoom())) {
      if (sender.more) return false;
      sender.more = true;
      this.options.record.hold(recordKey({ ...message, messageID: "", conversationID: "" }));
      return true;
    }
    if (sender.refused !== message.refused) {
      sender.refused = message.refused;
      sender.delay = delays(message)[0];
      sender.due = this.now() + sender.delay;
    }
    sender.messages.set(id, message);
    this.options.record.hold(recordKey(message));
    return true;
  }

  private makeRoom(): boolean {
    const most = [...this.senders].sort(([, a], [, b]) => b.messages.size - a.messages.size)[0];
    if (most && most[1].messages.size > 1) {
      const [key, sender] = most, last = [...sender.messages.values()].at(-1)!;
      sender.messages.delete(messageKey(last));
      this.options.record.release(recordKey(last));
      if (!sender.more) {
        sender.more = true;
        this.options.record.hold(recordKey({ ...last, sender: key, messageID: "", conversationID: "" }));
      }
      return true;
    }
    const refused = [...this.senders].find(([, sender]) => sender.refused);
    if (!refused) return false;
    for (const message of refused[1].messages.values()) this.options.record.release(recordKey(message));
    return this.senders.delete(refused[0]);
  }

  /** More of a sender who came out, from the unread mail. */
  private async refill(key: string, sender: Sender): Promise<void> {
    let cursor: string | undefined;
    for (let page = 0; page < ROUND_PAGES; page += 1) {
      const { messages, next } = await this.options.unread(cursor);
      for (const message of messages) {
        if (message.sender === key && sender.messages.size < HELD_OF_ONE_SENDER_MAX) sender.messages.set(messageKey(message), message);
      }
      cursor = next;
      if (!cursor) break;
    }
    if (sender.messages.size < HELD_OF_ONE_SENDER_MAX) {
      sender.more = false;
      this.options.record.release(recordKey({ kind: "mail", sender: key, refused: sender.refused, messageID: "", conversationID: "" }));
    }
    for (const message of sender.messages.values()) this.options.record.hold(recordKey(message));
    await this.options.record.save();
  }

  private count() {
    const count = { waiting: 0, refused: 0 }, kinds = new Set<string>();
    let more = false;
    for (const sender of this.senders.values()) {
      more ||= sender.more;
      for (const { refused, kind } of sender.messages.values()) {
        count[refused ? "refused" : "waiting"] += 1;
        kinds.add(kind);
      }
    }
    for (const kind of ["waiting", "refused"] as const) if (count[kind] === 0) this.told[kind].some = false;
    return { count, kinds, more };
  }

  private async tell(): Promise<void> {
    const { count, kinds, more } = this.count();
    if (!(["waiting", "refused"] as const).some((kind) => count[kind] > 0 && !this.told[kind].some && this.now() - this.told[kind].at >= TOLD_AGAIN_MS)) return;
    const parts = [
      ...(count.waiting ? [`${count.waiting} whose sender cannot be checked now (tried again by itself)`] : []),
      ...(count.refused ? [`${count.refused} refused (the sender is contradicted, or the text cannot be opened)`] : []),
    ];
    const { command } = this.options;
    const list = [...(kinds.has("mail") ? [`${command} mail inbox`] : []), ...(kinds.has("chat") ? [`${command} chat pending`] : [])];
    try {
      await this.options.tell(`[aweb] Messages wait that were not shown: ${parts.join(", ")}${more ? ", and more" : ""}. To list them: ${list.join(" ; ")}`);
    } catch { return; } // The next round tells it.
    for (const kind of ["waiting", "refused"] as const) if (count[kind] > 0) this.told[kind] = { some: true, at: this.now() };
  }
}

function delays({ refused }: { refused: boolean }): readonly [number, number] {
  return refused ? REFUSED_DELAYS_MS : WAITING_DELAYS_MS;
}

function messageKey({ kind, conversationID, messageID }: HeldMessage): string {
  return JSON.stringify([kind, conversationID, messageID]);
}

function recordKey({ kind, conversationID, messageID, sender, refused }: HeldMessage): string {
  return JSON.stringify([kind, conversationID, messageID, sender, refused]);
}

function parseKey(key: string): HeldMessage | undefined {
  try {
    const [kind, conversationID, messageID, sender, refused] = JSON.parse(key) as unknown[];
    if ((kind !== "mail" && kind !== "chat") || typeof conversationID !== "string" || typeof messageID !== "string" || typeof sender !== "string" || typeof refused !== "boolean") return undefined;
    return { kind, conversationID, messageID, sender, refused };
  } catch { return undefined; }
}
