import { createHash } from "node:crypto";
import type { TaughtCommand } from "./message_presentation.js";

/** A message that was not shown: its sender is not confirmed, or it cannot be opened. */
export interface HeldMessage {
  kind: "mail" | "chat" | "room";
  /** Of a chat, its session; of a post, its room. */
  conversationID: string;
  /** "" for a chat: more of the sender's waits in it than is kept here. */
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
  /** Writes the command that lists what waits. */
  command: TaughtCommand;
  /** Whether a command reads the room here. */
  readsRoom: boolean;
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

/**
 * One sender's messages of one kind, waiting or refused. What cannot be opened
 * says nothing of whether its sender can be checked: each kind has its own queue
 * and its own clock.
 */
interface Sender {
  messages: Map<string, HeldMessage>;
  /** More of their mail waits than is kept here; the unread mail has it. */
  more: boolean;
  /** Up to where the unread mail was read for it. */
  cursor?: string;
  /** Whose they are. */
  readonly key: string;
  readonly refused: boolean;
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
  /** Some of what waits has no place here; it is only unread at the service. */
  private beyond = false;
  /** Changes of the record, and how many of them are on disk. */
  private changes = 0;
  private saved = 0;
  private trying: { message: HeldMessage; heldAgain: boolean } | undefined;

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
    // With one of a sender in a chat all of theirs there are tried.
    const tried = this.trying?.message;
    if (tried && (messageKey(tried) === messageKey(message)
      || (tried.messageID === "" && tried.kind === message.kind && tried.conversationID === message.conversationID && tried.sender === message.sender))) this.trying!.heldAgain = true;
    if (this.put(message)) this.changes += 1;
    // Also for one that is here already: its last save may have failed, or be under way.
    await this.save();
  }

  /** The agent is told, and some of what waits is tried again. */
  async round(): Promise<void> {
    await this.tell();
    const started = this.now(), inTime = () => this.now() - started < ROUND_TIME_MS;
    const due = [...this.senders.values()].filter((sender) => sender.due <= started).sort((a, b) => a.tried - b.tried).slice(0, ROUND_SENDERS);
    let changed = false;
    try {
      for (const sender of due) {
        if (!inTime()) break;
        sender.tried = this.now();
        // Who comes out with one message has the others tried at once.
        while (inTime()) {
          if (sender.messages.size === 0 && sender.more) await this.refill(sender);
          const [id, message] = sender.messages.entries().next().value ?? [];
          if (!id || !message) break;
          this.trying = { message, heldAgain: false };
          const tried = await this.options.attempt(message);
          const heldAgain = this.trying.heldAgain || !tried;
          const still = sender.messages.get(id);
          changed = true;
          if (heldAgain) {
            // It goes behind the others, so that one that never comes out holds none
            // of them; or it was found to be of the other kind, and is there now.
            if (still) {
              sender.messages.delete(id);
              sender.messages.set(id, still);
              sender.delay = Math.min(sender.delay * 2, delays(sender)[1]);
              this.options.record.hold(recordKey(still)); // It is not old while it is tried.
            }
            sender.due = this.now() + sender.delay;
            break;
          }
          sender.messages.delete(id);
          this.options.record.release(recordKey(still ?? message));
          sender.delay = delays(sender)[0];
          sender.due = this.now();
        }
        if (sender.messages.size > 0) continue;
        if (sender.more) sender.tried = 0; // They came out: the rest of theirs is looked for first.
        else this.senders.delete(groupKey(sender));
      }
    } catch (error) {
      // The agent or the service cannot take a message now: the next round goes on here.
      this.options.log(`aweb: messages that wait are tried again later: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      this.trying = undefined;
      this.count(); // Nothing left is a new start, also between two lines.
      if (changed) this.changes += 1;
      await this.save();
    }
  }

  private async save(): Promise<void> {
    const { changes } = this;
    if (this.saved >= changes) return;
    await this.options.record.save();
    this.saved = Math.max(this.saved, changes);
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
    if (this.senders.get(groupKey({ key: message.sender, refused: message.refused }))?.messages.has(id)) return false;
    const other = this.senders.get(groupKey({ key: message.sender, refused: !message.refused })), before = other?.messages.get(id);
    if (other && before) {
      other.messages.delete(id);
      this.options.record.release(recordKey(before));
    }
    const sender = this.group(message);
    if (!sender) {
      this.beyond = true;
      return !!before;
    }
    if (message.kind === "mail" && message.messageID === "") return this.markMore(sender);
    if (message.messageID !== "" && (sender.messages.size >= HELD_OF_ONE_SENDER_MAX || (this.size >= HELD_MAX && !this.makeRoom()))) return this.instead(message, sender) || !!before;
    sender.messages.set(id, message);
    this.options.record.hold(recordKey(message));
    return true;
  }

  /** Those of the message's sender and kind; undefined when there is no room for more. */
  private group(message: HeldMessage): Sender | undefined {
    const key = groupKey({ key: message.sender, refused: message.refused }), there = this.senders.get(key);
    // Those with the most give room, and then those that were refused.
    if (there || (this.size >= HELD_MAX && !this.makeRoom())) return there;
    const [delay] = delays(message);
    const sender: Sender = { messages: new Map(), more: false, key: message.sender, refused: message.refused, delay, due: this.now() + delay, tried: 0 };
    this.senders.set(key, sender);
    return sender;
  }

  /** What stands for a message that has no place of its own. False when nothing new does. */
  private instead(message: HeldMessage, sender: Sender): boolean {
    // The unread mail is searched for what may come out, and not for what was refused.
    if (message.kind === "mail" && !message.refused) return this.markMore(sender);
    if (message.kind === "chat") {
      const mark = { ...message, messageID: "" };
      if (sender.messages.has(messageKey(mark))) return false;
      sender.messages.set(messageKey(mark), mark);
      this.options.record.hold(recordKey(mark));
      return true;
    }
    this.beyond = true;
    return false;
  }

  private markMore(sender: Sender): boolean {
    sender.cursor = undefined; // What comes now is newer than where the search is.
    if (sender.more) return false;
    sender.more = true;
    this.options.record.hold(moreKey(sender.key));
    return true;
  }

  private makeRoom(): boolean {
    const [most] = [...this.senders.values()].sort((a, b) => b.messages.size - a.messages.size);
    const last = most && most.messages.size > 1 ? [...most.messages.values()].filter(({ messageID }) => messageID !== "").at(-1) : undefined;
    if (last) {
      most.messages.delete(messageKey(last));
      this.options.record.release(recordKey(last));
      this.instead(last, most);
      return true;
    }
    const refused = [...this.senders].find(([, sender]) => sender.refused);
    if (!refused) return false;
    this.beyond = true;
    for (const message of refused[1].messages.values()) this.options.record.release(recordKey(message));
    return this.senders.delete(refused[0]);
  }

  /**
   * More of a sender who came out, from the unread mail. Others' mail may lie
   * before it, so the next round reads on, and only its end says that there is no more.
   */
  private async refill(sender: Sender): Promise<void> {
    for (let page = 0; page < ROUND_PAGES; page += 1) {
      const { messages, next } = await this.options.unread(sender.cursor);
      for (const message of messages) {
        if (message.sender !== sender.key) continue;
        // The page is read again for what has no place now.
        if (sender.messages.size >= HELD_OF_ONE_SENDER_MAX) return this.save();
        sender.messages.set(messageKey(message), message);
        this.options.record.hold(recordKey(message));
        this.changes += 1;
      }
      sender.cursor = next;
      if (next) continue;
      sender.more = false;
      this.options.record.release(moreKey(sender.key));
      this.changes += 1;
      break;
    }
    await this.save();
  }

  private count() {
    const count = { waiting: 0, refused: 0 }, kinds = new Map<string, number>();
    if (this.senders.size === 0) this.beyond = false;
    let more = this.beyond;
    for (const sender of this.senders.values()) {
      more ||= sender.more;
      for (const { refused, kind, messageID } of sender.messages.values()) {
        if (messageID === "") { more = true; continue; }
        count[refused ? "refused" : "waiting"] += 1;
        kinds.set(kind, (kinds.get(kind) ?? 0) + 1);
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
    const { command, readsRoom } = this.options, rooms = kinds.get("room");
    const list = [...(kinds.has("mail") ? [command("mail inbox")] : []), ...(kinds.has("chat") ? [command("chat pending")] : []), ...(rooms && readsRoom ? [command("room read")] : [])];
    try {
      await this.options.tell(`[aweb] Messages wait that were not shown: ${parts.join(", ")}${more ? ", and more than are counted here" : ""}${rooms ? `; ${rooms} of them in the team room` : ""}.${list.length ? ` To list them: ${list.join(" ; ")}` : ""}`);
    } catch { return; } // The next round tells it.
    for (const kind of ["waiting", "refused"] as const) if (count[kind] > 0) this.told[kind] = { some: true, at: this.now() };
  }
}

function delays({ refused }: { refused: boolean }): readonly [number, number] {
  return refused ? REFUSED_DELAYS_MS : WAITING_DELAYS_MS;
}

function groupKey({ key, refused }: Pick<Sender, "key" | "refused">): string {
  return `${key} ${refused}`;
}

function messageKey({ kind, conversationID, messageID }: HeldMessage): string {
  return JSON.stringify([kind, conversationID, messageID]);
}

function recordKey({ kind, conversationID, messageID, sender, refused }: HeldMessage): string {
  return JSON.stringify([kind, conversationID, messageID, sender, refused]);
}

/** One mark for a sender: only what waits is looked for. */
function moreKey(sender: string): string {
  return recordKey({ kind: "mail", conversationID: "", messageID: "", sender, refused: false });
}

function parseKey(key: string): HeldMessage | undefined {
  try {
    const [kind, conversationID, messageID, sender, refused] = JSON.parse(key) as unknown[];
    if ((kind !== "mail" && kind !== "chat" && kind !== "room") || typeof conversationID !== "string" || typeof messageID !== "string" || typeof sender !== "string" || typeof refused !== "boolean") return undefined;
    return { kind, conversationID, messageID, sender, refused };
  } catch { return undefined; }
}
