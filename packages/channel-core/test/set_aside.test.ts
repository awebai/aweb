import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { consumeAgentEvents, DeliveryStore, PinStore, type AgentEvent } from "../src/index.js";
import { HELD_MAX, HELD_OF_ONE_SENDER_MAX, SetAside, type HeldMessage } from "../src/set_aside.js";

// Messages that are not shown wait beside the queue, and are tried again.

const held = (sender: string, n: number, refused = false): HeldMessage => ({ kind: "mail", conversationID: "c", messageID: `${sender}-${n}`, sender, refused });

/** A side with its record; well names the senders whose messages come out. */
function side(given: { well?: Set<string>; cost?: number; unread?: HeldMessage[]; record?: Set<string>; tell?: () => void } = {}) {
  let now = 0, saves = 0, pages = 0;
  const record = given.record ?? new Set<string>(), tried: string[] = [], shown: string[] = [], lines: string[] = [], well = given.well ?? new Set<string>();
  const aside: SetAside = new SetAside({
    record: { heldKeys: () => [...record], hold: (key) => { record.add(key); }, release: (key) => { record.delete(key); }, save: async () => { saves += 1; } },
    attempt: async (message) => {
      tried.push(message.messageID);
      now += given.cost ?? 0;
      if (well.has(message.sender)) shown.push(message.messageID);
      else await aside.add(message);
      return true;
    },
    unread: async (cursor) => {
      pages += 1;
      // As the service: what comes after a message, whatever was read before it.
      const all = given.unread ?? [], rest = all.slice(cursor ? all.findIndex(({ messageID }) => messageID === cursor) + 1 : 0).filter(({ messageID }) => !shown.includes(messageID));
      return { messages: rest.slice(0, 50), next: rest.length > 50 ? rest[49].messageID : undefined };
    },
    tell: async (line) => { given.tell?.(); lines.push(line); },
    command: (words) => `aweb ${words}`, readsRoom: false, log: () => {}, now: () => now,
  });
  return { aside, record, tried, shown, lines, well, pages: () => pages, saves: () => saves, later: (ms: number) => { now += ms; } };
}

test("five thousand of one stranger are one question in a round, and a bounded record", async () => {
  const one = side();
  for (let n = 0; n < 5_000; n++) await one.aside.add(held("stranger", n));
  await one.aside.add(held("carol", 0));
  expect(one.record.size).toBe(HELD_OF_ONE_SENDER_MAX + 2); // And that there is more, and Carol's.
  one.later(10_000);
  await one.aside.round();
  expect(one.tried).toEqual(["stranger-0", "carol-0"]);
  expect(one.pages()).toBe(0);
  // After a restart too.
  const again = side({ record: one.record });
  again.later(10_000);
  await again.aside.round();
  expect(again.tried).toHaveLength(2);
  expect(again.pages()).toBe(0);
});

test("what is more than is kept comes from the unread mail once the sender can be checked: none is lost, none of another is taken", async () => {
  const mails = Array.from({ length: 330 }, (_, n) => held("ann", n));
  const one = side({ unread: [...mails, held("never-held", 0)].reverse() });
  for (const mail of mails) await one.aside.add(mail);
  one.well.add("ann").add("never-held");
  for (let round = 0; round < 20 && one.aside.size > 0; round++) { one.later(10 * 60_000); await one.aside.round(); }
  expect([...one.shown].sort()).toEqual(mails.map(({ messageID }) => messageID).sort());
  expect(one.record.size).toBe(0);
});

test("many senders share the record: each keeps a place, and the one with the most gives room", async () => {
  const one = side();
  for (let s = 0; s < 12; s++) for (let n = 0; n < 100; n++) await one.aside.add(held(`s${s}`, n));
  for (let s = 0; s < 50; s++) await one.aside.add(held(`late${s}`, 0));
  await one.aside.round();
  expect(one.lines[0]).toContain(", and more than are counted here.");
  expect(one.aside.size).toBeLessThanOrEqual(HELD_MAX + 12);
  expect([...one.record].filter((key) => key.includes("late"))).toHaveLength(50);
});

test("a round ends in time, and who waited longest is first in the next", async () => {
  const one = side({ cost: 5_000 });
  for (let s = 0; s < 6; s++) await one.aside.add(held(`s${s}`, 0));
  one.later(10_000);
  await one.aside.round();
  expect(one.tried).toEqual(["s0-0", "s1-0"]);
  one.later(20_000);
  await one.aside.round();
  await one.aside.round();
  expect(one.tried).toEqual(["s0-0", "s1-0", "s2-0", "s3-0", "s4-0", "s5-0"]);
});

test("one that never comes out holds none of the same name", async () => {
  const one = side();
  let shown = 0;
  await one.aside.add(held("ann", 0)); await one.aside.add(held("ann", 1));
  one.later(10_000); await one.aside.round();
  one.later(20_000); await one.aside.round(); shown = one.tried.length;
  expect(shown).toBe(2);
  expect(one.tried).toEqual(["ann-0", "ann-1"]);
});

test("one that is refused is tried seldom", async () => {
  const one = side();
  await one.aside.add(held("ann", 0)); await one.aside.add(held("mallory", 0, true));
  for (let i = 0; i < 6 * 60; i++) { one.later(10_000); await one.aside.round(); } // An hour.
  expect(one.tried.filter((id) => id.startsWith("mallory"))).toHaveLength(1);
  expect(one.tried.filter((id) => id.startsWith("ann")).length).toBeGreaterThan(6);
});

test("the agent is told once, the two apart, and again only when it starts anew, an hour later at the earliest", async () => {
  let busy = true;
  const one = side({ tell: () => { if (busy) throw new Error("working"); } });
  await one.aside.add(held("ann", 0)); await one.aside.add(held("ann", 1));
  await one.aside.round();
  expect(one.lines).toEqual([]);
  busy = false;
  await one.aside.round(); await one.aside.round();
  expect(one.lines).toEqual(["[aweb] Messages wait that were not shown: 2 whose sender cannot be checked now (tried again by itself). To list them: aweb mail inbox"]);
  await one.aside.add({ ...held("mallory", 0, true), kind: "chat" });
  await one.aside.round();
  expect(one.lines[1]).toBe("[aweb] Messages wait that were not shown: 2 whose sender cannot be checked now (tried again by itself), 1 refused (the sender is contradicted, or the text cannot be opened). To list them: aweb mail inbox ; aweb chat pending");
  one.well.add("ann").add("bea");
  one.later(10_000); await one.aside.round();
  one.well.delete("bea");
  await one.aside.add(held("bea", 0)); await one.aside.round();
  expect(one.lines).toHaveLength(2);
  one.later(60 * 60_000); await one.aside.round();
  expect(one.lines).toHaveLength(3);
});

/** The loop with a side, at a service that keeps what is unread. */
async function loop(messages: Array<Record<string, any>>, given: { status: (id: string, tries: number) => string; meanwhile?: (unread: Set<string>) => void; until: (state: { shown: string[]; asked: Map<string, number>; held: number }) => boolean; slowSave?: number; steps?: number; failSave?: boolean; failAck?: number; unreadMore?: number; replay?: boolean; events?: string[]; lines?: string[] }) {
  const path = join(await mkdtemp(join(tmpdir(), "set-aside-")), "delivered.json"), store = await DeliveryStore.load(path), save = store.save.bind(store);
  let saves = 0;
  store.save = async () => { if (saves === 0 && given.failSave) { saves++; throw new Error("disk full"); } if (saves++ === 0 && given.slowSave) await new Promise((resolve) => setTimeout(resolve, given.slowSave)); await save(); };
  const unread = new Set(messages.map(({ message_id }) => message_id as string)), shown: string[] = [], marked: string[] = [], asked = new Map<string, number>();
  const client = {
    get: async (url: string) => {
      const { pathname, searchParams } = new URL(url, "https://aweb.example"), id = searchParams.get("message_id");
      const chat = pathname.startsWith("/v1/chat");
      // Newer unread messages of others fill the page.
      if (chat && !id && given.unreadMore && given.unreadMore-- > 0) return { messages: Array.from({ length: Number(searchParams.get("limit")) }, (_, n) => row(`other-${n}`, { session_id: "s1", conversation_id: "s1" })) };
      // By its ID a chat message comes also when it was read.
      return { messages: structuredClone(messages.filter((m) => (m.session_id !== undefined) === chat && (id ? m.message_id === id && (chat || unread.has(id)) : unread.has(m.message_id)))) };
    },
    post: async (url: string, body?: { message_ids?: string[] }) => { if (given.failAck && given.failAck-- > 0) throw new Error("ack failed"); for (const id of body?.message_ids ?? [url.split("/")[3]]) { marked.push(id); unread.delete(id); } return {}; },
  };
  const trust = {
    resolveTrustMetadata: async () => undefined,
    normalizeResolvedTrust: async (...args: unknown[]) => { const id = String(args[9]).split("/")[1]; asked.set(id, (asked.get(id) ?? 0) + 1); return { status: given.status(id, asked.get(id)!), stored: false }; },
  };
  async function* events(): AsyncGenerator<AgentEvent> {
    for (const { message_id, session_id } of messages) if (given.events?.includes(message_id) ?? true) yield (session_id ? { type: "chat_message", message_id, session_id } : { type: "mail_message", message_id }) as AgentEvent;
    if (given.replay) yield { type: "mail_message", message_id: messages[0].message_id } as AgentEvent;
    for (let i = 0; i < (given.steps ?? 100); i++) { await new Promise((resolve) => setTimeout(resolve, 5)); if (i === 5) given.meanwhile?.(unread); if (given.until({ shown, asked, held: store.heldKeys().length })) return; }
  }
  const applied: boolean[] = [];
  await consumeAgentEvents({ client, trust, pinStore: new PinStore(), pinStoreWriter: { compareAndSet: async () => {} }, deliveryStore: store,
    self: { alias: "bob", address: "home.example/bob", did: "did:key:zBob", stableID: "did:aw:bob" }, setAside: { command: (words) => `aweb ${words}`, everyMs: 5, now: () => Date.now() * 100 }, // Ten seconds in a tenth of one.
    onAwakening: async ({ kind, content, meta }: { kind: string; content: string; meta: Record<string, string> }) => { if (kind !== "channel") shown.push(meta.message_id); else given.lines?.push(content); } } as never, new Set(), events(), () => {},
    { track: (delivery: Promise<boolean>) => { void delivery.then((ok) => applied.push(ok)); } });
  return { shown, marked, asked, applied, record: await readFile(path, "utf8").catch(() => "") };
}
const row = (id: string, more: Record<string, unknown> = {}) => ({ message_id: id, from_agent_id: "a", from_agent: "ann", from_alias: "ann", from_address: `other.example/${id}`, to_alias: "bob", subject: "s", body: id, priority: "normal", created_at: "2026-12-24T00:00:00Z", timestamp: "2026-12-24T00:00:00Z", ...more });

test.each([["mail", {}], ["chat", { session_id: "s1", conversation_id: "s1" }]] as const)("a %s that is set aside is applied for its event and marked read for nobody", async (_, more) => {
  const { shown, marked, applied, record } = await loop([row("m0", more), row("m1", more)], { status: (id) => (id === "m0" ? "verification_stale" : "verified"), until: ({ shown }) => shown.length === 1 });
  expect(shown).toEqual(["m1"]);
  expect(applied).toEqual([true, true]);
  expect(marked).toEqual(["m1"]);
  expect(record).toMatch(/held:\[[^\n]*m0/);
});

test.each([["mail", {}], ["chat", { session_id: "s1", conversation_id: "s1" }]] as const)("a %s comes out once its sender can be checked, once", async (_, more) => {
  const { shown, marked, record } = await loop([row("m0", more)], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), steps: 3_000, until: ({ shown, held }) => shown.length > 0 && held === 0 });
  expect(shown).toEqual(["m0"]);
  expect(marked).toEqual(["m0"]);
  expect(record).not.toContain("held:");
});

test.each([["mail", {}], ["chat", { session_id: "s1", conversation_id: "s1" }]] as const)("a %s that the agent reads itself is not shown again, nor kept", async (_, more) => {
  const { shown, asked, marked, record } = await loop([row("m0", more)], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), meanwhile: (unread) => unread.clear(), steps: 3_000, until: ({ asked, held }) => asked.size > 0 && held === 0 });
  expect(shown).toEqual([]);
  expect(asked.get("m0")).toBe(1);
  expect(marked).toEqual([]);
  expect(record).not.toContain("held:");
});

test("one whose turn comes while its event is still at work is not taken for done", async () => {
  const { shown, record } = await loop([row("m0")], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), slowSave: 250, steps: 3_000, until: ({ shown, held }) => shown.length === 1 && held === 0 });
  expect(shown).toEqual(["m0"]);
  expect(record).not.toContain("held:");
});

test("more senders than have a place: the line says that there are more", async () => {
  const one = side();
  for (let s = 0; s < HELD_MAX + 1; s++) await one.aside.add(held(`s${s}`, 0));
  expect(one.record.size).toBe(HELD_MAX);
  await one.aside.round();
  expect(one.lines).toEqual([`[aweb] Messages wait that were not shown: ${HELD_MAX} whose sender cannot be checked now (tried again by itself), and more than are counted here. To list them: aweb mail inbox`]);
});

test("unread mail that was never set aside is not shown, asked about or told", async () => {
  const old = row("old"), lines: string[] = [];
  const { shown, asked } = await loop([row("m0"), old], { events: ["m0"], lines, status: (id, tries) => (id === "m0" && tries < 2 ? "verification_stale" : "verified"), steps: 3_000, until: ({ shown, held }) => shown.length > 0 && held === 0 });
  expect(shown).toEqual(["m0"]);
  expect(asked.has("old")).toBe(false);
  expect(lines).toHaveLength(1);
  expect(lines[0]).toContain(" 1 whose sender");
  const quiet: string[] = [];
  expect((await loop([old], { events: [], lines: quiet, status: () => "verified", until: () => false })).shown).toEqual([]);
  expect(quiet).toEqual([]);
});

test("with one chat message of a sender come the others that wait in that chat, in their order, and none of another's", async () => {
  const more = { session_id: "s1", conversation_id: "s1", from_address: "other.example/ann" };
  const { shown } = await loop([row("m0", more), row("m1", more), row("x", { ...more, from_address: "other.example/x" })], { events: ["m0"], status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), steps: 3_000, until: ({ shown }) => shown.includes("m1") });
  expect(shown).toEqual(["m0", "m1"]);
});

test.each([["two hundred and fifty newer ones of a stranger lie before it", 150, 250, 0], ["a thousand others took its places", 3, 0, 1_200]])("mail beyond the bound is found when %s", async (_, mails, newer, others) => {
  const ann = Array.from({ length: mails }, (_, n) => held("ann", n)), stranger = Array.from({ length: newer }, (_, n) => held("stranger", n)), many = Array.from({ length: others }, (_, n) => held(`s${n}`, 0));
  const one = side({ unread: [...many.reverse(), ...stranger, ...[...ann].reverse()] });
  for (const mail of [...ann, ...stranger, ...many]) await one.aside.add(mail);
  one.well.add("ann");
  for (let round = 0; round < 200; round++) { one.later(60_000); await one.aside.round(); }
  expect(one.shown.filter((id) => id.startsWith("ann")).sort()).toEqual(ann.map(({ messageID }) => messageID).sort());
  expect([...one.record].filter((key) => key.includes('"ann"'))).toEqual([]);
});

test("chat messages beyond the bound come with the rest of that chat, and no mark of theirs stays", async () => {
  const more = { session_id: "s1", conversation_id: "s1", from_address: "other.example/ann", from_did: "did:key:zAnn" };
  const messages = Array.from({ length: 150 }, (_, n) => row(`m${n}`, more));
  const { shown, record } = await loop(messages, { status: (_id, tries) => (tries <= 150 ? "verification_stale" : "verified"), steps: 4_000, until: ({ shown, held }) => shown.length === 150 && held === 0 });
  expect([...shown].sort()).toEqual(messages.map(({ message_id }) => message_id).sort());
  expect(record).not.toContain("held:");
}, 30_000);

test("newer mail that comes while the rest of a sender's is looked for is found too", async () => {
  const mails = (sender: string, from: number, n: number) => Array.from({ length: n }, (_, i) => held(sender, from + i));
  const unread: HeldMessage[] = [], one = side({ unread });
  const come = async (messages: HeldMessage[]) => { for (const mail of messages) { unread.unshift(mail); await one.aside.add(mail); } };
  await come(mails("ann", 0, 150)); await come(mails("stranger", 0, 450));
  one.well.add("ann");
  one.later(10_000); await one.aside.round(); // A hundred come out, and the search begins behind the stranger's.
  one.well.delete("ann");
  await come(mails("ann", 150, 150));
  one.later(60_000); await one.aside.round();
  one.well.add("ann");
  for (let round = 0; round < 60; round++) { one.later(10 * 60_000); await one.aside.round(); }
  expect(new Set(one.shown.filter((id) => id.startsWith("ann"))).size).toBe(300);
  expect([...one.record].filter((key) => key.includes('"ann"'))).toEqual([]);
});

/** Until the waiting one comes out: what cannot be opened stays so. */
async function until(one: ReturnType<typeof mixed>, limit = 24 * 360) {
  for (let i = 1; i <= limit; i++) { one.later(10_000); await one.aside.round(); if (one.shown.length) return i; }
  return limit;
}
function mixed() {
  const one = side(), shown: string[] = [];
  let dns = false;
  const aside: SetAside = new SetAside({ record: { heldKeys: () => [], hold: () => {}, release: () => {}, save: async () => {} }, command: (words) => `aweb ${words}`, readsRoom: false, log: () => {}, now: () => clock, tell: async () => {}, unread: async () => ({ messages: [] }),
    attempt: async (message) => { if (!message.refused && dns) shown.push(message.messageID); else await aside.add(message); return true; } });
  let clock = 0;
  return { ...one, aside, shown, later: (ms: number) => { clock += ms; }, back: () => { dns = true; } };
}

test("one that waits comes out at the first try after its sender can be checked, whatever of theirs cannot be opened", async () => {
  const one = mixed();
  for (let n = 0; n < 20; n++) await one.aside.add({ ...held("ann", n, true), messageID: `sealed-${n}` });
  await one.aside.add(held("ann", 0));
  one.back();
  expect(await until(one)).toBe(1);
  const other = mixed();
  await other.aside.add(held("ann", 0));
  await other.aside.add({ ...held("ann", 1, true), messageID: "sealed" });
  other.back();
  expect(await until(other)).toBe(1);
});

test("one that turns out to be refused leaves those that wait, is told as such, and is kept once", async () => {
  const record = new Set<string>(), lines: string[] = [];
  let now = 0;
  const aside: SetAside = new SetAside({ record: { heldKeys: () => [...record], hold: (key) => { record.add(key); }, release: (key) => { record.delete(key); }, save: async () => {} }, command: (words) => `aweb ${words}`, readsRoom: false, log: () => {}, now: () => now,
    tell: async (line) => { lines.push(line); }, unread: async () => ({ messages: [] }), attempt: async (message) => { await aside.add({ ...message, refused: true }); return true; } });
  await aside.add(held("ann", 0));
  now = 10_000; await aside.round(); await aside.round();
  expect(lines.at(-1)).toContain(": 1 refused");
  expect(aside.size).toBe(1);
  expect([...record]).toEqual([JSON.stringify(["mail", "c", "ann-0", "ann", true])]);
});

test("a message is not held before that is on disk: its event has failed, and the next one of it saves it", async () => {
  const { applied, record } = await loop([row("m0")], { status: () => "verification_stale", failSave: true, replay: true, until: () => false, steps: 5 });
  expect(applied).toEqual([false, true]);
  expect(record).toMatch(/held:\[[^\n]*m0/);
  // Also when nothing saves it, no later event of it counts.
  let fail = true;
  const aside = new SetAside({ record: { heldKeys: () => [], hold: () => {}, release: () => {}, save: async () => { if (fail) throw new Error("disk full"); } },
    attempt: async () => true, unread: async () => ({ messages: [] }), tell: async () => {}, command: (words) => `aweb ${words}`, readsRoom: false, log: () => {} });
  for (let i = 0; i < 2; i++) await expect(aside.add(held("ann", 0))).rejects.toThrow("disk full");
  fail = false;
  await aside.add(held("ann", 0));
});

test.each([["mail", {}], ["chat", { session_id: "s1", conversation_id: "s1" }]] as const)("a %s that came out is marked read until that succeeds, and shown once", async (_, more) => {
  const { shown, marked, record } = await loop([row("m0", more)], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), failAck: 2, steps: 3_000, until: ({ shown, held }) => shown.length > 0 && held === 0 });
  expect(shown).toEqual(["m0"]);
  expect(marked).toEqual(["m0"]);
  expect(record).not.toContain("held:");
});

test("a chat message behind a full page of newer unread ones is not taken for read", async () => {
  const { shown } = await loop([row("m0", { session_id: "s1", conversation_id: "s1" })], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), unreadMore: 2, steps: 3_000, until: ({ held }) => held === 0 });
  expect(shown).toEqual(["m0"]);
});

test("deliveries do not push out what is held", async () => {
  const path = join(await mkdtemp(join(tmpdir(), "set-aside-")), "delivered.json"), store = await DeliveryStore.load(path);
  store.hold("a held one");
  for (let n = 0; n < 5_001; n++) store.mark(`mail:c:${n}`);
  await store.save();
  const again = await DeliveryStore.load(path);
  expect(again.heldKeys()).toEqual(["a held one"]);
  expect(again.has("mail:c:0")).toBe(false);
  expect(again.has("mail:c:5000")).toBe(true);
}, 60_000);

test("what is marked while the record is being saved is not dropped by that save", async () => {
  const path = join(await mkdtemp(join(tmpdir(), "set-aside-")), "delivered.json"), store = await DeliveryStore.load(path);
  store.mark("mail:c:first");
  let saving = true;
  const held: string[] = [], first = store.save().finally(() => { saving = false; });
  while (saving) { held.push(`h${held.length}`); store.hold(held.at(-1)!); await new Promise((resolve) => setImmediate(resolve)); }
  await first;
  expect(store.heldKeys()).toEqual(held);
  await store.save();
  expect((await DeliveryStore.load(path)).heldKeys()).toEqual(held);
});
