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
      const from = Number(cursor ?? 0), waiting = (given.unread ?? []).filter(({ messageID }) => !shown.includes(messageID));
      return { messages: waiting.slice(from, from + 50), next: from + 50 < waiting.length ? String(from + 50) : undefined };
    },
    tell: async (line) => { given.tell?.(); lines.push(line); },
    command: "aweb", log: () => {}, now: () => now,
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
async function loop(messages: Array<Record<string, any>>, given: { status: (id: string, tries: number) => string; meanwhile?: (unread: Set<string>) => void; until: (state: { shown: string[]; asked: Map<string, number> }) => boolean; slowSave?: number }) {
  const path = join(await mkdtemp(join(tmpdir(), "set-aside-")), "delivered.json"), store = await DeliveryStore.load(path), save = store.save.bind(store);
  let saves = 0;
  store.save = async () => { if (saves++ === 0 && given.slowSave) await new Promise((resolve) => setTimeout(resolve, given.slowSave)); await save(); };
  const unread = new Set(messages.map(({ message_id }) => message_id as string)), shown: string[] = [], marked: string[] = [], asked = new Map<string, number>();
  const client = {
    get: async (url: string) => {
      const { pathname, searchParams } = new URL(url, "https://aweb.example"), id = searchParams.get("message_id");
      const chat = pathname.startsWith("/v1/chat");
      // By its ID a chat message comes also when it was read.
      return { messages: structuredClone(messages.filter((m) => (m.session_id !== undefined) === chat && (id ? m.message_id === id && (chat || unread.has(id)) : unread.has(m.message_id)))) };
    },
    post: async (url: string, body?: { message_ids?: string[] }) => { for (const id of body?.message_ids ?? [url.split("/")[3]]) { marked.push(id); unread.delete(id); } return {}; },
  };
  const trust = {
    resolveTrustMetadata: async () => undefined,
    normalizeResolvedTrust: async (...args: unknown[]) => { const id = String(args[9]).split("/")[1]; asked.set(id, (asked.get(id) ?? 0) + 1); return { status: given.status(id, asked.get(id)!), stored: false }; },
  };
  async function* events(): AsyncGenerator<AgentEvent> {
    for (const { message_id, session_id } of messages) yield (session_id ? { type: "chat_message", message_id, session_id } : { type: "mail_message", message_id }) as AgentEvent;
    for (let i = 0; i < 100; i++) { await new Promise((resolve) => setTimeout(resolve, 5)); if (i === 5) given.meanwhile?.(unread); if (given.until({ shown, asked })) return; }
  }
  const applied: boolean[] = [];
  await consumeAgentEvents({ client, trust, pinStore: new PinStore(), pinStoreWriter: { compareAndSet: async () => {} }, deliveryStore: store,
    self: { alias: "bob", address: "home.example/bob", did: "did:key:zBob", stableID: "did:aw:bob" }, setAside: { command: "aweb", everyMs: 5, now: () => Date.now() * 100 }, // Ten seconds in a tenth of one.
    onAwakening: async ({ kind, meta }: { kind: string; meta: Record<string, string> }) => { if (kind !== "channel") shown.push(meta.message_id); } } as never, new Set(), events(), () => {},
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
  const { shown, marked, record } = await loop([row("m0", more)], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), until: () => false });
  expect(shown).toEqual(["m0"]);
  expect(marked).toEqual(["m0"]);
  expect(record).not.toContain("held:");
});

test.each([["mail", {}], ["chat", { session_id: "s1", conversation_id: "s1" }]] as const)("a %s that the agent reads itself is not shown again, nor kept", async (_, more) => {
  const { shown, asked, marked, record } = await loop([row("m0", more)], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), meanwhile: (unread) => unread.clear(), until: () => false });
  expect(shown).toEqual([]);
  expect(asked.get("m0")).toBe(1);
  expect(marked).toEqual([]);
  expect(record).not.toContain("held:");
});

test("one whose turn comes while its event is still at work is not taken for done", async () => {
  const { shown, record } = await loop([row("m0")], { status: (_id, tries) => (tries < 2 ? "verification_stale" : "verified"), slowSave: 250, until: () => false });
  expect(shown).toEqual(["m0"]);
  expect(record).not.toContain("held:");
});
