import * as ed from "@noble/ed25519";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, consumeAgentEvents, PinStore, RegistryResolver, SenderTrustManager, type AgentEvent, type ChannelAwakening } from "../src/index.js";
import { NotAsked, RegistryReads } from "../src/identity/registry_reads.js";
import { canonicalJSON } from "../src/identity/signing.js";

// One sender's registry, or DNS, that does not answer holds the mail of nobody else.

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });
const read = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
const home = read("test-vectors/trust/identity-home-v1.json") as { stable_id: string; keys: Record<string, string>; key_seeds: Record<string, string>; logs: Record<string, unknown[]> };
const seed = (n: number) => new Uint8Array(32).fill(n);
const did = (key: Uint8Array) => computeDIDKey(ed.getPublicKey(key));
const team = "crew:home.example", OWN = "https://own.registry.test", STRANGER = "https://stranger.registry.test";
const self = { alias: "bob", address: "home.example/bob", did: did(seed(81)), stableID: "did:aw:3RbiWWrBobBobBobBobBobBobBob" };
const mate = { seed: Uint8Array.from(Buffer.from(home.key_seeds.K1, "hex")), did: home.keys.K1, id: home.stable_id, address: "" };

function mail(n: number, from: { seed: Uint8Array; did: string; id: string; address: string }) {
  const message_id = `22222222-2222-4222-8222-${String(n).padStart(12, "0")}`, conversation_id = "33333333-3333-4333-8333-333333333333", timestamp = "2026-12-24T00:00:00Z";
  const signed_payload = canonicalJSON({ body: `text ${n}`, conversation_id, from: from.address || "mate", from_did: from.did, from_stable_id: from.id, message_id, subject: "s", timestamp,
    to: self.address, to_did: self.did, to_stable_id: self.stableID, type: "mail" });
  return { message_id, conversation_id, from_agent_id: `a${n}`, from_alias: from.address.split("/")[1] ?? "mate", from_address: from.address,
    ...(from.address ? {} : { sender_membership: { team_id: team, state: "active", member_did_aw: from.id, member_did_key: from.did, member_alias: "mate" } }),
    from_did: from.did, from_stable_id: from.id, to_did: self.did,
    to_stable_id: self.stableID, to_address: self.address, subject: "s", body: `text ${n}`, priority: "normal", created_at: timestamp, signing_key_id: from.did, signed_payload,
    signature: Buffer.from(ed.sign(Buffer.from(signed_payload), from.seed)).toString("base64").replace(/=+$/, "") };
}

/** Never answers, or not wholly, until the question is given up. */
const never = (signal?: AbortSignal | null) => new Promise<never>((_, reject) => signal?.addEventListener("abort", () => reject(signal.reason), { once: true }));
const dripping = () => new Response(new ReadableStream({ start(controller) {
  const timer = setInterval(() => { try { controller.enqueue(new Uint8Array([32])); } catch { clearInterval(timer); } }, 200);
} }), { status: 200 });

type Bad = "takes the connection and never answers" | "gives one byte after another" | "answers later than anybody waits, in DNS";

const GOOD = "https://good.registry.test", known = "good.example/ann";
const owner = (key: "K1" | "K2" | "K5") => ({ seed: Uint8Array.from(Buffer.from(home.key_seeds[key], "hex")), did: home.keys[key], id: home.stable_id, address: known });

/** The strangers' messages, and then one: a teammate's, or one under a key of a sender whose home, another's registry, is well. */
async function deliver(bad: Bad, strangers: Array<{ domain: string }>, last: { seed: Uint8Array; did: string; id: string; address: string } = mate, given: {
  /** What a registry gives, in place of the usual. */
  answer?: (origin: string, path: string, signal?: AbortSignal | null) => Response | Promise<never> | undefined;
  /** The strangers are accepted, each at a home of their own. */
  accepted?: boolean;
  /** Each of the strangers has an ID and an address of their own. */
  apart?: boolean;
  /** The last message comes only when the others were shown. */
  after?: boolean;
  /** The last message comes so many times more. */
  again?: number;
  /** Takes what is written of the senders. */
  written?: unknown[];
} = {}) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const mails = [...strangers.map(({ domain }, i) => mail(i, { seed: seed(90), did: did(seed(90)), id: `did:aw:stranger${given.apart ? i : given.accepted ? i % 10 : ""}`, address: `${domain}/x${given.apart ? i : i % 10}` })), mail(99, last), ...Array.from({ length: given.again ?? 0 }, (_, i) => mail(100 + i, last))];
  const client = new APIClient("https://aweb.example", { did: self.did, stableID: self.stableID, signingKey: seed(81), teamID: team, authMode: "team", teamCertificateHeader: "synthetic" });
  vi.spyOn(client, "get").mockImplementation(async (path: string) => {
    const id = new URL(path, "https://aweb.example").searchParams.get("message_id");
    return { messages: mails.filter((m) => m.message_id === id) } as never;
  });
  vi.spyOn(client, "post").mockResolvedValue({} as never);
  const asked: string[] = [];
  const registry = new RegistryResolver((async (input: RequestInfo | URL, init?: RequestInit) => {
    const { origin, pathname } = new URL(String(input));
    asked.push(origin);
    const special = given.answer?.(origin, pathname, init?.signal);
    if (special) return special;
    if (origin === GOOD) {
      const log = home.logs["K1,K2"];
      return Response.json(pathname.includes("/addresses/") ? { did_aw: mate.id, current_did_key: home.keys.K2 } : pathname.endsWith("/log") ? log
        : { did_aw: mate.id, current_did_key: home.keys.K2, log_head: log.at(-1), id_tree: { enrolled: false } });
    }
    if (origin !== OWN) return bad === "gives one byte after another" ? dripping() : never(init?.signal);
    const log = home.logs.K1 as Array<{ new_did_key: string }>;
    return Response.json(pathname.includes("/addresses/") ? { did_aw: mate.id, current_did_key: mate.did } : pathname.endsWith("/log") ? log
      : { did_aw: mate.id, current_did_key: mate.did, log_head: log[0], id_tree: { enrolled: false } });
  }) as typeof fetch, async (name) => {
    if (name.endsWith("home.example")) return [];
    if (name.endsWith("good.example")) return [[`awid=v1; controller=${mate.did}; registry=${GOOD};`]];
    if (bad === "answers later than anybody waits, in DNS") return never();
    return [[`awid=v1; controller=${mate.did}; registry=https://${name.split(".")[1]}.registry.test;`]];
  }, undefined, { fallbackRegistryURL: OWN, identityAddress: self.address, teamID: team, teamRegistryURL: OWN, defaultRegistryURL: null });
  const started = Date.now(), shown: Array<{ text: string; status: string; at: number }> = [];
  async function* events(): AsyncGenerator<AgentEvent> {
    for (const { message_id } of mails) {
      if (given.after && message_id === mails.at(-1)!.message_id) await vi.waitFor(() => expect(shown).toHaveLength(strangers.length), 15_000);
      yield { type: "mail_message", message_id } as AgentEvent;
    }
  }
  const pinStore = new PinStore();
  if (given.accepted) strangers.forEach((_, i) => pinStore.advanceReceivedIdentityCheckpoint(`https://home${i}.registry.test`, `did:aw:stranger${i}`,
    { seq: 1, entryHash: "a".repeat(64), currentDidKey: did(seed(90)), stateHash: "", fetchedAt: 1 }));
  if (last !== mate) {
    // Accepted under K1, at their home; they have replaced it there since.
    const [first] = home.logs.K1 as Array<{ seq: number; entry_hash: string }>;
    pinStore.recordConfirmedIdentity(mate.id, known, mate.id, home.keys.K1);
    pinStore.advanceReceivedIdentityCheckpoint(GOOD, mate.id, { seq: first.seq, entryHash: first.entry_hash, currentDidKey: home.keys.K1, stateHash: "", fetchedAt: 1 });
  }
  await consumeAgentEvents({ client, self, pinStore, pinStoreWriter: { compareAndSet: async (...args: unknown[]) => { given.written?.push(args); } }, trust: new SenderTrustManager(client, registry, team, self.did, self.stableID),
    onAwakening: async ({ content, meta }: ChannelAwakening) => { shown.push({ text: content, status: meta.trust_status, at: Date.now() - started }); } } as never, new Set(), events());
  return { shown, mates: shown.find(({ text }) => text.includes("text 99"))!, asked };
}

describe.each(["takes the connection and never answers", "gives one byte after another", "answers later than anybody waits, in DNS"] as Bad[])("a stranger's registry that %s", (bad) => {
  test("costs ten messages what it costs one", async () => {
    const { shown, mates, asked } = await deliver(bad, Array.from({ length: 10 }, () => ({ domain: "stranger.example" })));
    expect(shown).toHaveLength(11);
    expect(mates.status).toBe("verified");
    expect(mates.at).toBeLessThan(7_000);
    // At most four strangers' questions are open at once, and after that it is not asked again.
    expect(asked.filter((origin) => origin === STRANGER).length).toBeLessThanOrEqual(4);
    for (const { text, status } of shown) if (!text.includes("text 99")) expect(status).toBe("verification_stale");
  }, 20_000);

  test("and ten of them, each at a registry of its own, no more than all the time there is", async () => {
    const { mates } = await deliver(bad, Array.from({ length: 10 }, (_, i) => ({ domain: `stranger${i}.example` })));
    expect(mates.status).toBe("verified");
    expect(mates.at).toBeLessThan(12_000);
  }, 20_000);
});

const HOME = "https://home.registry.test";
const nobody = { did_aw: null, current_did_key: null, log_head: null };

/** A sender with an address, read once; answer gives what its registry says to each question. */
async function readOnce(answer: (what: string) => Response, known = false) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const registry = new RegistryResolver((async (input: RequestInfo | URL) => {
    const { pathname } = new URL(String(input));
    return answer(pathname.includes("/addresses/") ? "address" : pathname.split("/").at(-1)!);
  }) as typeof fetch, async () => [[`awid=v1; controller=${mate.did}; registry=${HOME};`]], undefined, { fallbackRegistryURL: OWN, identityAddress: self.address, defaultRegistryURL: null });
  const store = new PinStore(), key = home.keys.K2;
  if (known) {
    const last = home.logs["K1,K2"].at(-1) as { seq: number; entry_hash: string };
    store.recordConfirmedIdentity(mate.id, "acme.com/bob", mate.id, key);
    store.advanceReceivedIdentityCheckpoint(HOME, mate.id, { seq: last.seq, entryHash: last.entry_hash, currentDidKey: key, stateHash: "", fetchedAt: 1 });
  }
  const before = store.toYAML(), trust = new SenderTrustManager({ get: vi.fn() } as never, registry, "crew:other.example", self.did);
  const { status } = await trust.normalizeTrust(store, "verified", "acme.com/bob", key, mate.id, undefined);
  return { status, untouched: store.toYAML() === before };
}
const right = (what: string) => {
  const log = home.logs["K1,K2"], last = log.at(-1);
  return Response.json(what === "address" ? { did_aw: mate.id, current_did_key: home.keys.K2 } : what === "log" ? log : { did_aw: mate.id, current_did_key: home.keys.K2, log_head: last });
};

test("the right answers verify", async () => {
  expect((await readOnce(right)).status).toBe("verified");
});

// Strangers use up what registries of others share; no sender's home is in it.
describe.each(["takes the connection and never answers", "answers later than anybody waits, in DNS"] as Bad[])("behind ten registries of strangers that %s", (bad) => {
  const strangers = Array.from({ length: 10 }, (_, i) => ({ domain: `stranger${i}.example` }));
  test("a sender accepted before is asked about at their home, and verified", async () => {
    const { mates } = await deliver(bad, strangers, owner("K2"));
    expect(mates.status).toBe("verified");
    expect(mates.at).toBeLessThan(12_000);
  }, 20_000);

  test("a key that they have replaced there is a mismatch, and not vouched for by silence", async () => {
    const { shown } = await deliver(bad, strangers, owner("K1"));
    expect(shown.at(-1)!.status).toBe("identity_mismatch");
  }, 20_000);
});

describe.each(["address", "key", "log"])("to the question for the %s", (question) => {
  test.each([
    ["an empty object", () => Response.json({})], ["null", () => Response.json(null)], ["fields that are null", () => Response.json(question === "log" ? [nobody] : nobody)],
    ["a list of nothing", () => Response.json([])], ["broken text", () => new Response('{"did_aw": "did:aw:', { status: 200 })], ["nothing", () => new Response("", { status: 200 })],
    ["halves of surrogate pairs", () => { const half = Object.fromEntries(Object.keys(nobody).map((field) => [field, "\ud800"])); return new Response(JSON.stringify(question === "log" ? [half] : half)); }],
    ["bytes that are no text", () => new Response(new Uint8Array([0xff, 0xfe, 0xfd]), { status: 200 })],
  ] as const)("%s is no answer: a first message waits, and a sender accepted before stays", async (_what, bad) => {
    const answer = (what: string) => (what === question ? bad() : right(what));
    expect(await readOnce(answer)).toEqual({ status: "verification_stale", untouched: true });
    expect((await readOnce(answer, true)).status).toBe("verified");
  });
});

test.each([
  // Whose the address is may stay open: the home says the key.
  ["address", 64, "verified"], ["key", 64, "verification_stale"], ["log", 128, "verified"], // Nothing has changed, so the log is not needed.
] as const)("more than is read of it, to the question for the %s (%s KB): a first message waits, and one of a sender accepted before is %s", async (question, kb, accepted) => {
  const answer = (what: string) => (what === question ? new Response(JSON.stringify([{ ...nobody, new_did_key: "x".repeat(kb * 1024) }])) : right(what));
  expect(await readOnce(answer)).toEqual({ status: "verification_stale", untouched: true });
  expect((await readOnce(answer, true)).status).toBe(accepted);
});

/** Questions about IDs, straight to the resolver. */
function resolver(answer: (origin: string, signal?: AbortSignal | null) => Response | Promise<Response>, now: () => number = () => Date.now()) {
  const asked: string[] = [];
  const registry = new RegistryResolver((async (input: RequestInfo | URL, init?: RequestInit) => {
    const { origin } = new URL(String(input));
    asked.push(origin);
    return answer(origin, init?.signal);
  }) as typeof fetch, async (name) => [[`awid=v1; controller=${mate.did}; registry=https://${name.split(".")[1]}.registry.test;`]], now,
  { fallbackRegistryURL: OWN, identityAddress: self.address, teamID: team, teamRegistryURL: OWN, defaultRegistryURL: null });
  return { registry, asked, ask: (address: string) => registry.verifyStableIdentity(address, mate.id, mate.did) };
}

test("the reader's own registry is asked again after a failure, and another's only after a while", async () => {
  let now = 0;
  const { asked, ask } = resolver(() => new Response("unavailable", { status: 503 }), () => now);
  for (let i = 0; i < 3; i++) { await ask("home.example/x"); await ask("acme.example/x"); }
  expect(asked.filter((origin) => origin === OWN)).toHaveLength(3);
  expect(asked.filter((origin) => origin !== OWN)).toHaveLength(1);
  now = 31_000;
  await ask("acme.example/x");
  expect(asked.filter((origin) => origin !== OWN)).toHaveLength(2);
});

test("an answer that there is no such address is an answer, and the registry is asked on", async () => {
  const { asked, ask } = resolver(() => Response.json({ detail: "not found" }, { status: 404 }));
  await ask("acme.example/x"); await ask("acme.example/y");
  expect(asked).toHaveLength(2);
});

test("no more than four registries of others are asked at once", async () => {
  let open = 0, most = 0;
  const { ask } = resolver(async () => {
    most = Math.max(most, ++open);
    await new Promise((resolve) => setTimeout(resolve, 20));
    open -= 1;
    return Response.json({ detail: "not found" }, { status: 404 });
  });
  await Promise.all(Array.from({ length: 12 }, (_, i) => ask(`s${i}.example/x`)));
  expect(most).toBe(4);
});

test("a home that was not asked is not silent: a message under the key accepted there waits", async () => {
  // As if the home were in the strangers' time, and they had used it up.
  vi.spyOn(RegistryReads.prototype, "asHome").mockImplementation(() => {});
  const { shown } = await deliver("takes the connection and never answers", Array.from({ length: 12 }, (_, i) => ({ domain: `stranger${i}.example` })), owner("K1"));
  expect(shown.at(-1)!.status).toBe("verification_stale");
}, 20_000);

test("a home that takes all its time is out by itself, and no other home with it", async () => {
  let now = 0;
  const reads = new RegistryReads((async (input: RequestInfo | URL) => {
    if (String(input).startsWith("https://slow")) now += 4_000;
    return new Response("{}");
  }) as typeof fetch, async () => [], () => now, new Set());
  const slow = "https://slow.example/v1/did/did:aw:a/key", well = "https://well.example/v1/did/did:aw:b/key";
  reads.asHome("https://slow.example", "did:aw:a");
  reads.asHome("https://well.example", "did:aw:b");
  for (let i = 0; i < 3; i++) await reads.fetch(slow);
  await expect(reads.fetch(slow)).rejects.toBeInstanceOf(NotAsked);
  expect((await reads.fetch(well)).status).toBe(200);
  now += 31_000;
  expect((await reads.fetch(slow)).status).toBe(200);
});

test("a question cut short by the time that was left says nothing of its registry", async () => {
  let now = 0;
  const reads = new RegistryReads((async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input).includes("last")) return never(init?.signal);
    now += 9_950;
    return new Response("{}");
  }) as typeof fetch, async () => [], () => now, new Set());
  await reads.fetch("https://first.example/key");
  await expect(reads.fetch("https://last.example/key")).rejects.toBeInstanceOf(NotAsked);
  // It is not remembered as one that failed.
  now += 31_000;
  await expect(Promise.race([reads.fetch("https://last.example/key"), new Promise((resolve) => setTimeout(resolve, 200, "asked"))])).resolves.toBe("asked");
});

describe.each([
  ["is too large", () => new Response("x".repeat(2 * 1024 * 1024 + 10))],
  ["takes the whole time", (signal?: AbortSignal | null) => never(signal)],
  ["names nobody", () => Response.json({})],
  ["is a server error", () => new Response("", { status: 500 })],
] as Array<[string, (signal?: AbortSignal | null) => Response | Promise<never>]>)("when what an owner's home says of another ID %s", (_, answer) => {
  const answers = (origin: string, path: string, signal?: AbortSignal | null) => origin !== GOOD || !path.includes("stranger") && !path.includes("/addresses/x") ? undefined
    : path.includes("/addresses/x") ? Response.json({ did_aw: "did:aw:stranger", current_did_key: did(seed(90)) }) : answer(signal);

  test.each([["K1", "identity_mismatch"], ["K2", "verified"]] as const)("it is asked about the owner all the same: under %s the message is %s", async (key, status) => {
    const { shown } = await deliver("takes the connection and never answers", [{ domain: "good.example" }], owner(key), { answer: answers, after: true });
    expect(shown.map((message) => message.status)).toEqual(["verification_stale", status]);
  }, 20_000);
});

test("ten accepted senders whose homes do not answer, and who go on writing, hold an honest one at an outside home as long as one", async () => {
  const { mates, asked } = await deliver("takes the connection and never answers", Array.from({ length: 40 }, () => ({ domain: "fast.example" })), owner("K2"), {
    accepted: true,
    answer: (origin, path) => (origin === "https://fast.registry.test" ? Response.json({ did_aw: `did:aw:stranger${path.split("/x").at(-1)}`, current_did_key: did(seed(90)) }) : undefined),
  });
  expect(mates.status).toBe("verified");
  expect(mates.at).toBeLessThan(7_000);
  expect(asked.filter((origin) => origin.includes("home")).length).toBeLessThanOrEqual(16);
}, 20_000);

test("ten accepted senders whose homes do not answer hold a teammate's message as long as one", async () => {
  const { shown, mates, asked } = await deliver("takes the connection and never answers", Array.from({ length: 10 }, () => ({ domain: "fast.example" })), mate, {
    accepted: true,
    answer: (origin, path) => (origin === "https://fast.registry.test" ? Response.json({ did_aw: `did:aw:stranger${path.split("/x").at(-1)}`, current_did_key: did(seed(90)) }) : undefined),
  });
  expect(mates.status).toBe("verified");
  expect(mates.at).toBeLessThan(7_000);
  expect(asked.filter((origin) => origin.includes("home"))).toHaveLength(10);
  // Shown in the order in which they came.
  expect(shown.map(({ text }) => text)).toEqual([...Array.from({ length: 10 }, (_, i) => `text ${i}`), "text 99"].map((text) => expect.stringContaining(text)));
}, 20_000);

test.each(["K1", "K5"] as const)("a home's log that is too long is not its silence: a message under %s waits, nothing is written, and it is not read again at once", async (key) => {
  const logs: string[] = [];
  const last = home.logs["K1,K2,K5"].at(-1);
  const answer = (origin: string, path: string) => {
    if (origin !== GOOD || path.includes("/addresses/")) return undefined;
    if (path.endsWith("/log")) logs.push(path);
    return path.endsWith("/log") ? new Response(JSON.stringify([{ padding: "x".repeat(128 * 1024) }]))
      : Response.json({ did_aw: mate.id, current_did_key: home.keys.K5, log_head: last, id_tree: { enrolled: false } });
  };
  const written: unknown[] = [];
  const { shown } = await deliver("takes the connection and never answers", [], owner(key), { answer, again: 2, written });
  expect(shown.map(({ status }) => status)).toEqual(["verification_stale", "verification_stale", "verification_stale"]);
  expect(written).toEqual([]);
  expect(logs.length).toBeLessThanOrEqual(1);
});

describe("reading and checking an answer", () => {
  const reads = (answer: (url: string) => Response | Promise<Response>, now?: () => number) =>
    new RegistryReads((async (url: RequestInfo | URL) => answer(String(url))) as typeof fetch, async () => [], now ?? (() => Date.now()), new Set());

  test("one that takes longer to check than there is time was not read to its end, and that is no silence", async () => {
    vi.useFakeTimers();
    try {
      const read = expect(reads(() => new Response("{}")).read("https://a.example/v1/did/did:aw:a/log", {}, () => new Promise(() => {}))).rejects.toBeInstanceOf(NotAsked);
      await vi.advanceTimersByTimeAsync(5_000);
      await read;
    } finally { vi.useRealTimers(); }
  });

  /** Holds the loop for 0.8 s of every 0.9 s. */
  function hold() {
    let on = true;
    const again = () => { if (!on) return; const until = Date.now() + 800; while (Date.now() < until); setTimeout(again, 100); };
    setTimeout(again, 0);
    return () => { on = false; };
  }

  test("a reader that was held up again and again, a little each time, does not call a home silent, and asks again at once", async () => {
    let asked = 0;
    const one = reads(() => (asked++ === 0 ? never() : new Response("{}")));
    one.asHome("https://a.example", "did:aw:a");
    const free = hold();
    const read = () => one.read("https://a.example/v1/did/did:aw:a/key", {}, async (answer) => answer.text());
    await expect(read()).rejects.toBeInstanceOf(NotAsked);
    free();
    expect(await read()).toBe("{}");
  }, 20_000);

  test("what came while the reader was held up is still read", async () => {
    vi.useFakeTimers();
    try {
      let answer = (_: Response) => {};
      const read = reads(() => new Promise((resolve) => { answer = resolve; })).read("https://a.example/v1/did/did:aw:a/key", {}, async (response) => response.text());
      await vi.advanceTimersByTimeAsync(50);
      vi.setSystemTime(Date.now() + 5_200); // Nothing ran in that time.
      await vi.advanceTimersByTimeAsync(4_950); // The time is up, before the answer could be taken.
      await vi.advanceTimersByTimeAsync(600);
      answer(new Response("{}"));
      expect(await read).toBe("{}");
    } finally { vi.useRealTimers(); }
  });

  test.each([["gives nothing", () => never()], ["breaks off", () => new Promise<Response>((_, reject) => setTimeout(() => reject(new TypeError("fetch failed")), 1_000))]] as const)("a machine that slept in the middle of a question that then %s was not listening", async (_, answer) => {
    vi.useFakeTimers();
    try {
      let asked = 0;
      const one = reads(() => (asked++ === 0 ? answer() : new Response("{}")), () => Date.now());
      const read = () => one.read("https://a.example/v1/did/did:aw:a/key", {}, async (response) => response.text());
      const first = expect(read()).rejects.toBeInstanceOf(NotAsked);
      await vi.advanceTimersByTimeAsync(500);
      vi.setSystemTime(Date.now() + 60_000);
      await vi.advanceTimersByTimeAsync(7_000);
      await first;
      expect(await read()).toBe("{}");
    } finally { vi.useRealTimers(); }
  });

  test("one that listened all the time and got nothing says that the home is silent", async () => {
    vi.useFakeTimers();
    try {
      const read = reads(() => never()).read("https://a.example/v1/did/did:aw:a/key", {}, async (answer) => answer.text()).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5_000);
      expect(await read).toBeInstanceOf(Error);
      expect(await read).not.toBeInstanceOf(NotAsked);
    } finally { vi.useRealTimers(); }
  });

  test("the same question by several at a time is asked once", async () => {
    let asked = 0, answer = () => {};
    const one = reads(() => { asked += 1; return new Promise((resolve) => { answer = () => resolve(new Response("{}")); }); });
    const read = (alone?: boolean) => one.read("https://a.example/v1/did/did:aw:a/key", {}, async (response) => response.text(), alone);
    const both = [read(), read()];
    await vi.waitFor(() => expect(asked).toBe(1));
    answer();
    expect(await Promise.all(both)).toEqual(["{}", "{}"]);
    const apart = [read(true), read(true)];
    await vi.waitFor(() => expect(asked).toBeGreaterThan(1));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(asked).toBe(3);
    apart.forEach((question) => question.catch(() => {}));
  });

  test("a wrong answer about one ID does not keep another from being asked about, also of strangers", async () => {
    const one = reads((url) => new Response("", { status: url.includes("did:aw:a") ? 500 : 200 }));
    const read = (id: string) => one.fetch(`https://a.example/v1/did/${id}/key`);
    expect((await read("did:aw:a")).status).toBe(500);
    expect((await read("did:aw:b")).status).toBe(200);
  });

  test("of the senders accepted before, who waited longest is asked next", async () => {
    // Their time stands still: how fast this machine takes turns says nothing here.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
    const order: string[] = [], free: Array<() => void> = [];
    const one = reads((url) => new Promise((resolve) => { order.push(url); free.push(() => resolve(new Response("{}"))); }));
    const all = Array.from({ length: 70 }, (_, i) => { one.asHome(`https://h${i}.example`, "did:aw:a"); return one.fetch(`https://h${i}.example/v1/did/did:aw:a/key`); });
    await vi.waitFor(() => expect(order).toHaveLength(64));
    while (free.length) { free.shift()!(); await new Promise((resolve) => setImmediate(resolve)); }
    await Promise.all(all);
    expect(order).toEqual(Array.from({ length: 70 }, (_, i) => `https://h${i}.example/v1/did/did:aw:a/key`));
  });
});

test("a reader that is held up does not take a replaced key for good, and the current one is verified once it listens", async () => {
  let on = true, asked = 0;
  const hold = () => { if (!on) return; const until = Date.now() + 800; while (Date.now() < until); setTimeout(hold, 100); };
  const answer = (origin: string, path: string, signal?: AbortSignal | null) => {
    if (origin !== GOOD || !path.endsWith("/key")) return undefined;
    return asked++ === 0 ? never(signal) : undefined;
  };
  setTimeout(hold, 0);
  const { shown } = await deliver("takes the connection and never answers", [], owner("K1"), { answer }).finally(() => { on = false; });
  expect(shown.map(({ status }) => status)).toEqual(["verification_stale"]);
  expect((await deliver("takes the connection and never answers", [], owner("K2"), {})).shown[0].status).toBe("verified");
}, 30_000);

test.each([["breaks off after 0.4 s", 400, false], ["answers well after 0.45 s", 450, true]] as const)("a hundred messages of strangers at a registry that %s hold a teammate's no longer than all the time there is", async (_, ms, well) => {
  const { mates } = await deliver("takes the connection and never answers", Array.from({ length: 99 }, () => ({ domain: "fast.example" })), mate, {
    apart: true,
    answer: (origin, path) => (origin !== "https://fast.registry.test" ? undefined : new Promise((resolve, reject) => setTimeout(() => {
      if (!well) return reject(new TypeError("terminated"));
      const n = /(?:\/x|stranger)(\d+)/.exec(path)?.[1];
      resolve(Response.json(path.includes("/addresses/") ? { did_aw: `did:aw:stranger${n}`, current_did_key: did(seed(90)) } : { did_aw: `did:aw:stranger${n}`, current_did_key: did(seed(90)), log_head: null }));
    }, ms)) as never),
  });
  expect(mates.status).toBe("verified");
  expect(mates.at).toBeLessThan(13_000);
}, 40_000);

test.each([403, 404])("a home that gives the key and refuses its log (%i) has answered: the replaced key does not stand", async (status) => {
  const last = home.logs["K1,K2,K5"].at(-1);
  const { shown } = await deliver("takes the connection and never answers", [], owner("K1"), {
    answer: (origin, path) => (origin !== GOOD || path.includes("/addresses/") ? undefined : path.endsWith("/log") ? new Response("{}", { status })
      : Response.json({ did_aw: mate.id, current_did_key: home.keys.K5, log_head: last, id_tree: { enrolled: false } })),
  });
  expect(shown.map((message) => message.status)).toEqual(["verification_stale"]);
});
