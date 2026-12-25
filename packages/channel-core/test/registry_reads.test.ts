import * as ed from "@noble/ed25519";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, consumeAgentEvents, PinStore, RegistryResolver, SenderTrustManager, type AgentEvent, type ChannelAwakening } from "../src/index.js";
import { NotAsked, RegistryReads } from "../src/identity/registry_reads.js";
import { canonicalJSON } from "../src/identity/signing.js";

// One sender's registry, or DNS, that does not answer holds the mail of nobody else.

afterEach(() => vi.restoreAllMocks());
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
const owner = (key: "K1" | "K2") => ({ seed: Uint8Array.from(Buffer.from(home.key_seeds[key], "hex")), did: home.keys[key], id: home.stable_id, address: known });

/** The strangers' messages, and then one: a teammate's, or one under a key of a sender whose home, another's registry, is well. */
async function deliver(bad: Bad, strangers: Array<{ domain: string }>, last: { seed: Uint8Array; did: string; id: string; address: string } = mate) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const mails = [...strangers.map(({ domain }, i) => mail(i, { seed: seed(90), did: did(seed(90)), id: "did:aw:stranger", address: `${domain}/x${i}` })), mail(99, last)];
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
  async function* events(): AsyncGenerator<AgentEvent> { for (const { message_id } of mails) yield { type: "mail_message", message_id } as AgentEvent; }
  const pinStore = new PinStore();
  if (last !== mate) {
    // Accepted under K1, at their home; they have replaced it there since.
    const [first] = home.logs.K1 as Array<{ seq: number; entry_hash: string }>;
    pinStore.recordConfirmedIdentity(mate.id, known, mate.id, home.keys.K1);
    pinStore.advanceReceivedIdentityCheckpoint(GOOD, mate.id, { seq: first.seq, entryHash: first.entry_hash, currentDidKey: home.keys.K1, stateHash: "", fetchedAt: 1 });
  }
  await consumeAgentEvents({ client, self, pinStore, pinStoreWriter: { compareAndSet: async () => {} }, trust: new SenderTrustManager(client, registry, team, self.did, self.stableID),
    onAwakening: async ({ content, meta }: ChannelAwakening) => { shown.push({ text: content, status: meta.trust_status, at: Date.now() - started }); } } as never, new Set(), events());
  return { shown, mates: shown.find(({ text }) => text.includes("text 99"))!, asked };
}

describe.each(["takes the connection and never answers", "gives one byte after another", "answers later than anybody waits, in DNS"] as Bad[])("a stranger's registry that %s", (bad) => {
  test("costs ten messages what it costs one", async () => {
    const { shown, mates, asked } = await deliver(bad, Array.from({ length: 10 }, () => ({ domain: "stranger.example" })));
    expect(shown).toHaveLength(11);
    expect(mates.status).toBe("verified");
    expect(mates.at).toBeLessThan(7_000);
    expect(asked.filter((origin) => origin === STRANGER).length).toBeLessThanOrEqual(1);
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
    ["bytes that are no text", () => new Response(new Uint8Array([0xff, 0xfe, 0xfd]), { status: 200 })], ["more than 2 MB", () => new Response(`{"did_aw":"${"x".repeat(2 * 1024 * 1024)}"}`, { status: 200 })],
  ] as const)("%s is no answer: a first message waits, and a sender accepted before stays", async (_what, bad) => {
    const answer = (what: string) => (what === question ? bad() : right(what));
    expect(await readOnce(answer)).toEqual({ status: "verification_stale", untouched: true });
    expect((await readOnce(answer, true)).status).toBe("verified");
  });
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
  const { shown } = await deliver("takes the connection and never answers", Array.from({ length: 3 }, (_, i) => ({ domain: `stranger${i}.example` })), owner("K1"));
  expect(shown.at(-1)!.status).toBe("verification_stale");
}, 20_000);

test("a home that takes all its time is out by itself, and no other home with it", async () => {
  let now = 0;
  const reads = new RegistryReads((async (input: RequestInfo | URL) => {
    if (String(input).startsWith("https://slow")) now += 4_000;
    return new Response("{}");
  }) as typeof fetch, async () => [], () => now, new Set());
  for (const url of ["https://slow.example", "https://well.example"]) reads.asHome(url);
  for (let i = 0; i < 3; i++) await reads.fetch("https://slow.example/key");
  await expect(reads.fetch("https://slow.example/key")).rejects.toBeInstanceOf(NotAsked);
  expect((await reads.fetch("https://well.example/key")).status).toBe(200);
  now += 31_000;
  expect((await reads.fetch("https://slow.example/key")).status).toBe(200);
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
