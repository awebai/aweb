import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { SenderMembership } from "../src/identity/trust.js";

// The key that was learned last decides across registries: a registry whose
// current key is another is not believed, and its answer is not recorded
// (docs/trust-model.md). For a sender with an address and for one without.

afterEach(() => vi.restoreAllMocks());
const read = (name: string) => JSON.parse(readFileSync(new URL(`../../../docs/vectors/${name}`, import.meta.url), "utf8"));
const log = read("identity-log-v1.json"), ids = read("id-certificates-v1.json");
const { did_aw: stableID, initial_did_key: firstKey } = log.mapping;
const entry = (name: string) => {
  const found = log.entries.find((row: { name: string }) => row.name === name);
  return { ...found.entry_payload, entry_hash: found.entry_hash, signature: found.signature_b64 };
};
const first = entry("register_did"), second = entry("rotate_key");
const secondKey: string = second.new_did_key;
const leaf = ids.verification_cases.find((row: { name: string }) => row.name === "human-leaf-is-itself");
const chain = { v: 1, type: "aweb.id-chain", certificates: leaf.chain.map((name: string) => ids.certificates[name].signed) };
const controller = ids.status_fixtures[leaf.status].namespace.epochs.at(-1).did_key;
const team = "crew:team.example", TEAM = "https://team.registry.test", A = "https://a.registry.test", B = "https://b.registry.test";
const membership: SenderMembership = { team_id: team, member_did_aw: stableID, state: "active" };
const day = 24 * 60 * 60 * 1000, start = Date.parse("2026-11-01T00:00:00Z");
type Log = Array<typeof first>;
type Kind = "with an address" | "without an address";
const kinds: Kind[] = ["with an address", "without an address"];

/** One trust store; registries that each know the ID's history up to some entry; and the registry that the sender's domain names. */
function world(histories: Record<string, Log>, learned: Array<[url: string, event: typeof first, day: number]> = []) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const store = new PinStore();
  for (const [url, event, n] of learned) {
    store.advanceReceivedIdentityCheckpoint(url, stableID, { seq: event.seq, entryHash: event.entry_hash, currentDidKey: event.new_did_key, stateHash: "", fetchedAt: start + n * day });
  }
  let named = TEAM, now = start + 100 * day;
  const reader = () => {
    const registry = new RegistryResolver(vi.fn(async (input) => {
      const { origin, pathname } = new URL(String(input));
      const known = histories[origin];
      if (pathname.endsWith("/status")) return Response.json(ids.status_fixtures[leaf.status]);
      if (pathname.endsWith("/log")) return Response.json(known);
      const current = known.at(-1)!;
      return Response.json(pathname.includes("/addresses/")
        ? { did_aw: stableID, current_did_key: current.new_did_key }
        : { did_aw: stableID, current_did_key: current.new_did_key, log_head: current, id_tree: { enrolled: false } });
    }) as typeof fetch, async () => [[`awid=v1; controller=${controller}; registry=${named};`]], () => now, { teamID: team, teamRegistryURL: TEAM, defaultRegistryURL: null });
    const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
    return new SenderTrustManager(client, registry, team, controller);
  };
  const first_ = reader();
  return {
    store, histories, reader,
    names: (url: string) => { named = url; },
    later: () => { now += day; },
    async receive(kind: Kind, signer: string, trust = first_) {
      const address = kind === "with an address" ? "acme.com/bob" : "";
      const prepared = await trust.resolveTrustMetadata("verified", address || "bob", stableID, controller, undefined, {
        pinStore: store, fromDID: signer, verificationAddress: address, senderAddress: address, senderMembership: membership, senderIdChain: chain });
      return (await trust.normalizeResolvedTrust(store, "verified", address || "bob", signer, stableID, controller, undefined, undefined, undefined, address, prepared)).status;
    },
    saved: (url: string) => store.receivedIdentityCheckpoint(url, stableID)?.currentDidKey,
    pin: () => store.pins.get(stableID)?.did_key,
  };
}

test("the vectors hold a key and the one that replaced it", () => {
  expect(first.new_did_key).toBe(firstKey);
  expect(second.previous_did_key).toBe(firstKey);
  expect(second.seq).toBeGreaterThan(first.seq);
});

describe.each(kinds)("a sender %s", (kind) => {
  test.each(["one client", "a new client for each"])("a replaced key is refused each time, and the answer is never recorded: %s", async (clients) => {
    const w = world({ [A]: [first, second], [TEAM]: [first] });
    w.names(A);
    if (kind === "with an address") expect(await w.receive(kind, secondKey)).toBe("verified");
    else w.store.advanceReceivedIdentityCheckpoint(A, stableID, { seq: second.seq, entryHash: second.entry_hash, currentDidKey: secondKey, stateHash: "", fetchedAt: start });
    w.names(TEAM);
    for (let mail = 1; mail <= 3; mail++) {
      w.later();
      expect([mail, await w.receive(kind, firstKey, w.reader())], clients).toEqual([mail, "identity_mismatch"]);
      if (clients === "one client") expect(await w.receive(kind, firstKey)).toBe("identity_mismatch");
      expect(w.saved(TEAM)).toBeUndefined();
      if (kind === "with an address") expect(w.pin()).toBe(secondKey);
    }
  });

  test("the key that was learned there is verified here, and recorded", async () => {
    const w = world({ [TEAM]: [first, second] }, [[A, second, 1]]);
    expect(await w.receive(kind, secondKey)).toBe("verified");
    expect(w.saved(TEAM)).toBe(secondKey);
  });

  test("of two other registries, the state learned last decides, also when it is the shorter one", async () => {
    // A ends in the first key again: a longer history says nothing at another registry.
    const longer = { ...second, seq: 5, new_did_key: firstKey };
    for (const learned of [[[A, longer, 1], [B, second, 2]], [[B, second, 2], [A, longer, 1]]] as Array<Array<[string, typeof first, number]>>) {
      expect(await world({ [TEAM]: [first, second] }, learned).receive(kind, secondKey)).toBe("verified");
      expect(await world({ [TEAM]: [first] }, learned).receive(kind, firstKey)).toBe("identity_mismatch");
    }
  });

  test("two states learned at one time with different keys verify neither", async () => {
    const w = world({ [TEAM]: [first, second] }, [[A, second, 1], [B, first, 1]]);
    expect(await w.receive(kind, secondKey)).toBe("identity_mismatch");
  });

  test("a second look at a registry does not make its state the latest", async () => {
    const w = world({ [TEAM]: [first] }, [[TEAM, first, 1]]);
    expect(await w.receive(kind, firstKey)).toBe("verified");
    w.store.advanceReceivedIdentityCheckpoint(A, stableID, { seq: second.seq, entryHash: second.entry_hash, currentDidKey: secondKey, stateHash: "", fetchedAt: start + 2 * day });
    w.later();
    // Both are recorded, and the older one is asked and unchanged.
    expect(await w.receive(kind, firstKey, w.reader())).toBe("identity_mismatch");
    expect(await w.receive(kind, firstKey, w.reader())).toBe("identity_mismatch");
  });

  test("an answer that goes on from the state recorded for the registry is its owner's", async () => {
    const elsewhere = { ...second, new_did_key: controller };
    const w = world({ [TEAM]: [first, second] }, [[TEAM, first, 1], [A, elsewhere, 2]]);
    expect(await w.receive(kind, secondKey)).toBe("verified");
    expect(w.saved(TEAM)).toBe(secondKey);
  });

  test("a mail under the replaced key, where the key that replaced it is current, is judged as at the first registry", async () => {
    expect(await world({ [TEAM]: [first, second] }, [[A, second, 1]]).receive(kind, firstKey))
      .toBe(await world({ [TEAM]: [first, second] }).receive(kind, firstKey));
  });

  test("a sender never verified, or verified at this registry last, is judged by it alone", async () => {
    expect(await world({ [TEAM]: [first] }).receive(kind, firstKey)).toBe("verified");
    expect(await world({ [TEAM]: [first] }, [[A, second, 1], [TEAM, first, 2]]).receive(kind, firstKey)).toBe("verified");
  });

  test("a state that cannot be read decides nothing", async () => {
    const w = world({ [TEAM]: [first] });
    const store = PinStore.fromYAML(`pins: {}\naddresses: {}\nreceived_identity_heads:\n  "${A}":\n    "${stableID}": {Seq: 1, EntryHash: x, CurrentDIDKey: y}\n`);
    Object.assign(w.store, store);
    expect(await w.receive(kind, firstKey)).toBe("verification_stale");
  });
});

test("a refused mail with an address does not open the way for one without", async () => {
  const w = world({ [TEAM]: [first] }, [[A, second, 1]]);
  expect(await w.receive("with an address", firstKey)).toBe("identity_mismatch");
  w.later();
  expect(await w.receive("without an address", firstKey, w.reader())).toBe("identity_mismatch");
});

test("one registry's key for an ID is not another's", async () => {
  const domains: Record<string, string> = { "a.example": A, "b.example": B };
  const asked: string[] = [];
  const registry = new RegistryResolver(vi.fn(async (input) => {
    const url = new URL(String(input));
    asked.push(url.href);
    const event = url.origin === A ? first : second;
    if (url.pathname.endsWith("/log")) return Response.json([first, second]);
    return url.pathname.includes("/addresses/")
      ? Response.json({ did_aw: stableID, current_did_key: event.new_did_key })
      : Response.json({ did_aw: stableID, current_did_key: event.new_did_key, log_head: event });
  }) as typeof fetch, async (name) => [[`awid=v1; controller=${controller}; registry=${domains[name.replace("_awid.", "")]};`]]);
  await registry.verifyStableIdentity("a.example/x", stableID, firstKey);
  const at = asked.length;
  expect((await registry.resolveIdentity("b.example/x")).did).toBe(secondKey);
  expect(asked.slice(at)).toContain(`${B}/v1/did/${stableID}/key`);
});
