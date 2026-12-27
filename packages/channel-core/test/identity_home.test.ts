import * as ed from "@noble/ed25519";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { DidKeyEvidence } from "../src/identity/registry.js";
import { NotAsked } from "../src/identity/registry_reads.js";
import { canonicalRotationJSON, type RotationAnnouncement } from "../src/identity/trust.js";

// One ID has one home registry for a reader (docs/trust-model.md). The table is
// shared with Go. channel-core has no rule for mail under an earlier key, and
// sends nothing.

afterEach(() => vi.restoreAllMocks());
const read = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
type Way = "known address" | "new address" | "none";
type Served = string | null;
interface Row {
  name: string; senders: Way[]; saved: Record<string, string>; entry: { key: string; confirmed: boolean } | null;
  leads_to: string; serves: Record<string, Served>; unread_history?: string[]; key_without_log?: Record<string, string>; announced_by?: string; forked_at?: string[]; row_key?: string; for_another?: boolean;
  mail_key: string; status: string; saved_after: Record<string, string>; entry_after: string | null;
}
const vectors = read("test-vectors/trust/identity-home-v1.json") as {
  schema: string; stable_id: string; keys: Record<string, string>; key_seeds: Record<string, string>; logs: Record<string, DidKeyEvidence[]>;
  senders: Row[]; old_mail: Array<Omit<Row, "senders" | "entry" | "entry_after">>;
};
const { stable_id: stableID, keys, logs } = vectors;
const ids = read("docs/vectors/id-certificates-v1.json");
const leaf = ids.verification_cases.find((row: { name: string }) => row.name === "human-leaf-is-itself");
const chain = { v: 1, type: "aweb.id-chain", certificates: leaf.chain.map((name: string) => ids.certificates[name].signed) };
const controller = ids.status_fixtures[leaf.status].namespace.epochs.at(-1).did_key;
const team = "crew:team.example", TEAM = "https://team.registry.test", A = "https://a.registry.test", B = "https://b.registry.test", T = "https://t.registry.test";
const nameOf = (did: string | undefined) => Object.keys(keys).find((key) => keys[key] === did) ?? null;
/** The log that ends in the given state. */
const logTo = (hash: string) => Object.keys(logs).find((name) => logs[name].at(-1)!.entry_hash === hash)!;
const stateOf = (log: string) => {
  const last = logs[log].at(-1)!;
  return { seq: last.seq, entryHash: last.entry_hash, currentDidKey: last.new_did_key, stateHash: "", fetchedAt: 0 };
};
const rotation = (from: string, to: string): RotationAnnouncement => {
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  return { old_did: keys[from], new_did: keys[to], timestamp, old_key_signature: Buffer.from(ed.sign(
    Buffer.from(canonicalRotationJSON(keys[from], keys[to], timestamp)), Buffer.from(vectors.key_seeds[from], "hex"))).toString("base64").replace(/=+$/, "") };
};

type World = Pick<Row, "leads_to" | "serves"> & Partial<Pick<Row, "saved" | "unread_history" | "key_without_log" | "row_key" | "for_another" | "forked_at" | "announced_by">> & { onKey?: (store: PinStore) => void; address?: () => Response };

/** A reader's store, and registries that serve the logs of the table. */
function reader(world: World) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const store = new PinStore();
  // Written as a file gives them: the store itself takes a state of one registry alone.
  const heads = Object.entries(world.saved ?? {}).map(([url, log]) => {
    const { seq, entryHash, currentDidKey } = stateOf(log);
    return `  "${url}":\n    "${stableID}": {Seq: ${seq}, EntryHash: ${entryHash}, CurrentDIDKey: "${currentDidKey}"}\n`;
  });
  if (heads.length > 0) Object.assign(store, PinStore.fromYAML(`pins: {}\naddresses: {}\nreceived_identity_heads:\n${heads.join("")}`));
  if (world.forked_at) {
    const marks = `forked_identities:\n${world.forked_at.map((url) => `  "${url}":\n    "${stableID}": 1\n`).join("")}`;
    Object.assign(store, PinStore.fromYAML(store.toYAML() + marks));
  }
  const requests: string[] = [];
  const missing = () => Response.json({ detail: "not found" }, { status: 404 });
  const fresh = () => {
    const registry = new RegistryResolver(vi.fn(async (input) => {
      const { origin, pathname } = new URL(String(input)), what = pathname.split("/").at(-1)!;
      requests.push(`${origin} ${pathname.includes("/addresses/") ? "address" : what}`);
      const served = world.serves[origin];
      if (served === undefined) throw new Error(`${origin} must not be asked`);
      if (served === null) return new Response("unavailable", { status: 503 });
      if (what === "status") return Response.json(ids.status_fixtures[leaf.status]);
      if (pathname.includes("/addresses/") && world.address) return world.address();
      if (pathname.includes("/addresses/")) return Response.json({ did_aw: stableID, current_did_key: keys.K1 });
      if (served === "no such ID") return missing();
      const bare = world.key_without_log?.[origin];
      if (bare) return what === "log" ? new Response("unavailable", { status: 503 }) : Response.json({ did_aw: stableID, current_did_key: keys[bare] });
      if (what === "log") return world.unread_history?.includes(origin) ? new Response("unavailable", { status: 503 }) : Response.json(logs[served]);
      world.onKey?.(store);
      const current = logs[served].at(-1)!;
      return Response.json({ did_aw: stableID, current_did_key: current.new_did_key, log_head: current, id_tree: { enrolled: false } });
    }) as typeof fetch, async () => [[`awid=v1; controller=${controller}; registry=${world.leads_to};`]],
    undefined, { teamID: team, teamRegistryURL: TEAM, defaultRegistryURL: null });
    // The ID chain is another ID's: that its status verifies is checked in received_sender_registry.test.ts.
    vi.spyOn(registry as unknown as { senderChainRegistry: () => Promise<string> }, "senderChainRegistry").mockResolvedValue(world.leads_to);
    return new SenderTrustManager({ get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient, registry, team, controller);
  };
  const same = fresh();
  return {
    store, requests,
    async receive(way: Way, key: string, { newClient = false } = {}) {
      const trust = newClient ? fresh() : same;
      const address = way === "none" ? "" : "acme.com/bob", did = keys[key], to = world.for_another ? keys.K9 : controller;
      const prepared = await trust.resolveTrustMetadata("verified", address || "bob", stableID, to, undefined, {
        pinStore: store, fromDID: did, verificationAddress: address, senderAddress: address,
        senderMembership: { team_id: team, member_did_aw: stableID, state: "active", member_did_key: world.row_key && keys[world.row_key] }, senderIdChain: chain });
      return (await trust.normalizeResolvedTrust(store, "verified", address || "bob", did, stableID, to, undefined,
        world.announced_by ? rotation(world.announced_by, key) : undefined, undefined, address, prepared)).status;
    },
    enter(key: string, confirmed = true, address = "acme.com/bob") {
      store.recordConfirmedIdentity(stableID, address, stableID, keys[key]);
      if (!confirmed) store.pins.get(stableID)!.confirmed_by = undefined;
    },
    saved: () => Object.fromEntries(store.identityCheckpointRegistries(stableID).map((url) => [url, logTo(store.receivedIdentityCheckpoint(url, stableID)!.entryHash)])),
    entry: () => nameOf(store.pins.get(stableID)?.did_key),
  };
}

describe.each(vectors.senders.flatMap((row) => row.senders.map((way) => ({ ...row, way }))))("$name, address: $way", (row) => {
  test.each([false, true])("a new client for each mail: %s", async (newClient) => {
    const r = reader(row);
    if (row.entry) r.enter(row.entry.key, row.entry.confirmed, row.way === "known address" ? undefined : "other.example/bob");
    else if (row.way === "known address") r.enter(nameOf(stateOf(Object.values(row.saved)[0]).currentDidKey)!);
    const before = r.entry(), homeAnswers = Object.keys(row.saved_after).some((url) => row.serves[url]);
    for (const mail of [1, 2, 3]) {
      expect([mail, await r.receive(row.way, row.mail_key, { newClient })]).toEqual([mail, row.status]);
      expect(r.saved()).toEqual(row.saved_after);
      expect(r.entry()).toBe(row.entry_after ?? (row.status === "verified" && row.way !== "none" && homeAnswers && !row.key_without_log ? row.mail_key : before));
    }
  });
});

test.each(vectors.old_mail)("mail under an earlier key: $name", async (row) => {
  const status = await reader(row).receive("new address", row.mail_key);
  expect(status).toBe(Object.values(row.saved).length > 0 && row.serves[Object.keys(row.saved)[0]] === null ? "verification_stale" : "identity_mismatch");
});

const ways: Way[] = ["known address", "new address", "none"];

test.each(ways)("one registry for all: no question more than before (%s)", async (way) => {
  const r = reader({ saved: { [A]: "K1" }, leads_to: A, serves: { [A]: "K1" } });
  if (way === "known address") r.enter("K1");
  expect(await r.receive(way, "K1")).toBe("verified");
  expect(r.requests).toEqual(way === "none" ? [`${A} key`] : [`${A} address`, `${A} key`]);
});

test.each(ways)("with a home elsewhere the registry that is led to is asked only whose the address is (%s)", async (way) => {
  const r = reader({ saved: { [A]: "K1" }, leads_to: B, serves: { [A]: "K1", [B]: "K1" } });
  if (way === "known address") r.enter("K1");
  expect(await r.receive(way, "K1")).toBe("verified");
  expect(r.requests).toEqual(way === "none" ? [`${A} key`] : [`${B} address`, `${A} key`]);
});

test.each(["new address", "none"] as Way[])("a home that came in while the message was checked is not passed over (%s)", async (way) => {
  let came = false;
  const r = reader({ leads_to: B, serves: { [B]: "K1" }, onKey: (store) => {
    if (!came) store.advanceReceivedIdentityCheckpoint(A, stableID, stateOf("K1,K2"));
    came = true;
  } });
  expect(await r.receive(way, "K1")).toBe("verification_stale");
  expect(r.saved()).toEqual({ [A]: "K1,K2" });
});

test.each(["new address", "none"] as Way[])("two first messages of a sender, checked at once, are both verified (%s)", async (way) => {
  const r = reader({ leads_to: A, serves: { [A]: "K1,K2" } });
  expect(await Promise.all([r.receive(way, "K2"), r.receive(way, "K2")])).toEqual(["verified", "verified"]);
  expect(r.saved()).toEqual({ [A]: "K1,K2" });
});

test.each(ways)("a state that cannot be read decides nothing, and nothing is written (%s)", async (way) => {
  for (const broken of [`received_identity_heads:\n  "${A}":\n    "${stableID}": {Seq: 1, EntryHash: x, CurrentDIDKey: y}\n`, "forked_identities: 7\n"]) {
    const r = reader({ leads_to: A, serves: { [A]: "K1" } });
    if (way === "known address") r.enter("K1");
    Object.assign(r.store, PinStore.fromYAML(r.store.toYAML() + broken));
    const before = r.store.toYAML();
    expect(await r.receive(way, "K1")).toBe("verification_stale");
    expect(r.store.toYAML()).toBe(before);
  }
});

test("while neither the address's registry nor the home can be read, the key accepted at the home counts, and not an older entry's", async () => {
  // The state is newer than the entry: mail without the address moved it.
  const r = reader({ saved: { [A]: "K1,K2" }, leads_to: B, serves: { [A]: null, [B]: null } });
  r.enter("K1");
  expect(await r.receive("known address", "K1", { newClient: true })).toBe("verification_stale");
  r.enter("K2");
  expect(await r.receive("known address", "K2", { newClient: true })).toBe("verified");
});

test("a history that does not verify gives an entry without a state no home", async () => {
  const [first, second] = logs["K1,K2"];
  logs.faulty = [first, { ...second, signature: first.signature }, logs["K1,K2,K5"][2]];
  const r = reader({ leads_to: A, serves: { [A]: "faulty" } });
  r.enter("K2");
  expect(await r.receive("known address", "K5")).toBe("verification_stale");
  expect([r.saved(), r.entry()]).toEqual([{}, "K2"]);
});

test.each([["K1", "identity_mismatch"], ["K3", "identity_mismatch"], ["K2", "verification_stale"]] as const)(
  "the address was last said to be another ID's and cannot be read again: the home is asked all the same (%s)", async (key, status) => {
    let asked = 0;
    const address = () => (asked++ === 0 ? Response.json({ did_aw: "did:aw:another", current_did_key: keys.K9 }) : new Response("unavailable", { status: 503 }));
    const r = reader({ saved: { [A]: "K1" }, leads_to: B, serves: { [A]: "K1,K2", [B]: "K1" }, address });
    r.enter("K1");
    expect(await r.receive("known address", key)).toBe(status);
    expect([r.saved(), r.entry()]).toEqual([{ [A]: "K1,K2" }, "K1"]);
    // Also with no home, a failed read is no mismatch.
    asked = 0;
    const first = reader({ leads_to: B, serves: { [B]: "K1" }, address });
    expect(await first.receive("new address", "K1")).toBe("verification_stale");
    expect(first.saved()).toEqual({});
  });

test("a home that says later is silent, and one that refuses the question is not", async () => {
  for (const [code, status] of [[429, "verified"], [502, "verified"], [403, "verification_stale"], [404, "verification_stale"]] as const) {
    const r = reader({ saved: { [A]: "K1,K2" }, leads_to: A, serves: { [A]: "K1,K2" } });
    vi.spyOn(RegistryResolver.prototype as unknown as { resolveDidKey: () => Promise<never> }, "resolveDidKey").mockRejectedValue(Object.assign(new Error("no"), { statusCode: code }));
    expect([code, await r.receive("none", "K2")]).toEqual([code, status]);
  }
});

test.each([
  ["was held up asks again for the next message", new NotAsked("the reader was held up"), ["verification_stale", "identity_mismatch"], 3],
  ["got no answer goes by the state it accepted", new Error("no answer"), ["verified", "verified"], 2],
] as const)("a reader that %s", async (_, failure, statuses, asked) => {
  const r = reader({ saved: { [A]: "K1" }, leads_to: A, serves: { [A]: "K1,K2" } });
  r.enter("K1");
  // The first read past the cache fails.
  const type = RegistryResolver.prototype as unknown as { resolveDidKey: (...args: unknown[]) => Promise<unknown> }, real = type.resolveDidKey;
  let forced = 0;
  vi.spyOn(type, "resolveDidKey").mockImplementation(function (this: unknown, ...args) {
    return args[2] && ++forced === 1 ? Promise.reject(failure) : real.apply(this, args);
  });
  expect([await r.receive("known address", "K1"), await r.receive("known address", "K1")]).toEqual(statuses);
  expect(forced).toBe(asked - 1);
});

test("two processes that meet an ID at once leave one home", async () => {
  // Each has loaded the same empty file; the one that writes second finds the other's state.
  const first = reader({ leads_to: A, serves: { [A]: "K1,K2" } }), second = reader({ leads_to: T, serves: { [T]: "K1,K3" } });
  expect(await first.receive("new address", "K2")).toBe("verified");
  const file = first.store.toYAML();
  const late = second.receive("new address", "K3");
  second.store.replaceWithDurableState(PinStore.fromYAML(file));
  expect(await late).toBe("verification_stale");
  expect(second.saved()).toEqual({ [A]: "K1,K2" });
  // And the save itself takes no second registry.
  expect(() => second.store.advanceReceivedIdentityCheckpoint(T, stableID, stateOf("K1,K3"))).toThrow("another registry");
});

test("one registry's key for an ID is not another's", async () => {
  const domains: Record<string, [string, string]> = { "a.example": [A, "K1"], "b.example": [B, "K1,K2"] };
  const registry = new RegistryResolver(vi.fn(async (input) => {
    const url = new URL(String(input)), log = logs[url.origin === A ? "K1" : "K1,K2"], last = log.at(-1)!;
    if (url.pathname.endsWith("/log")) return Response.json(log);
    return Response.json({ did_aw: stableID, current_did_key: last.new_did_key, ...(url.pathname.includes("/addresses/") ? {} : { log_head: last }) });
  }) as typeof fetch, async (name) => [[`awid=v1; controller=${controller}; registry=${domains[name.replace("_awid.", "")][0]};`]]);
  await registry.verifyStableIdentity("a.example/x", stableID, keys.K1);
  expect((await registry.resolveIdentity("b.example/x")).did).toBe(keys.K2);
});
