import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { DidKeyEvidence } from "../src/identity/registry.js";

// The history that a registry gives of an ID must contain every key that this
// reader knows of it from elsewhere (docs/trust-model.md). The table is shared
// with Go; channel-core has no rule for old mail, and sends nothing.

afterEach(() => vi.restoreAllMocks());
const read = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
type Way = "known address" | "new address" | "none";
interface Row {
  name: string; senders: Way[]; team_registry: string; saved: Record<string, string>;
  entry: { key: string; confirmed: boolean } | null; shown_elsewhere: Record<string, string | null>; asked: string; log: string | null; mail_key: string;
  status: string; saved_after: string | null; entry_after: string | null;
}
const vectors = read("test-vectors/trust/known-keys-v1.json") as {
  stable_id: string; keys: Record<string, string>; logs: Record<string, DidKeyEvidence[]>; senders: Row[];
};
const { stable_id: stableID, keys, logs } = vectors;
const ids = read("docs/vectors/id-certificates-v1.json");
const leaf = ids.verification_cases.find((row: { name: string }) => row.name === "human-leaf-is-itself");
const chain = { v: 1, type: "aweb.id-chain", certificates: leaf.chain.map((name: string) => ids.certificates[name].signed) };
const controller = ids.status_fixtures[leaf.status].namespace.epochs.at(-1).did_key;
const team = "crew:team.example", TEAM = "https://team.registry.test", A = "https://a.registry.test", B = "https://b.registry.test";
const nameOf = (did: string | undefined) => Object.keys(keys).find((key) => keys[key] === did) ?? null;
const logTo = (key: string) => (key === "K1" ? "K1" : `K1,${key}`);
const headOf = (key: string) => {
  const last = logs[logTo(key)].at(-1)!;
  return { seq: last.seq, entryHash: last.entry_hash, currentDidKey: last.new_did_key, stateHash: "", fetchedAt: 0 };
};

/** A reader's store, the registry that a sender's domain and ID chain name, and those where the reader has accepted a state. */
function reader(options: { saved?: Record<string, string>; shown?: Record<string, string | null>; asked: string; log: string | null; team?: string | null; onLog?: (store: PinStore, read: number) => void }) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const store = new PinStore();
  for (const [url, key] of Object.entries(options.saved ?? {})) store.advanceReceivedIdentityCheckpoint(url, stableID, headOf(key));
  const requests: string[] = [];
  const elsewhere: string[] = [];
  const served = { log: options.log };
  const fresh = () => {
    const registry = new RegistryResolver(vi.fn(async (input) => {
      const { origin, pathname } = new URL(String(input));
      if (origin !== options.asked) {
        elsewhere.push(`${origin} ${pathname.split("/").at(-1)}`);
        const shown = options.shown && origin in options.shown ? options.shown[origin] : logTo(options.saved![origin]);
        if (!shown) return new Response("unavailable", { status: 503 });
        const last = logs[shown].at(-1)!;
        return Response.json(pathname.endsWith("/log") ? logs[shown] : { did_aw: stableID, current_did_key: last.new_did_key, log_head: last });
      }
      requests.push(pathname.split("/").at(-1)!);
      if (pathname.endsWith("/status")) return Response.json(ids.status_fixtures[leaf.status]);
      if (pathname.endsWith("/log")) {
        options.onLog?.(store, requests.filter((request) => request === "log").length);
        return served.log ? Response.json(logs[served.log]) : new Response("unavailable", { status: 503 });
      }
      const current = logs[served.log ?? "K1,K2"].at(-1)!;
      return Response.json(pathname.includes("/addresses/")
        ? { did_aw: stableID, current_did_key: current.new_did_key }
        : { did_aw: stableID, current_did_key: current.new_did_key, log_head: current, id_tree: { enrolled: false } });
    }) as typeof fetch, async (name) => {
      if (name === "_awid.team.example") throw Object.assign(new Error("queryTxt ESERVFAIL"), { code: "ESERVFAIL" });
      return [[`awid=v1; controller=${controller}; registry=${options.asked};`]];
    }, undefined, { teamID: team, teamRegistryURL: options.team === null ? undefined : options.team ?? TEAM, defaultRegistryURL: null });
    const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
    return { registry, trust: new SenderTrustManager(client, registry, team, controller) };
  };
  const same = fresh();
  return {
    store, requests, elsewhere, served,
    async receive(way: Way, key: string, { newClient = false } = {}) {
      const { trust, registry } = newClient ? fresh() : same;
      // A sender without an address, whose ID chain names the asked registry, which verified the chain.
      if (way === "none") vi.spyOn(registry as unknown as { senderChainRegistry: () => Promise<string> }, "senderChainRegistry").mockResolvedValue(options.asked);
      const address = way === "none" ? "" : "acme.com/bob", did = keys[key];
      const prepared = await trust.resolveTrustMetadata("verified", address || "bob", stableID, controller, undefined, {
        pinStore: store, fromDID: did, verificationAddress: address, senderAddress: address,
        senderMembership: { team_id: team, member_did_aw: stableID, state: "active" }, senderIdChain: chain });
      return (await trust.normalizeResolvedTrust(store, "verified", address || "bob", did, stableID, controller, undefined, undefined, undefined, address, prepared)).status;
    },
    enter(key: string, confirmed = true, address = "acme.com/bob") {
      store.recordConfirmedIdentity(stableID, address, stableID, keys[key]);
      if (!confirmed) store.pins.get(stableID)!.confirmed_by = undefined;
    },
    saved: (url: string) => nameOf(store.receivedIdentityCheckpoint(url, stableID)?.currentDidKey),
    entry: () => nameOf(store.pins.get(stableID)?.did_key),
  };
}

describe.each(vectors.senders.flatMap((row) => row.senders.map((way) => ({ ...row, way }))))("$name, address: $way", (row) => {
  test.each([false, true])("a new client for each mail: %s", async (newClient) => {
    const r = reader({ saved: row.saved, shown: row.shown_elsewhere, asked: row.asked, log: row.log, team: row.team_registry });
    if (row.entry) r.enter(row.entry.key, row.entry.confirmed, row.way === "known address" ? undefined : "other.example/bob");
    else if (row.way === "known address") r.enter(Object.values(row.saved)[0]);
    const entry = r.entry();
    for (const mail of [1, 2, 3]) {
      expect([mail, await r.receive(row.way, row.mail_key, { newClient })]).toEqual([mail, row.status]);
      expect(r.saved(row.asked)).toBe(row.saved_after);
      if (row.entry_after) expect(r.entry()).toBe(row.entry_after);
      else if (row.status !== "verified") expect(r.entry()).toBe(entry);
    }
  });
});

const ways: Way[] = ["known address", "new address", "none"];

test("a refused mail with an address does not open the way for one without, nor the other way round", async () => {
  for (const order of [["new address", "none"], ["none", "new address"]] as Way[][]) {
    const r = reader({ saved: { [A]: "K2" }, asked: B, log: "K1" });
    for (const way of order) expect(await r.receive(way, "K1", { newClient: true })).toBe("identity_mismatch");
  }
});

test.each(ways)("the whole history is read only for a known key that is not current: %s", async (way) => {
  const usual = reader({ saved: { [A]: "K1", [B]: "K1" }, asked: B, log: "K1" });
  if (way === "known address") usual.enter("K1");
  expect(await usual.receive(way, "K1")).toBe("verified");
  expect(usual.requests).not.toContain("log");
  // Another registry with a state is asked for its present key, once while the answer is cached.
  expect(await usual.receive(way, "K1")).toBe("verified");
  expect(usual.elsewhere).toEqual([`${A} key`]);
  const only = reader({ saved: { [B]: "K1" }, asked: B, log: "K1" });
  if (way === "known address") only.enter("K1");
  expect(await only.receive(way, "K1")).toBe("verified");
  expect([only.requests.includes("log"), only.elsewhere]).toEqual([false, []]);
  // Its own team's registry, which decides alone, is not asked for it either.
  const own = reader({ saved: { [A]: "K2", [TEAM]: "K1" }, asked: TEAM, log: "K1" });
  expect(await own.receive(way === "known address" ? "new address" : way, "K1")).toBe("verified");
  expect([own.requests.includes("log"), own.elsewhere]).toEqual([false, []]);
  const needed = reader({ saved: { [A]: "K2", [B]: "K1" }, asked: B, log: "K1" });
  expect(await needed.receive(way === "known address" ? "new address" : way, "K1")).toBe("identity_mismatch");
  expect(needed.requests.filter((request) => request === "log")).toHaveLength(1);
});

test.each(["new address", "none"] as Way[])("a key that came in after the history was read is not held against it: %s", async (way) => {
  const r = reader({ saved: { [A]: "K1" }, asked: B, log: "K1,K2", onLog: (store, read) => {
    // The first read verifies the head; the second is the one for the known keys.
    if (read === 2) store.advanceReceivedIdentityCheckpoint("https://t.registry.test", stableID, headOf("K3"));
  } });
  expect(await r.receive(way, "K2")).toBe("verification_stale");
  expect(r.saved(B)).toBeNull();
  // The next mail finds both keys known.
  expect(await r.receive(way, "K2", { newClient: true })).toBe("identity_mismatch");
});

test.each(["new address", "none"] as Way[])("a team's registry that cannot be told, where it would decide: %s", async (way) => {
  const saved = { [A]: "K2", [B]: "K1" };
  const untold = reader({ saved, asked: B, log: "K1", team: null });
  if (way === "none") vi.spyOn(RegistryResolver.prototype as unknown as { teamRegistry: () => Promise<string> }, "teamRegistry").mockResolvedValueOnce(TEAM);
  expect(await untold.receive(way, "K1")).toBe("verification_stale");
});

test("an entry that no registry had confirmed counts from the moment when one confirms its key", async () => {
  const confirmed = reader({ asked: A, log: "K1,K2" });
  confirmed.enter("K2", false);
  expect(await confirmed.receive("known address", "K2")).toBe("verified");
  expect(confirmed.saved(A)).toBe("K2");
  // The same store, and a registry that knows only the replaced key.
  for (const way of ways) {
    const later = reader({ asked: B, log: "K1" });
    Object.assign(later.store, PinStore.fromYAML(confirmed.store.toYAML()));
    expect([way, await later.receive(way, "K1")]).toEqual([way, "identity_mismatch"]);
    expect([later.entry(), later.saved(B)]).toEqual(["K2", null]);
  }
});

const broken = (url: string) => `received_identity_heads:\n  "${url}":\n    "${stableID}": {Seq: 1, EntryHash: x, CurrentDIDKey: y}\n`;

test.each(["new address", "none"] as Way[])("a state that cannot be read decides nothing: %s", async (way) => {
  for (const url of [A, B]) {
    const r = reader({ asked: B, log: "K1" });
    Object.assign(r.store, PinStore.fromYAML(`pins: {}\naddresses: {}\n${broken(url)}`));
    expect(await r.receive(way, "K1")).toBe("verification_stale");
    expect(r.entry()).toBeNull();
  }
});

test("where the state cannot be recorded the entry stays as it was", async () => {
  const r = reader({ asked: B, log: "K1,K2" });
  r.enter("K1");
  Object.assign(r.store, PinStore.fromYAML(r.store.toYAML() + broken(B)));
  expect(await r.receive("known address", "K2")).toBe("verification_stale");
  expect(r.entry()).toBe("K1");
});

test("a history that does not verify is refused", async () => {
  const r = reader({ saved: { [A]: "K2", [B]: "K1" }, asked: B, log: "K1" });
  const [first] = logs["K1"];
  logs["faulty"] = [first, { ...logs["K1,K2"][1], signature: first.signature }];
  vi.spyOn(RegistryResolver.prototype as unknown as { fetchDidLog: () => Promise<unknown> }, "fetchDidLog").mockResolvedValue(logs["faulty"]);
  expect(await r.receive("new address", "K1")).toBe("identity_mismatch");
  expect(r.saved(B)).toBe("K1");
});

test("one registry's key for an ID is not another's", async () => {
  const domains: Record<string, [string, string]> = { "a.example": [A, "K1"], "b.example": [B, "K1,K2"] };
  const asked: string[] = [];
  const registry = new RegistryResolver(vi.fn(async (input) => {
    const url = new URL(String(input));
    asked.push(url.href);
    const log = logs[url.origin === A ? "K1" : "K1,K2"], last = log.at(-1)!;
    if (url.pathname.endsWith("/log")) return Response.json(log);
    return Response.json({ did_aw: stableID, current_did_key: last.new_did_key, ...(url.pathname.includes("/addresses/") ? {} : { log_head: last }) });
  }) as typeof fetch, async (name) => [[`awid=v1; controller=${controller}; registry=${domains[name.replace("_awid.", "")][0]};`]]);
  await registry.verifyStableIdentity("a.example/x", stableID, keys.K1);
  expect((await registry.resolveIdentity("b.example/x")).did).toBe(keys.K2);
  expect(asked).toContain(`${B}/v1/did/${stableID}/key`);
});
