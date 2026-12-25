import { readFileSync } from "node:fs";
import { afterEach, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { SenderMembership } from "../src/identity/trust.js";

// A sender with a permanent ID and no address, verified before at another
// registry than the one that is asked now: the key verified there decides
// (docs/trust-model.md, as for a sender with an address).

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
const saved = (event: typeof first) => ({ seq: event.seq, entryHash: event.entry_hash, currentDidKey: event.new_did_key, stateHash: "", fetchedAt: 0 });

/** The chain's domain names the team's registry, which knows the ID's history up to `known`. */
async function receive(known: Array<typeof first>, signer: string, at: Record<string, typeof first>) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const registry = new RegistryResolver(vi.fn(async (input) => String(input).endsWith("/log")
    ? Response.json(known)
    : Response.json({ did_aw: stableID, current_did_key: known.at(-1)!.new_did_key, log_head: known.at(-1), id_tree: { enrolled: false } })) as typeof fetch,
  async () => [[`awid=v1; controller=${controller}; registry=${TEAM};`]], undefined, { teamID: team, teamRegistryURL: TEAM, defaultRegistryURL: null });
  const store = new PinStore();
  for (const [url, event] of Object.entries(at)) store.advanceReceivedIdentityCheckpoint(url, stableID, saved(event));
  const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
  const trust = new SenderTrustManager(client, registry, team, controller);
  const prepared = await trust.resolveTrustMetadata("verified", "bob", stableID, controller, undefined, {
    pinStore: store, fromDID: signer, verificationAddress: "", senderAddress: "", senderMembership: membership, senderIdChain: chain });
  const { status } = await trust.normalizeResolvedTrust(store, "verified", "bob", signer, stableID, controller, undefined, undefined, undefined, "", prepared);
  return { status, savedHere: store.receivedIdentityCheckpoint(TEAM, stableID) !== undefined };
}

test("the vectors hold a key and the one that replaced it", () => {
  expect(first.new_did_key).toBe(firstKey);
  expect(second.previous_did_key).toBe(firstKey);
  expect(second.seq).toBeGreaterThan(first.seq);
});

test("a key that the other registry's history had replaced is a mismatch, and nothing is saved", async () => {
  expect(await receive([first], firstKey, { [A]: second })).toEqual({ status: "identity_mismatch", savedHere: false });
});

test("the key that was verified there is verified here", async () => {
  expect(await receive([first, second], secondKey, { [A]: second })).toEqual({ status: "verified", savedHere: true });
});

test("with two other registries the longer history decides", async () => {
  expect(await receive([first], firstKey, { [A]: first, [B]: second })).toEqual({ status: "identity_mismatch", savedHere: false });
  expect(await receive([first], firstKey, { [A]: second, [B]: first })).toEqual({ status: "identity_mismatch", savedHere: false });
  expect(await receive([first, second], secondKey, { [A]: first, [B]: second })).toEqual({ status: "verified", savedHere: true });
  expect(await receive([first, second], secondKey, { [A]: second, [B]: first })).toEqual({ status: "verified", savedHere: true });
});

test("two histories of one length that end in different keys verify neither", async () => {
  const fork = { ...second, entry_hash: "b".repeat(64), new_did_key: controller };
  expect((await receive([first, second], secondKey, { [A]: second, [B]: fork })).status).toBe("identity_mismatch");
});

test("a mail under the replaced key, where the key that replaced it is current, is judged as at the first registry", async () => {
  expect(await receive([first, second], firstKey, { [A]: second })).toEqual(await receive([first, second], firstKey, {}));
});

test("a sender never verified, or one verified at this registry, is judged by it alone", async () => {
  expect((await receive([first], firstKey, {})).status).toBe("verified");
  expect((await receive([first], firstKey, { [TEAM]: first, [A]: second })).status).toBe("verified");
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
