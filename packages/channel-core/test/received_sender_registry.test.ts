import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { SenderMembership } from "../src/identity/trust.js";

// The same cases as Go's awid/received_sender_registry_test.go
// (aweb-adyx.43.2): the registry an addressless sender's presented ID chain
// selects decides, when its status evidence verifies the chain for this
// sender and key; otherwise the delivery team's registry decides, as before.
afterEach(() => vi.restoreAllMocks());
const v = JSON.parse(readFileSync(new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url), "utf8"));
const c = v.verification_cases.find((row: { name: string }) => row.name === "human-leaf-is-itself");
const chain = { v: 1, type: "aweb.id-chain", certificates: c.chain.map((name: string) => v.certificates[name].signed) };
const status = v.status_fixtures[c.status];
const controller = status.namespace.epochs.at(-1).did_key;
const stableID: string = c.subject.id;
const signingKey: string = c.subject.did_key;
const team = "crew:team.example";
const teamRegistry = "https://team.registry.test";
const selectedRegistry = "https://id.registry.test";
const membership: SenderMembership = { team_id: team, member_did_aw: stableID, state: "active" };

function world(record: string | null, served: unknown = status) {
  const requests: string[] = [];
  const registry = new RegistryResolver(vi.fn(async (input, init) => {
    const url = String(input);
    requests.push(`${init?.method ?? "GET"} ${url}`);
    if (url === `${selectedRegistry}/v1/id-certificates/status` && served) return Response.json(served);
    return new Response(JSON.stringify({ detail: "not found" }), { status: 404 });
  }) as typeof fetch, vi.fn(async (name: string) => {
    if (name === "_awid.team.example") return [[`awid=v1; controller=${controller}; registry=${teamRegistry};`]];
    if (name === `_awid.${status.domain}` && record !== null) return [[record.replaceAll("CONTROLLER", controller)]];
    throw Object.assign(new Error(`queryTxt ENOTFOUND ${name}`), { code: "ENOTFOUND" });
  }), () => Date.now(), { identityAddress: "unrelated.com/resident" });
  const store = new PinStore();
  const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
  const trust = new SenderTrustManager(client, registry, team, signingKey);
  async function receive(idChain: unknown = chain, did = signingKey) {
    const prepared = await trust.resolveTrustMetadata("verified", "bob", stableID, signingKey, undefined, {
      pinStore: store, fromDID: did, verificationAddress: "", senderAddress: "", senderMembership: membership, senderIdChain: idChain });
    return trust.normalizeResolvedTrust(store, "verified", "bob", did, stableID, signingKey, undefined, undefined, undefined, "", prepared);
  }
  return { registry, store, requests, receive };
}

const selects = `awid=v1; controller=CONTROLLER; registry=${selectedRegistry};`;
const keyRead = (origin: string) => `GET ${origin}/v1/did/${stableID}/key`;

describe("an addressless sender is checked at the registry their chain selects", () => {
  test("a chain the selected registry verifies has its key read there, and the team's registry is not asked", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const w = world(selects);
    const verified = await w.registry.verifyReceivedIdentity(team, stableID, signingKey, undefined, chain);
    expect(verified.registryURL).toBe(selectedRegistry);
    expect(w.requests).toEqual([`POST ${selectedRegistry}/v1/id-certificates/status`, keyRead(selectedRegistry)]);
    // The key log is not served here: no key, no verification.
    expect((await w.receive()).status).toBe("verification_stale");
    expect(w.requests.some(r => r.includes(teamRegistry))).toBe(false);
  });

  test("a selected registry that does not hold the ID decides it is not verified", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const held = { ...status, identities: status.identities.filter((row: { id: string }) => row.id !== stableID), missing: [stableID] };
    const w = world(selects, held);
    expect((await w.receive()).status).toBe("verification_stale");
    expect(w.requests).toEqual([`POST ${selectedRegistry}/v1/id-certificates/status`]);
  });

  test("a selected registry that cannot be read decides nothing", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const w = world(selects, null);
    expect((await w.receive()).status).toBe("verification_stale");
    expect(w.requests).toEqual([`POST ${selectedRegistry}/v1/id-certificates/status`]);
  });

  // The selection rests on evidence independent of the registry: the
  // domain's _awid record names the controller whose key must have signed
  // the namespace the chain hangs from (aweb-adyx.43.7). A record naming
  // another controller decides nothing, even when the registry it names
  // serves status that would verify the chain.
  test("a record whose controller did not sign the chain decides nothing", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const w = world(`awid=v1; controller=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK; registry=${selectedRegistry};`);
    const verified = await w.registry.verifyReceivedIdentity(team, stableID, signingKey, undefined, chain);
    expect(verified.registryURL).toBe("");
    expect((await w.receive()).status).toBe("verification_stale");
    expect(w.requests.some(r => r.endsWith("/key"))).toBe(false);
    expect(w.requests.some(r => r.includes(teamRegistry))).toBe(false);
  });

  test("a chain for another key selects nothing", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const w = world(selects);
    const other = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const verified = await w.registry.verifyReceivedIdentity(team, stableID, other, undefined, chain);
    expect(verified.registryURL).toBe("");
    expect(w.requests.some(r => r.endsWith("/key"))).toBe(false);
  });
});

describe("an addressless sender with no selection is checked at the team's registry", () => {
  test.each([
    ["no chain", selects, null],
    ["no record", null, chain],
    ["a record naming no registry", "awid=v1; controller=CONTROLLER;", chain],
    ["the team's own registry", `awid=v1; controller=CONTROLLER; registry=${teamRegistry};`, chain],
  ])("%s", async (_name, record, idChain) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const w = world(record);
    expect((await w.receive(idChain)).status).toBe("verification_stale");
    expect(w.requests).toEqual([keyRead(teamRegistry)]);
  });
});

test("a chain does not move an ID the team's registry verified; without a chain the team's registry decides", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const w = world(selects);
  w.store.advanceReceivedIdentityCheckpoint(teamRegistry, stableID, {
    seq: 1, entryHash: "a".repeat(64), currentDidKey: signingKey, stateHash: "", fetchedAt: 0 });
  expect((await w.receive()).status).toBe("verification_stale");
  expect(w.requests.some(r => r.endsWith("/key"))).toBe(false);
  await w.receive(null);
  expect(w.requests.at(-1)).toBe(keyRead(teamRegistry));
});

test("the key read begun at the mail's event is the team's registry's: a chain that selects another registry reads its key there anew", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const w = world(selects);
  // The team's registry answers no key here, so the early read fails.
  const early = w.registry.startReceivedKeyRead(team, stableID);
  const verified = await w.registry.verifyReceivedIdentity(team, stableID, signingKey, undefined, chain, undefined, early);
  expect(verified.registryURL).toBe(selectedRegistry);
  expect(w.requests).toContain(keyRead(teamRegistry));
  expect(w.requests.at(-1)).toBe(keyRead(selectedRegistry));
});
