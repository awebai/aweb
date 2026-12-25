import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, PinStore, RegistryResolver, SenderTrustManager } from "../src/index.js";
import type { SenderMembership } from "../src/identity/trust.js";
afterEach(() => vi.restoreAllMocks());
const vectors = JSON.parse(readFileSync(new URL("../../../docs/vectors/identity-log-v1.json", import.meta.url), "utf8"));
const { did_aw: stableID, initial_did_key: initialKey, rotated_did_key: rotatedKey } = vectors.mapping;
const register = vectors.entries.find((e: { name: string }) => e.name === "register_did");
const rotate = vectors.entries.find((e: { name: string }) => e.name === "rotate_key");
const wire = (entry: typeof register) => ({ ...entry.entry_payload, entry_hash: entry.entry_hash, signature: entry.signature_b64 });
const team = "support:acme.com";
const membership: SenderMembership = { team_id: team, member_did_aw: stableID, state: "active" };
function setup(enrollment: unknown = { enrolled: false }, now: () => number = () => Date.now()) {
  const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
  let key = initialKey, code = 200;
  const requests: string[] = [];
  const registry = new RegistryResolver(vi.fn(async (input) => {
    const url = String(input); requests.push(url);
    if (code !== 200) return new Response("unavailable", { status: code });
    if (url.endsWith("/key")) return Response.json({ did_aw: stableID, current_did_key: key, log_head: wire(key === initialKey ? register : rotate), id_tree: enrollment });
    if (url.endsWith("/log")) return Response.json([wire(register), wire(rotate)]);
    throw new Error(`unexpected registry read ${url}`);
  }) as typeof fetch, vi.fn(async hostname => [[`awid=v1; controller=${initialKey}; registry=https://${hostname.includes("other.com") ? "other" : "team"}.registry.test;`]]),
  now, { identityAddress: "unrelated.com/resident" });
  const store = new PinStore();
  const trust = new SenderTrustManager(client, registry, team, initialKey);
  async function receive({ status = "verified", did = key, member = membership, recipient = initialKey,
    currentStore = store, manager = trust }:
    { status?: "verified" | "failed"; did?: string; member?: SenderMembership | null; recipient?: string;
      currentStore?: PinStore; manager?: SenderTrustManager } = {}) {
    const prepared = await manager.resolveTrustMetadata(status, "human-display-name", stableID, recipient, undefined, {
      pinStore: currentStore, fromDID: did, verificationAddress: "", senderAddress: "", senderMembership: member ?? undefined });
    return manager.normalizeResolvedTrust(currentStore, status, "human-display-name", did, stableID, recipient, undefined, undefined, undefined, "", prepared);
  }
  return { registry, store, trust, receive, requests, client, setKey: (value: string) => { key = value; }, setCode: (value: number) => { code = value; } };
}
describe("addressless received human identity", () => {
  test.each([
    ["active", "verified"], ["missing", "verification_stale"], ["unknown", "verification_stale"],
    ["inactive", "identity_mismatch"], ["wrong-stable", "identity_mismatch"], ["wrong-team", "verification_stale"],
    ["wrong-key", "identity_mismatch"], ["registry-down", "verification_stale"],
    ["registry-absent", "verification_stale"], ["failed-signature", "failed"], ["wrong-recipient", "identity_mismatch"],
  ])("%s => %s", async (variant, expected) => {
    const env = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    if (variant === "registry-down") env.setCode(503);
    if (variant === "registry-absent") env.setCode(404);
    const member = variant === "missing" ? null : { ...membership,
      state: variant === "unknown" ? "unknown" : variant === "inactive" ? "inactive" : "active",
      team_id: variant === "wrong-team" ? "other:other.com" : team,
      member_did_aw: variant === "wrong-stable" ? "did:aw:other" : stableID } as SenderMembership;
    const result = await env.receive({ member, did: variant === "wrong-key" ? rotatedKey : initialKey,
      status: variant === "failed-signature" ? "failed" : "verified", recipient: variant === "wrong-recipient" ? rotatedKey : initialKey });
    expect(result.status).toBe(expected);
    expect(env.client.get).not.toHaveBeenCalled();
    expect(env.requests.every(url => url.startsWith("https://team.registry.test/v1/did/"))).toBe(true);
    if (["failed-signature", "wrong-recipient", "missing", "unknown", "inactive", "wrong-stable", "wrong-team"].includes(variant)) expect(env.requests).toEqual([]);
    expect(env.store.pins.size).toBe(0); expect(env.store.addresses.size).toBe(0);
  });
  test("rotation checkpoints survive restart, reject rollback, and hold for another team too", async () => {
    const env = setup();
    expect((await env.receive()).status).toBe("verified");
    env.setKey(rotatedKey); expect((await env.receive()).status).toBe("verified");
    const restored = PinStore.fromYAML(env.store.toYAML());
    expect(restored.receivedIdentityCheckpoint("https://team.registry.test", stableID)?.seq).toBe(2);
    const restarted = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await restarted.receive({ currentStore: restored })).status).toBe("identity_mismatch");
    const other = new SenderTrustManager(restarted.client, restarted.registry, "support:other.com", initialKey);
    expect((await restarted.receive({ currentStore: restored, manager: other, member: { ...membership, team_id: "support:other.com" } })).status).toBe("identity_mismatch");
    // The home was asked, not the other team's registry.
    expect(restarted.requests.every(url => url.startsWith("https://team.registry.test/"))).toBe(true);
    expect(restored.receivedIdentityCheckpoint("https://other.registry.test", stableID)).toBeUndefined();
    expect(restored.receivedIdentityCheckpoint("https://team.registry.test", stableID)?.seq).toBe(2);
  });
  test("two first messages of a sender that are checked at once are both verified", async () => {
    const env = setup();
    const prepare = () => env.trust.resolveTrustMetadata("verified", "human", stableID, initialKey, undefined,
      { pinStore: env.store, fromDID: initialKey, verificationAddress: "", senderAddress: "", senderMembership: membership });
    const statuses = [];
    for (const prepared of await Promise.all([prepare(), prepare()])) {
      statuses.push((await env.trust.normalizeResolvedTrust(env.store, "verified", "human", initialKey, stableID,
        initialKey, undefined, undefined, undefined, "", prepared)).status);
    }
    expect(statuses).toEqual(["verified", "verified"]);
  });
  test("checkpoint changed while verification awaited cannot apply old evidence", async () => {
    const env = setup();
    const prepared = await env.trust.resolveTrustMetadata("verified", "human", stableID, initialKey, undefined,
      { pinStore: env.store, fromDID: initialKey, verificationAddress: "", senderAddress: "", senderMembership: membership });
    env.store.advanceReceivedIdentityCheckpoint("https://team.registry.test", stableID, {
      seq: 2, entryHash: rotate.entry_hash, currentDidKey: rotatedKey, stateHash: "", fetchedAt: 0 });
    expect((await env.trust.normalizeResolvedTrust(env.store, "verified", "human", initialKey, stableID,
      initialKey, undefined, undefined, undefined, "", prepared)).status).toBe("verification_stale");
  });
  test("malformed shared checkpoint fails closed", async () => {
    const env = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await env.receive({ currentStore: PinStore.fromYAML("pins: {}\naddresses: {}\nreceived_identity_heads: null\n") })).status).toBe("verification_stale");
  });
});

const standingVectors = JSON.parse(readFileSync(
  new URL("../../../test-vectors/trust/sender-standing-v1.json", import.meta.url), "utf8",
)) as { cases: Array<{ id: string; state: SenderMembership["state"]; verification_status: string }> };

// The standing rows are also consumed by Go and the native HTTP producer test.
describe("cross-team received local sender", () => {
  const cases: Array<[string, string, SenderMembership["state"]?]> = [
    ...standingVectors.cases.map(({ id, state, verification_status }): [string, string, SenderMembership["state"]] =>
      [id, verification_status, state]),
    ["missing", "verification_stale"], ["unknown", "verification_stale"],
    ["empty-team", "verification_stale"], ["wrong-team", "identity_mismatch"],
    ["wrong-label", "identity_mismatch"], ["global-projection", "identity_mismatch"],
    ["wrong-projected-key", "identity_mismatch"], ["missing-projected-key", "verification_stale"],
    ["failed-signature", "failed"], ["wrong-recipient", "identity_mismatch"],
    ["plaintext-label", "verified"], ["qualified-team-label", "verified"],
    ["no-key-or-name", "verification_stale"], ["another-member", "identity_mismatch"],
    // No row for the sender: the server names no team, and nothing is
    // contradicted but what the mail itself contradicts.
    ["no-row", "verification_stale"], ["no-row-plaintext-label", "verification_stale"],
    ["no-row-wrong-label", "identity_mismatch"],
    // A row whose standing cannot be read keeps its team, which still
    // contradicts a mail that names another.
    ["unknown-in-a-third-team", "identity_mismatch"], ["unknown-in-a-third-team-plaintext-label", "identity_mismatch"],
    ["unknown-in-the-readers-team", "identity_mismatch"], ["unknown-global-projection", "identity_mismatch"],
    ["unknown-wrong-projected-key", "identity_mismatch"],
  ];
  test.each(cases)("%s => %s", async (variant, expected, standing) => {
    const env = setup();
    const member: SenderMembership | undefined = variant === "missing" ? undefined : {
      team_id: variant === "empty-team" || variant.startsWith("no-row") ? ""
        : variant === "wrong-team" || variant.includes("third-team") ? "another:another.test"
          : variant === "unknown-in-the-readers-team" ? team : "outbound:sender.test",
      state: standing ?? (variant.startsWith("unknown") || variant.startsWith("no-row") ? "unknown" : "active"),
      member_did_aw: variant.endsWith("global-projection") ? stableID : "",
      // The service sends the member's key and name while the member is active.
      ...((standing ?? "active") !== "active" || variant.startsWith("unknown") || variant.startsWith("no-row") || variant === "no-key-or-name" ? {}
        : { member_did_key: initialKey, member_alias: variant === "another-member" ? "bob" : "alice" }),
    };
    const raw = variant.endsWith("plaintext-label") || ["no-key-or-name", "another-member"].includes(variant) ? "sender.test/alice"
      : variant === "qualified-team-label" ? "outbound:sender.test/alice" : "alice";
    const status = variant === "failed-signature" ? "failed" : "verified";
    const recipient = variant === "wrong-recipient" ? rotatedKey : initialKey;
    const prepared = await env.trust.resolveTrustMetadata(status, raw, undefined, recipient, undefined, {
      pinStore: env.store, fromDID: initialKey,
      projectedSenderDID: variant.endsWith("wrong-projected-key") ? rotatedKey : variant === "missing-projected-key" ? undefined : initialKey,
      verificationAddress: variant.endsWith("wrong-label") ? "wrong.test/alice" : raw,
      senderTeamID: variant.includes("label") && !variant.endsWith("wrong-label") ? "" : "outbound:sender.test",
      senderMembership: member,
    });
    const got = await env.trust.normalizeResolvedTrust(env.store, status, raw, initialKey, undefined, recipient, undefined,
      undefined, undefined, raw, prepared);
    expect(got.status).toBe(expected);
    expect(env.client.get).not.toHaveBeenCalled();
    expect(env.requests).toEqual([]);
    expect(env.store.pins.size).toBe(0); expect(env.store.addresses.size).toBe(0);
  });
});


// A sender for whom the server holds no row, and who signs a name of the
// reader's own team: the projection says nothing (its team is empty), so the
// live roster decides, as in Go (TestAStrangerUnderANameOfTheReadersTeamIsReadAgainstTheRoster).
describe("a stranger under a name of the reader's own team", () => {
  test.each([
    ["no such member", 404, { detail: { code: "member_not_found" } }, "identity_mismatch"],
    ["a member with another key", 200, { team_id: team, standing: "active", alias: "carol", did_key: rotatedKey, identity_scope: "local" }, "identity_mismatch"],
    ["the roster cannot be read", 500, { detail: "unavailable" }, "verification_stale"],
  ])("%s", async (_name, status, body, expected) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const reads: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: unknown) => { reads.push(new URL(String(input)).pathname); return Response.json(body, { status }); }));
    try {
      const { registry, store } = setup();
      const client = new APIClient("https://aweb.test", { did: initialKey, stableID: "", signingKey: new Uint8Array(32).fill(7), teamID: team, teamCertificateHeader: "certificate" });
      const trust = new SenderTrustManager(client, registry, team, initialKey);
      const prepared = await trust.resolveTrustMetadata("verified", "carol", undefined, initialKey, undefined, {
        pinStore: store, fromDID: initialKey, projectedSenderDID: initialKey, verificationAddress: "carol", senderTeamID: team,
        senderMembership: { team_id: "", state: "unknown" } });
      const got = await trust.normalizeResolvedTrust(store, "verified", "carol", initialKey, undefined, initialKey, undefined, undefined, undefined, "carol", prepared);
      expect(got.status).toBe(expected);
      expect(reads).toEqual(["/v1/agents/by-alias/carol"]);
      expect(store.pins.size).toBe(0);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});


test("addressless chainless global sender keeps verified trust and unknown accountability through the same registry", async () => {
  const env = setup();
  const { status, keyFrom } = await env.receive();
  expect(status).toBe("verified");
  const before = [...env.requests];
  const accountability = await env.trust.verifyResponsibility({ from_did: initialKey, from_stable_id: stableID }, true, keyFrom);
  expect(accountability).toMatchObject({ outcome: "unknown", reason: "unregistered_identity", human_id: null });
  expect(env.requests).toEqual(before); // Reuse the actual verified key-resolution snapshot.
});


test.each([undefined, null, { enrolled: true, domain: "other.example" }])("addressless enrollment remains unknown or follows its authoritative domain: %j", async enrollment => {
  const env = setup(enrollment === undefined ? {} : enrollment);
  const { status, keyFrom } = await env.receive();
  expect(status).toBe("verified");
  if (enrollment && typeof enrollment === "object" && "domain" in enrollment) {
    expect(await env.registry.enrollmentAt(keyFrom!.registryURL, stableID, initialKey, keyFrom!.enrollment)).toEqual({ state: "enrolled", domain: "other.example" });
  }
  const responsibility = await env.trust.verifyResponsibility({ from_did: initialKey, from_stable_id: stableID }, true, keyFrom);
  expect(responsibility.human_id).toBeNull();
  expect(responsibility.outcome).toBe("unavailable");
});

test("the answer that proved the key says for 60 seconds whether the ID is enrolled, then it is asked for again, and never for another key", async () => {
  let now = Date.now();
  const env = setup({ enrolled: false }, () => now), at = "https://team.registry.test";
  const { status, keyFrom } = await env.receive();
  expect(status).toBe("verified");
  expect(keyFrom!.registryURL).toBe(at);
  const sender = { from_did: initialKey, from_stable_id: stableID }, asked = env.requests.length;
  now += 60_000;
  expect((await env.trust.verifyResponsibility(sender, true, keyFrom)).reason).toBe("unregistered_identity");
  expect(env.requests).toHaveLength(asked);
  now += 1;
  expect((await env.trust.verifyResponsibility(sender, true, keyFrom)).reason).toBe("unregistered_identity");
  expect(env.requests).toHaveLength(asked + 1);
  expect((await env.trust.verifyResponsibility({ ...sender, from_did: rotatedKey }, true, keyFrom)).reason).toBe("evidence_unavailable");
  // Where nobody proved the key, nobody is asked.
  expect((await env.trust.verifyResponsibility(sender, true)).reason).toBe("evidence_unavailable");
  env.setCode(503); now += 61_000;
  expect((await env.trust.verifyResponsibility(sender, true, keyFrom)).reason).toBe("evidence_unavailable");
});
