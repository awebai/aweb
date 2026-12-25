import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";
import { mkdtemp } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, consumeAgentEvents, DeliveryStore, PinStore, RegistryResolver, SenderTrustManager, type AgentEvent, type ChannelAwakening } from "../src/index.js";
import { canonicalDidLogPayload } from "../src/identity/registry.js";
import { canonicalJSON } from "../src/identity/signing.js";

// The registry whose answer proved a sender's key says whether their ID is
// enrolled, and so who is asked for its standing; no other registry's word counts.

afterEach(() => vi.restoreAllMocks());
const vectors = JSON.parse(readFileSync(new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url), "utf8"));
const ann = vectors.keys.global_agent as { seed_hex: string; did_key: string; did_aw: string }, normal = vectors.status_fixtures.normal;
const HOME = "https://home.registry.test", OTHER = "https://other.registry.test", STATUS = "https://status.registry.test";
const annSeed = Uint8Array.from(Buffer.from(ann.seed_hex, "hex")), hex = (text: string) => Buffer.from(sha256(new TextEncoder().encode(text))).toString("hex");
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");
const head = (() => {
  const entry = { seq: 1, operation: "register_did", previous_did_key: null, new_did_key: ann.did_key, prev_entry_hash: null, state_hash: hex(`{"current_did_key":"${ann.did_key}","did_aw":"${ann.did_aw}"}`),
    authorized_by: ann.did_key, timestamp: "2026-10-26T00:00:00Z", entry_hash: "", signature: "" };
  const payload = canonicalDidLogPayload(ann.did_aw, entry as never);
  return { ...entry, entry_hash: hex(payload), signature: b64(ed.sign(Buffer.from(payload), annSeed)) };
})();
const me = new Uint8Array(32).fill(81), team = "crew:team.example";
const self = { alias: "bob", address: "own.example/bob", did: computeDIDKey(ed.getPublicKey(me)), stableID: "did:aw:3RbiWWrBobBobBobBobBobBobBob" };

const NOT = { enrolled: false }, ENROLLED = { enrolled: true, domain: normal.domain }, NOTHING = undefined;

interface Given { address: string; saved?: string; home?: unknown; homeDown?: boolean; other?: unknown; revoked?: boolean; aside?: boolean;
  /** What the message signs of its sender, where that is not their address, and what the member row says. */
  signs?: string; row?: Record<string, unknown>;
  /** The home names this key. */
  homeKey?: string }

/** What the reader is shown of Ann's message, and who was asked. */
const receive = async (given: Given) => (await reader(given))();

/** One reader, for several messages; what is given may change between them. */
async function reader(given: Given) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const asked: string[] = [];
  const registry = new RegistryResolver((async (input: RequestInfo | URL) => {
    const { origin, pathname } = new URL(String(input));
    asked.push(`${origin.slice(8).split(".")[0]} ${pathname.split("/").at(pathname.includes("/addresses/") ? -2 : -1)}`);
    if (given.homeKey && origin === HOME) return Response.json({ did_aw: ann.did_aw, current_did_key: given.homeKey, log_head: head, id_tree: NOT });
    if (origin === STATUS) return Response.json(given.revoked ? vectors.status_fixtures["agent-directly-revoked"] : normal);
    if (origin === HOME && given.homeDown) return new Response("", { status: 503 });
    return Response.json(pathname.includes("/addresses/") ? { did_aw: ann.did_aw, current_did_key: ann.did_key } : pathname.endsWith("/log") ? [head]
      : { did_aw: ann.did_aw, current_did_key: ann.did_key, log_head: head, id_tree: origin === HOME ? given.home : given.other });
  }) as typeof fetch, async (name) => [[name === `_awid.${normal.domain}` ? `awid=v1; controller=${normal.namespace.epochs.at(-1).did_key}; registry=${STATUS};` : `awid=v1; controller=${ann.did_key}; registry=${OTHER};`]],
    undefined, { identityAddress: self.address, defaultRegistryURL: null, fallbackRegistryURL: "https://own.registry.test" });
  const client = new APIClient("https://aweb.example", { did: self.did, stableID: self.stableID, signingKey: me, teamID: team, authMode: "team", teamCertificateHeader: "x" });
  const pinStore = new PinStore(), trust = new SenderTrustManager(client, registry, team, self.did, self.stableID), saved = given.saved ?? HOME;
  if (saved) pinStore.advanceReceivedIdentityCheckpoint(saved, ann.did_aw, { seq: 1, entryHash: head.entry_hash, currentDidKey: ann.did_key, stateHash: "", fetchedAt: 1 });
  if (saved && given.address && !given.signs) pinStore.recordConfirmedIdentity(ann.did_aw, given.address, ann.did_aw, ann.did_key);
  let n = 0;
  return async (address = given.address) => {
    const shown: Array<Record<string, string>> = [];
    const message_id = `22222222-2222-4222-8222-${String(++n).padStart(12, "0")}`, conversation_id = "33333333-3333-4333-8333-333333333333", timestamp = "2026-12-24T00:00:00Z";
    const signed_payload = canonicalJSON({ body: "text", conversation_id, from: given.signs ?? (address || "ann"), from_did: ann.did_key, from_stable_id: ann.did_aw, message_id, subject: "s", timestamp, to: self.address, to_did: self.did, to_stable_id: self.stableID, type: "mail" });
    vi.spyOn(client, "get").mockResolvedValue({ messages: [{ message_id, conversation_id, from_agent_id: "a", from_alias: "ann", from_address: address, from_did: ann.did_key, from_stable_id: ann.did_aw, to_did: self.did, to_stable_id: self.stableID,
      to_address: self.address, subject: "s", body: "text", priority: "normal", created_at: timestamp, signing_key_id: ann.did_key, signed_payload, signature: b64(ed.sign(Buffer.from(signed_payload), annSeed)),
      ...(address && !given.signs ? {} : { sender_membership: { team_id: team, state: "active", member_did_aw: ann.did_aw, member_did_key: ann.did_key, member_alias: "ann", ...given.row } }) }] } as never);
    vi.spyOn(client, "post").mockResolvedValue({} as never);
    async function* events(): AsyncGenerator<AgentEvent> { yield { type: "mail_message", message_id } as AgentEvent; }
    await consumeAgentEvents({ client, self, pinStore, pinStoreWriter: { compareAndSet: async () => {} }, trust,
      ...(given.aside ? { setAside: { command: "aweb" }, deliveryStore: await DeliveryStore.load(join(await mkdtemp(join(tmpdir(), "home-enrollment-")), "delivered.json")) } : {}),
      onAwakening: ({ kind, meta }: ChannelAwakening) => { if (kind === "mail") shown.push(meta); } } as never, new Set(), events());
    return { shown: shown[0], asked, pinStore };
  };
}

describe.each([["with an address at another registry", "other.example/ann"], ["without an address, in a team at another registry", ""]])("a sender accepted at their home, %s", (_, address) => {
  test.each([
    ["not enrolled", { home: NOT, other: NOT }, "verified", "unregistered_identity", false],
    ["not enrolled, whatever the other registry says", { home: NOT, other: ENROLLED }, "verified", "unregistered_identity", false],
    ["enrolled, and in good standing", { home: ENROLLED, other: NOT }, "verified", "verified", true],
    ["enrolled and revoked, though the other registry says not enrolled", { home: ENROLLED, other: NOT, revoked: true }, "failed", undefined, true],
    ["nothing of it, though the other registry says not enrolled", { home: NOTHING, other: NOT }, "unverified", undefined, false],
    ["nothing at all, though the other registry says not enrolled", { homeDown: true, other: NOT }, "unverified", undefined, false],
  ] as const)("their home says: %s", async (_says, given, status, reason, asksStanding) => {
    const { shown, asked } = await receive({ address, ...given });
    expect(shown.trust_status).toBe(status);
    expect(shown.sender_id).toBe(status === "verified" ? ann.did_aw : undefined);
    if (reason) expect(JSON.parse(shown.responsibility).reason).toBe(reason);
    if (status === "unverified") expect(shown.responsibility_status).toBe("responsibility_unavailable");
    expect(asked.some((question) => question.startsWith("status "))).toBe(asksStanding);
    // The other registry says whose the address is, and nothing of the ID.
    expect(asked.filter((question) => question.startsWith("other "))).toEqual(address ? ["other addresses"] : []);
    if (!("homeDown" in given)) expect(asked.filter((question) => question.startsWith("home "))).toEqual(["home key"]);
  });
});

test.each([["other.example/ann"], [""]])("a sender with no home yet is asked about where their key was read (%j)", async (address) => {
  expect((await receive({ address, saved: "", other: NOT })).shown).toMatchObject({ trust_status: "verified", sender_id: ann.did_aw });
  expect((await receive({ address, saved: "", other: ENROLLED, revoked: true })).shown.trust_status).toBe("failed");
});

test("the wake shows a member without an address whose home is elsewhere, and does not set them aside", async () => {
  expect((await receive({ address: "", home: NOT, other: NOTHING, aside: true })).shown).toMatchObject({ trust_status: "verified", sender_id: ann.did_aw });
  expect((await receive({ address: "", home: ENROLLED, revoked: true, aside: true })).shown).toBeUndefined();
});

test("what the home says of the ID with the key is what counts, and not what it said a moment ago", async () => {
  const given: Given = { address: "other.example/ann", home: NOT, other: NOT }, say = await reader(given);
  expect((await say()).shown.trust_status).toBe("verified");
  Object.assign(given, { home: ENROLLED, revoked: true });
  // Without an address the key is read anew at each message.
  expect((await say("")).shown.trust_status).toBe("failed");
});

test("nor does an answer of the other kind of message count", async () => {
  const given: Given = { address: "", home: ENROLLED, revoked: true, other: NOT }, say = await reader(given);
  expect((await say()).shown.trust_status).toBe("failed");
  // From an address the key is read for the first time: that answer proves it, and says this.
  Object.assign(given, { home: NOT, revoked: false });
  expect((await say("other.example/ann")).shown.trust_status).toBe("verified");
  Object.assign(given, { home: ENROLLED, revoked: true });
  expect((await say("")).shown.trust_status).toBe("failed");
});

// Every message to a name: a teammate with a registered address signs their name alone.
describe("a sender who signs a name, whose address only the row gives, is one without an address", () => {
  const named = { address: "other.example/ann", signs: "ann", home: NOT, other: NOT };

  test.each([["no home yet: the team's registry", "", ["other key"]], ["a home: that one", HOME, ["home key"]]] as const)("%s says the key", async (_, saved, wanted) => {
    const { shown, asked, pinStore } = await receive({ ...named, saved });
    expect(shown).toMatchObject({ trust_status: "verified", verified: "true", sender_id: ann.did_aw, from: "ann", sender_team_id: team });
    expect(asked).toEqual(wanted);
    expect([pinStore.addresses.size, pinStore.pins.size]).toEqual([0, 0]);
    expect(pinStore.identityCheckpointRegistries(ann.did_aw)).toEqual([saved || OTHER]);
  });

  test.each([
    ["their home gives another key", { homeKey: computeDIDKey(ed.getPublicKey(me)) }, "identity_mismatch"],
    ["the member row has another name", { row: { member_alias: "mallory" } }, "identity_mismatch"],
    ["the member row has another ID", { row: { member_did_aw: "did:aw:other" } }, "identity_mismatch"],
    ["they are no member any more", { row: { state: "inactive" } }, "identity_mismatch"],
    ["the row is of another team", { row: { team_id: "ops:team.example" } }, "verification_stale"],
    ["the service does not know the member", { row: { state: "unknown" } }, "verification_stale"],
  ])("%s", async (_, given, status) => {
    const { shown } = await receive({ ...named, ...given });
    expect(shown.trust_status).toBe(status);
    expect(JSON.stringify(shown)).not.toContain("other.example");
  });
});
