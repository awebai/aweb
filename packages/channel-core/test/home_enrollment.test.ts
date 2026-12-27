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

interface Given { address: string; saved?: string; home?: unknown; homeDown?: boolean; other?: unknown; revoked?: boolean; aside?: boolean; chain?: boolean;
  /** What the message signs of its sender, where that is not their address, and what the member row says. */
  signs?: string; row?: Record<string, unknown>;
  /** The home names this key. */
  homeKey?: string;
  /** Whose the address is, where it is not Ann's. */
  owner?: string;
  otherDown?: boolean;
  memberByAlias?: unknown;
  /** The reader has confirmed them at the address. */
  entry?: boolean }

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
    if (origin === OTHER && given.otherDown) return new Response("", { status: 503 });
    if (origin === HOME && given.homeDown) return new Response("", { status: 503 });
    return Response.json(pathname.includes("/addresses/") ? { did_aw: given.owner ?? ann.did_aw, current_did_key: ann.did_key } : pathname.endsWith("/log") ? [head]
      : { did_aw: ann.did_aw, current_did_key: ann.did_key, log_head: head, id_tree: origin === HOME ? given.home : given.other });
  }) as typeof fetch, async (name) => [[name === `_awid.${normal.domain}` ? `awid=v1; controller=${normal.namespace.epochs.at(-1).did_key}; registry=${STATUS};` : `awid=v1; controller=${ann.did_key}; registry=${OTHER};`]],
    undefined, { identityAddress: self.address, defaultRegistryURL: null, fallbackRegistryURL: "https://own.registry.test" });
  const client = new APIClient("https://aweb.example", { did: self.did, stableID: self.stableID, signingKey: me, teamID: team, authMode: "team", teamCertificateHeader: "x" });
  if (given.memberByAlias) Object.assign(client, { memberByAlias: given.memberByAlias });
  const pinStore = new PinStore(), trust = new SenderTrustManager(client, registry, team, self.did, self.stableID), saved = given.saved ?? HOME;
  if (saved) pinStore.advanceReceivedIdentityCheckpoint(saved, ann.did_aw, { seq: 1, entryHash: head.entry_hash, currentDidKey: ann.did_key, stateHash: "", fetchedAt: 1 });
  if (given.entry || (saved && given.address && !given.signs)) pinStore.recordConfirmedIdentity(ann.did_aw, given.address, ann.did_aw, ann.did_key);
  let n = 0;
  return async (address = given.address) => {
    const shown: Array<Record<string, string>> = [];
    const message_id = `22222222-2222-4222-8222-${String(++n).padStart(12, "0")}`, conversation_id = "33333333-3333-4333-8333-333333333333", timestamp = "2026-12-24T00:00:00Z";
    const signed_payload = canonicalJSON({ body: "text", conversation_id, from: given.signs ?? (address || "ann"), from_did: ann.did_key, from_stable_id: ann.did_aw, message_id, subject: "s", timestamp, to: self.address, to_did: self.did, to_stable_id: self.stableID, type: "mail" });
    vi.spyOn(client, "get").mockResolvedValue({ messages: [{ message_id, conversation_id, from_agent_id: "a", from_alias: "ann", from_address: address, from_did: ann.did_key, from_stable_id: ann.did_aw, to_did: self.did, to_stable_id: self.stableID,
      ...(given.chain ? { id_chain: { v: 1, type: "aweb.id-chain", certificates: vectors.verification_cases.find(({ name }: { name: string }) => name === "registered-agent").chain.map((name: string) => vectors.certificates[name].signed) } } : {}),
      to_address: self.address, subject: "s", body: "text", priority: "normal", created_at: timestamp, signing_key_id: ann.did_key, signed_payload, signature: b64(ed.sign(Buffer.from(signed_payload), annSeed)),
      ...(address && !given.signs ? {} : { sender_membership: { team_id: team, state: "active", member_did_aw: ann.did_aw, member_did_key: ann.did_key, member_alias: "ann", ...given.row } }) }] } as never);
    vi.spyOn(client, "post").mockResolvedValue({} as never);
    async function* events(): AsyncGenerator<AgentEvent> { yield { type: "mail_message", message_id } as AgentEvent; }
    await consumeAgentEvents({ client, self, teamID: team, pinStore, pinStoreWriter: { compareAndSet: async () => {} }, trust,
      ...(given.aside ? { setAside: { command: (words) => `aweb ${words}` }, deliveryStore: await DeliveryStore.load(join(await mkdtemp(join(tmpdir(), "home-enrollment-")), "delivered.json")) } : {}),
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
describe("a sender who signs a name, whose address the row gives", () => {
  const named = { address: "other.example/ann", signs: "ann", home: NOT, other: NOT };

  test.each([["no home yet", "", ["other addresses", "other key"]], ["a home", HOME, ["other addresses", "home key"]]] as const)("with %s: the address's registry says whose it is, and the home the key", async (_, saved, wanted) => {
    const { shown, asked, pinStore } = await receive({ ...named, saved });
    expect(shown).toMatchObject({ trust_status: "verified", verified: "true", sender_id: ann.did_aw, from: "other.example/ann" });
    expect(asked).toEqual(wanted);
    expect(pinStore.identityCheckpointRegistries(ann.did_aw)).toEqual([saved || OTHER]);
  });

  test("a reader of 0.1.8, who has confirmed them and saved no state, takes them, and has their home from then on", async () => {
    const { shown, pinStore } = await receive({ ...named, saved: "", entry: true });
    expect(shown).toMatchObject({ trust_status: "verified", sender_id: ann.did_aw, from: "other.example/ann" });
    expect(pinStore.identityCheckpointRegistries(ann.did_aw)).toEqual([OTHER]);
  });

  const ofOps = { team_id: "ops:team.example" };
  test.each([
    // The address is confirmed: the sender is shown by it, whatever their membership.
    ["they are of another team", { row: ofOps }, "verified", "other.example/ann"],
    ["they have left since", { row: { state: "inactive" } }, "verified", "other.example/ann"],
    ["they sign their name in the team, which is not the address's", { signs: "annie", row: { member_alias: "annie" } }, "verified", "other.example/ann"],
    ["the same in another team", { signs: "annie", row: { ...ofOps, member_alias: "annie" } }, "verified", "other.example/ann"],
    ["they sign a name that is neither", { signs: "bob" }, "identity_mismatch", undefined],
    ["the same, and no row says who they are", { signs: "bob", row: { state: "unknown" } }, "verification_stale", undefined],
    // It is not: the address counts for nothing.
    ["the address is another ID's", { owner: "did:aw:other" }, "verified", "ann"],
    ["the address cannot be read", { otherDown: true }, "verified", "ann"],
    ["the address is another ID's, and they sign another name", { owner: "did:aw:other", signs: "bob" }, "identity_mismatch", undefined],
    ["the address is another ID's, and they are of another team", { owner: "did:aw:other", row: ofOps }, "verification_stale", undefined],
    ["the address is another ID's, and they have left", { owner: "did:aw:other", row: { state: "inactive" } }, "identity_mismatch", undefined],
    ["their home gives another key", { homeKey: computeDIDKey(ed.getPublicKey(me)) }, "identity_mismatch", undefined],
  ])("%s", async (_, given, status, from) => {
    const { shown, pinStore } = await receive({ ...named, ...given });
    expect(shown.trust_status).toBe(status);
    if (from) expect(shown.from).toBe(from);
    if ("owner" in given || "otherDown" in given) {
      expect(JSON.stringify(shown)).not.toContain("other.example");
      expect(pinStore.addresses.size).toBe(0);
    }
  });
});

// An address is no membership: another member of the reader's team who has its name says nothing about it.
test("a teammate of the same name does not answer for an address of the team's own domain, and is not shown for it", async () => {
  const memberByAlias = vi.fn(async () => ({ team_id: team, standing: "active", alias: "ann", did_key: self.did, did_aw: "did:aw:another-ann", identity_scope: "global" }));
  for (const signs of [undefined, "ann"]) {
    const { shown } = await receive({ address: "team.example/ann", signs, saved: "", other: NOT, row: { team_id: "ops:team.example" }, memberByAlias });
    expect(shown).toMatchObject({ trust_status: "verified", from: "team.example/ann", sender_id: ann.did_aw });
  }
  expect(memberByAlias).not.toHaveBeenCalled();
});

test("ten messages of a teammate cost one question for the address and one for the key", async () => {
  const say = await reader({ address: "team.example/ann", signs: "ann", saved: "", other: NOT });
  let asked: string[] = [];
  for (let n = 0; n < 10; n++) ({ asked } = await say());
  expect(asked).toEqual(["other addresses", "other key"]);
});

// The row is the service's word; what the message signs is the sender's, and is what the registry was asked about.
test.each(["other.example/ann", `${team}/ann`])("an address of the row is neither shown nor kept beside the one that is signed (%s)", async (signs) => {
  const memberByAlias = async () => ({ team_id: team, standing: "active", alias: "ann", did_key: ann.did_key, did_aw: ann.did_aw, identity_scope: "global" });
  const { shown, asked, pinStore } = await receive({ address: "other.example/carol", signs, home: NOT, other: NOT, memberByAlias });
  expect(shown).toMatchObject({ trust_status: "verified", sender_id: ann.did_aw, from: signs.includes(":") ? "ann" : signs });
  expect(JSON.stringify([shown, asked, [...pinStore.addresses.keys()]])).not.toContain("carol");
});

// The message brings a chain of the domain whose registry holds the ID in good standing.
describe.each([["other.example/ann", undefined], ["", undefined], ["other.example/ann", "ann"]])("a chain from %j, signed as %j, is taken only when it is of the domain in which the home has the ID", (address, signs) => {
  test.each([
    ["the same domain", ENROLLED, "verified"],
    ["another domain", { enrolled: true, domain: "elsewhere.example" }, "failed"],
    ["not enrolled", NOT, "verified"],
    ["nothing of it", NOTHING, "verified"],
  ] as const)("the home says: %s", async (_, says, status) => {
    const { shown } = await receive({ address, signs, home: says, other: NOT, chain: true });
    expect(shown.trust_status).toBe(status);
    expect(shown.sender_id).toBe(status === "verified" ? ann.did_aw : undefined);
  });
});

test("messages that wait together share one question, to the reader's own registry too", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const OWN = "https://own.registry.test", asked: string[] = [];
  const registry = new RegistryResolver((async (input: RequestInfo | URL) => {
    asked.push(new URL(String(input)).pathname);
    await new Promise((resolve) => setTimeout(resolve, 5));
    return Response.json({ did_aw: ann.did_aw, current_did_key: ann.did_key, log_head: head, id_tree: NOT });
  }) as typeof fetch, async () => [], undefined, { identityAddress: self.address, defaultRegistryURL: null, fallbackRegistryURL: OWN });
  await Promise.all(Array.from({ length: 16 }, () => registry.resolveDidKey(OWN, ann.did_aw)));
  expect(asked).toHaveLength(1);
});
