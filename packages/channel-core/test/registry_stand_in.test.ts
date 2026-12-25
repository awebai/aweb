import * as ed from "@noble/ed25519";
import { expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, dispatchAgentEvent, PinStore, RegistryResolver, SenderTrustManager, type ChannelAwakening } from "../src/index.js";
import { canonicalJSON } from "../src/identity/signing.js";

// While a domain's _awid record cannot be looked up, nobody knows which registry
// speaks for it, and the reader's own is not asked in its place.

const team = "backend:home.example";
const address = "acme.com/alice";
const senderID = "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg";
const seed = (n: number) => new Uint8Array(32).fill(n);
const did = (key: Uint8Array) => computeDIDKey(ed.getPublicKey(key));
const receiver = seed(81), sender = seed(82);
const self = { alias: "bob", address: "home.example/bob", did: did(receiver), stableID: "did:aw:3RbiWWrBobBobBobBobBobBobBob" };

const absent = () => new Response(JSON.stringify({ detail: "Address not found" }), { status: 404 });
/** The reader's registry still gives the address to this mail's sender. */
const held = () => new Response(JSON.stringify({ domain: "acme.com", name: "alice", did_aw: senderID, current_did_key: did(sender) }), { status: 200 });

async function receive(code: string, known: boolean, answer: () => Response) {
  const messageID = "22222222-2222-4222-8222-222222222222", conversationID = "33333333-3333-4333-8333-333333333333";
  const signed = canonicalJSON({
    body: "the text", conversation_id: conversationID, from: address, from_did: did(sender), from_stable_id: senderID, message_id: messageID,
    subject: "s", timestamp: "2026-12-24T00:00:00Z", to: self.address, to_did: self.did, to_stable_id: self.stableID, type: "mail",
  });
  const mail = {
    message_id: messageID, conversation_id: conversationID, from_agent_id: "a", from_alias: "alice", from_address: address,
    from_did: did(sender), from_stable_id: senderID, to_did: self.did, to_stable_id: self.stableID, to_address: self.address, subject: "s", body: "the text",
    priority: "normal", created_at: "2026-12-24T00:00:00Z", signing_key_id: did(sender), signed_payload: signed,
    signature: Buffer.from(ed.sign(Buffer.from(signed), sender)).toString("base64").replace(/=+$/, ""),
  };
  const client = new APIClient("https://aweb.example", {
    did: self.did, stableID: self.stableID, signingKey: receiver, teamID: team, authMode: "team", teamCertificateHeader: "synthetic-certificate",
  });
  const acknowledged: string[] = [];
  vi.spyOn(client, "get").mockResolvedValue({ messages: [mail] });
  vi.spyOn(client, "post").mockImplementation(async (path: string) => { acknowledged.push(path); return {} as never; });
  const asked: string[] = [];
  const registry = new RegistryResolver(
    vi.fn(async (input: RequestInfo | URL) => { 
      // The ID's home, for a sender confirmed before, is asked all the same; here it is silent too.
      if (String(input).startsWith("https://acme.registry.example/")) return new Response("unavailable", { status: 503 });
      asked.push(String(input));
      return answer();
    }) as typeof fetch,
    async () => { throw Object.assign(new Error(`queryTxt ${code}`), { code }); },
    undefined,
    { fallbackRegistryURL: "https://home.registry.example", identityAddress: self.address },
  );
  const pinStore = new PinStore();
  if (known) {
    pinStore.recordConfirmedIdentity(senderID, address, senderID, did(sender));
    pinStore.advanceReceivedIdentityCheckpoint("https://acme.registry.example", senderID, { seq: 1, entryHash: "a".repeat(64), currentDidKey: did(sender), stateHash: "", fetchedAt: 1 });
  }
  const presented: ChannelAwakening[] = [];
  await dispatchAgentEvent({
    client, self, pinStore, trust: new SenderTrustManager(client, registry, team, self.did, self.stableID),
    onAwakening: async (awakening) => { presented.push(awakening); },
  }, new Set(), { type: "mail_message", message_id: messageID });
  expect(presented).toHaveLength(1);
  // The channel shows a mail once: what it says here stays said.
  expect(acknowledged).toEqual([`/v1/messages/${messageID}/ack`]);
  return {
    status: presented[0].meta.trust_status, accountability: presented[0].meta.responsibility_status, text: presented[0].content.includes("the text"), asked: asked.length > 0,
  };
}

const failures = ["ETIMEOUT", "ESERVFAIL", "EAI_AGAIN", "ECONNREFUSED"].flatMap((code) => [[code, "no such address", absent], [code, "the address", held]] as const);

test.each(failures)("%s, and the reader's registry has %s: a first mail could not be checked now", async (code, _has, answer) => {
  expect(await receive(code, false, answer)).toEqual({ status: "verification_stale", text: true, asked: false });
});

test.each(failures)("%s, and the reader's registry has %s: a sender confirmed before stays so, and only their accountability is unknown", async (code, _has, answer) => {
  // The sender check says verified. What is shown is the accountability check,
  // which needs the same record (docs/receiving-events.md).
  expect(await receive(code, true, answer)).toEqual({ status: "unverified", accountability: "responsibility_unavailable", text: true, asked: false });
});

test("a domain without a record is the reader's registry's, and its answer counts", async () => {
  expect(await receive("ENOTFOUND", false, absent)).toEqual({ status: "identity_mismatch", text: false, asked: true });
  expect(await receive("ENOTFOUND", true, absent)).toEqual({ status: "verification_stale", text: true, asked: true });
});

test("a failed look-up names the domain once, and again after it had answered", async () => {
  const said = vi.spyOn(console, "error").mockImplementation(() => {});
  let fails = true, now = 0;
  const registry = new RegistryResolver(fetch, async (name) => {
    if (fails) throw Object.assign(new Error(`queryTxt ETIMEOUT ${name}`), { code: "ETIMEOUT" });
    return [];
  }, () => now, { fallbackRegistryURL: "https://home.registry.example", identityAddress: self.address });
  const look = (domain: string) => registry.discoverRegistry(domain).catch(() => {});
  await look("acme.com"); await look("acme.com"); await look("other.example");
  expect(said.mock.calls.map(([line]) => line)).toEqual(["acme.com", "other.example"].map((domain) =>
    `aweb: the registry of "${domain}" could not be looked up, so its senders cannot be checked now: "queryTxt ETIMEOUT _awid.${domain}"`));
  // One that failed is asked again only after a while.
  fails = false; now = 31_000; await look("acme.com");
  fails = true; now = 24 * 60 * 60 * 1000; await look("acme.com");
  expect(said).toHaveBeenCalledTimes(3);
  said.mockRestore();
});

test("what a sender calls its domain cannot write into the log", async () => {
  const said = vi.spyOn(console, "error").mockImplementation(() => {});
  const registry = new RegistryResolver(fetch, async (name) => {
    throw Object.assign(new Error(`queryTxt ESERVFAIL ${name}`), { code: "ESERVFAIL" });
  });
  await registry.verifyStableIdentity(`evil.example\u001b[2J\u009b2J\u2028\nforged: line${"x".repeat(5000)}/alice`, senderID, did(sender));
  expect(said).toHaveBeenCalledTimes(1);
  const line = String(said.mock.calls[0][0]);
  expect(line).toMatch(/^aweb: the registry of "evil\.example/);
  expect(line).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
  expect(line.length).toBeLessThan(1000);
  said.mockRestore();
});

test("the domains that were named are forgotten at a limit, the oldest first", async () => {
  const said = vi.spyOn(console, "error").mockImplementation(() => {});
  const registry = new RegistryResolver(fetch, async () => { throw Object.assign(new Error("queryTxt ETIMEOUT"), { code: "ETIMEOUT" }); });
  const look = (n: number) => registry.discoverRegistry(`d${n}.example`).catch(() => {});
  for (let n = 0; n < 257; n++) await look(n);
  await look(256);
  expect(said).toHaveBeenCalledTimes(257);
  await look(0);
  expect(said).toHaveBeenCalledTimes(258);
  said.mockRestore();
});
