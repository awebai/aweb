import { readFileSync } from "node:fs";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, dispatchAgentEvent, PinStore, RegistryResolver, SenderTrustManager, type ChannelAwakening } from "../src/index.js";
import { IdStatusClient } from "../src/identity/id_status.js";
import { verifyIdChain, type IdChain } from "../src/identity/id_verification.js";
import { canonicalJSON, signMessage } from "../src/identity/signing.js";
import type { SenderMembership } from "../src/identity/trust.js";

// The registry reads of a mail's sender begin at the mail's event, beside the
// inbox read. They are the checks' own requests, begun sooner: these tests pin
// that nothing else changed (one fresh key read for one check, the same 60 s
// for the status, no cache written before a check takes the answer).
afterEach(() => vi.restoreAllMocks());

const log = JSON.parse(readFileSync(new URL("../../../docs/vectors/identity-log-v1.json", import.meta.url), "utf8"));
const { did_aw: stableID, initial_did_key: initialKey } = log.mapping;
const register = log.entries.find((e: { name: string }) => e.name === "register_did");
const head = { ...register.entry_payload, entry_hash: register.entry_hash, signature: register.signature_b64 };
const team = "support:acme.com";
const membership: SenderMembership = { team_id: team, member_did_aw: stableID, state: "active" };

function setup() {
  let now = Date.parse("2026-12-24T00:00:00Z"), code = 200;
  const requests: Array<{ url: string; cache: string | null }> = [];
  const registry = new RegistryResolver(vi.fn(async (input, init) => {
    requests.push({ url: String(input), cache: new Headers(init?.headers).get("cache-control") });
    if (code !== 200) return new Response("unavailable", { status: code });
    return Response.json({ did_aw: stableID, current_did_key: initialKey, log_head: head, id_tree: { enrolled: false } });
  }) as typeof fetch, vi.fn(async hostname => [[`awid=v1; controller=${initialKey}; registry=https://${hostname.includes("other.com") ? "other" : "team"}.registry.test;`]]),
  () => now, { identityAddress: "unrelated.com/resident" });
  const client = { get: vi.fn(() => { throw new Error("must not read agent listings"); }) } as unknown as APIClient;
  const store = new PinStore();
  const trust = new SenderTrustManager(client, registry, team, initialKey);
  async function receive(early?: ReturnType<SenderTrustManager["startEarlySenderReads"]>) {
    const prepared = await trust.resolveTrustMetadata("verified", "human-display-name", stableID, initialKey, undefined, {
      pinStore: store, fromDID: initialKey, verificationAddress: "", senderAddress: "", senderMembership: membership, earlyKeyRead: early });
    return trust.normalizeResolvedTrust(store, "verified", "human-display-name", initialKey, stableID, initialKey, undefined, undefined, undefined, "", prepared);
  }
  return { registry, trust, receive, requests, advance: (ms: number) => { now += ms; }, setCode: (value: number) => { code = value; } };
}
const settled = () => new Promise(resolve => setTimeout(resolve, 0));
const keyURL = `https://team.registry.test/v1/did/${stableID}/key`;

describe("the sender's key read begins at the mail's event", () => {
  test("it is the check's one fresh read", async () => {
    const env = setup();
    const early = env.trust.startEarlySenderReads(stableID, "");
    await settled();
    // The request is out before any check runs: the same one, with no cache.
    expect(env.requests).toEqual([{ url: keyURL, cache: "no-cache" }]);
    expect((await env.receive(early)).status).toBe("verified");
    expect(env.requests).toHaveLength(1);
  });

  test("with none, the check makes its own read", async () => {
    const env = setup();
    expect((await env.receive()).status).toBe("verified");
    expect(env.requests).toEqual([{ url: keyURL, cache: "no-cache" }]);
  });

  test("one check takes it: the next check reads again", async () => {
    const env = setup();
    const early = env.trust.startEarlySenderReads(stableID, "");
    expect((await env.receive(early)).status).toBe("verified");
    expect((await env.receive(early)).status).toBe("verified");
    expect(env.requests).toEqual([{ url: keyURL, cache: "no-cache" }, { url: keyURL, cache: "no-cache" }]);
  });

  test("one that began more than 5 s before is dropped", async () => {
    const env = setup();
    const early = env.trust.startEarlySenderReads(stableID, "");
    env.advance(5_001);
    expect((await env.receive(early)).status).toBe("verified");
    expect(env.requests).toHaveLength(2);
  });

  test("one from 5 s before is still the check's read; one from the future is not", async () => {
    const env = setup();
    const early = env.trust.startEarlySenderReads(stableID, "");
    env.advance(5_000);
    expect((await env.receive(early)).status).toBe("verified");
    expect(env.requests).toHaveLength(1);
    const later = env.trust.startEarlySenderReads(stableID, "");
    env.advance(-1);
    expect((await env.receive(later)).status).toBe("verified");
    expect(env.requests).toHaveLength(3);
  });

  test("one for another sender or another team is not this check's read", async () => {
    const env = setup();
    const other = env.registry.startReceivedKeyRead(team, "did:aw:other");
    await settled();
    expect((await env.receive(other)).status).toBe("verified");
    const elsewhere = env.registry.startReceivedKeyRead("support:other.com", stableID);
    await settled();
    expect((await env.receive(elsewhere)).status).toBe("verified");
    expect(env.requests.map(request => request.url)).toEqual([
      "https://team.registry.test/v1/did/did:aw:other/key", keyURL,
      `https://other.registry.test/v1/did/${stableID}/key`, keyURL,
    ]);
  });

  test("its failure is the check's failed read, with no second request", async () => {
    const env = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    env.setCode(503);
    const early = env.trust.startEarlySenderReads(stableID, "");
    await settled();
    env.setCode(200);
    expect((await env.receive(early)).status).toBe("verification_stale");
    expect(env.requests).toHaveLength(1);
  });

  test("a failed read that no check takes ends quietly", async () => {
    const env = setup();
    env.setCode(503);
    env.trust.startEarlySenderReads(stableID, "");
    await settled();
    expect(env.requests).toHaveLength(1);
  });

  test("its answer reaches no cache before the check, and keeps its true age", async () => {
    const env = setup();
    const early = env.trust.startEarlySenderReads(stableID, "");
    await settled();
    // The registry answered, and no check ran: there is no key snapshot yet.
    expect(await env.registry.receivedIdEnrollment(team, stableID, initialKey)).toEqual({ state: "unknown", domain: null });
    env.advance(4_000);
    expect((await env.receive(early)).status).toBe("verified");
    expect((await env.registry.receivedIdEnrollment(team, stableID, initialKey)).state).toBe("not_enrolled");
    // 60 s from the answer, not from the check that took it 4 s later.
    env.advance(56_000);
    expect((await env.registry.receivedIdEnrollment(team, stableID, initialKey)).state).toBe("not_enrolled");
    env.advance(1);
    expect((await env.registry.receivedIdEnrollment(team, stableID, initialKey)).state).toBe("unknown");
    expect(env.requests).toHaveLength(1);
  });

  test("a sender with an address, or with no did:aw, starts no read", async () => {
    const env = setup();
    expect(env.trust.startEarlySenderReads(stableID, "acme.com/alice")).toBeUndefined();
    expect(env.trust.startEarlySenderReads(initialKey, "")).toBeUndefined();
    expect(env.trust.startEarlySenderReads("", "")).toBeUndefined();
    expect(env.requests).toEqual([]);
  });
});

describe("the sender's status is read again at the mail's event when it is past its 60 s", () => {
  const v = JSON.parse(readFileSync(new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url), "utf8"));
  const c = v.verification_cases.find((row: { name: string }) => row.name === "delegated-child-authorized");
  const chain: IdChain = { v: 1, type: "aweb.id-chain", certificates: c.chain.map((name: string) => v.certificates[name].signed) };
  const parentKey = c.namespace_authority.controller_key;
  function status() {
    let now = 100_000, ok = true;
    const bodies: string[] = [];
    const pending: Array<() => void> = [];
    let held = false;
    const client = new IdStatusClient(async (_url, init) => {
      bodies.push(init!.body as string);
      if (held) await new Promise<void>(resolve => pending.push(resolve));
      return ok ? new Response(JSON.stringify(v.status_fixtures[c.status])) : new Response("unavailable", { status: 503 });
    }, async name => name === "_awid.aweb.ai" ? [[`awid=v1;controller=${parentKey};registry=https://registry.example.test`]] : [], () => now);
    return { client, bodies, advance: (ms: number) => { now += ms; }, hold: () => { held = true; },
      release: () => { held = false; pending.splice(0).forEach(resolve => resolve()); }, fail: (value: boolean) => { ok = !value; } };
  }

  test("nothing is read for a sender with no earlier message, or while the status is within 60 s", async () => {
    const env = status();
    env.client.refreshIfStale(c.subject.id);
    expect(env.bodies).toHaveLength(0);
    expect(verifyIdChain(chain, c.subject, await env.client.evidence(chain, c.subject))).toEqual(c.expected);
    env.advance(60_000);
    env.client.refreshIfStale(c.subject.id);
    env.client.refreshIfStale("did:aw:another");
    await settled();
    expect(env.bodies).toHaveLength(1);
  });

  test("past 60 s it is the same request, and the message's check finds its answer", async () => {
    const env = status();
    await env.client.evidence(chain, c.subject);
    env.advance(60_001);
    env.client.refreshIfStale(c.subject.id);
    env.client.refreshIfStale(c.subject.id);
    await settled();
    expect(env.bodies).toHaveLength(2);
    expect(env.bodies[1]).toBe(env.bodies[0]);
    env.advance(300);
    const evidence = await env.client.evidence(chain, c.subject);
    expect(evidence?.age_seconds).toBe(0.3);
    expect(verifyIdChain(chain, c.subject, evidence)).toEqual(c.expected);
    expect(env.bodies).toHaveLength(2);
  });

  test("the message's check joins a read that is not done", async () => {
    const env = status();
    await env.client.evidence(chain, c.subject);
    env.advance(60_001);
    env.hold();
    env.client.refreshIfStale(c.subject.id);
    const evidence = env.client.evidence(chain, c.subject);
    await settled();
    expect(env.bodies).toHaveLength(2);
    env.release();
    expect(verifyIdChain(chain, c.subject, await evidence)).toEqual(c.expected);
    expect(env.bodies).toHaveLength(2);
  });

  test("when it fails, the message's check reads for itself", async () => {
    const env = status();
    await env.client.evidence(chain, c.subject);
    env.advance(60_001);
    env.fail(true);
    env.client.refreshIfStale(c.subject.id);
    await settled();
    env.fail(false);
    expect(verifyIdChain(chain, c.subject, await env.client.evidence(chain, c.subject))).toEqual(c.expected);
    expect(env.bodies).toHaveLength(3);
  });
});

describe("the channel begins the reads beside the inbox read", () => {
  const v = JSON.parse(readFileSync(new URL("../../../docs/vectors/id-certificates-v1.json", import.meta.url), "utf8"));
  const sender = v.keys.global_agent;
  const senderID = "did:aw:sender";
  const messageID = "00000000-0000-4000-8000-000000000001";
  const conversationID = "00000000-0000-4000-8000-000000000002";
  async function mail(id: string) {
    const envelope = {
      from: "sender", from_did: sender.did_key, from_stable_id: senderID, to: "receiver", to_did: v.keys.bob.did_key,
      type: "mail", subject: "hello", body: "body", timestamp: "2026-10-30T00:00:00Z", message_id: id, conversation_id: conversationID,
    };
    return {
      ...envelope, from_agent_id: "sender", from_alias: "sender", signature: await signMessage(Buffer.from(sender.seed_hex, "hex"), envelope),
      signed_payload: canonicalJSON(envelope), signing_key_id: sender.did_key, priority: "normal", created_at: envelope.timestamp,
    };
  }
  async function setup(ids: string[] = [messageID]) {
    const messages = await Promise.all(ids.map(mail));
    const order: string[] = [];
    const handle = { early: true };
    const given: Array<{ id: string; early: unknown }> = [];
    const start = vi.fn((_stableID: string, _address: string) => { order.push("start"); return handle; });
    let current = 0;
    const options = {
      client: { get: async () => { order.push("inbox"); await settled(); order.push("inbox done"); return { messages: structuredClone(messages) }; }, post: async () => undefined } as never,
      pinStore: new PinStore(),
      self: { alias: "receiver", address: "", did: v.keys.bob.did_key, stableID: "did:aw:receiver" },
      trust: {
        startEarlySenderReads: start,
        resolveTrustMetadata: async (...args: unknown[]) => { given.push({ id: ids[current++], early: (args[5] as { earlyKeyRead?: unknown }).earlyKeyRead }); return undefined; },
        normalizeResolvedTrust: async (_store: unknown, status: string) => ({ status, stored: false }),
        verifyResponsibility: async () => ({ outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason: "evidence_unavailable" }),
      } as never,
      onAwakening: (_event: ChannelAwakening) => {},
    };
    return { options, order, handle, given, start };
  }
  const event = { type: "mail_message", message_id: messageID, conversation_id: conversationID, from_alias: "sender", from_stable_id: senderID, from_address: "sender" } as never;

  test("they begin before the inbox read is done, and the mail's check gets the key read", async () => {
    const env = await setup();
    await dispatchAgentEvent(env.options, new Set(), event);
    expect(env.order).toEqual(["start", "inbox", "inbox done"]);
    expect(env.start).toHaveBeenCalledWith(senderID, "sender");
    expect(env.given).toEqual([{ id: messageID, early: env.handle }]);
  });

  test("another message of the same inbox read does not get it", async () => {
    const other = "00000000-0000-4000-8000-000000000009";
    const env = await setup([other, messageID]);
    await dispatchAgentEvent(env.options, new Set(), event);
    expect(env.given).toEqual([{ id: other, early: undefined }, { id: messageID, early: env.handle }]);
  });

  test.each([
    ["an event that names no sender", { from_stable_id: undefined }],
    ["an event with no message", { message_id: undefined }],
    ["the seat's own mail", { from_stable_id: "did:aw:receiver" }],
  ])("%s begins none", async (_name, change) => {
    const env = await setup();
    await dispatchAgentEvent(env.options, new Set(), { ...(event as object), ...change } as never);
    expect(env.start).not.toHaveBeenCalled();
  });

  test("a mail that was delivered before begins none", async () => {
    const env = await setup();
    await dispatchAgentEvent(env.options, new Set([`mail:${conversationID}:${messageID}`]), event);
    expect(env.start).not.toHaveBeenCalled();
  });

  test("a start that throws does not stop the mail", async () => {
    const env = await setup();
    env.start.mockImplementation(() => { throw new Error("no"); });
    await dispatchAgentEvent(env.options, new Set(), event);
    expect(env.given).toEqual([{ id: messageID, early: undefined }]);
  });
});
