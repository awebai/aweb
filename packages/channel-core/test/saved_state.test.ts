import * as ed from "@noble/ed25519";
import { mkdtemp, readFile, rename, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, consumeAgentEvents, DeliveryStore, loadPinStore, PinStore, RegistryResolver, SenderTrustManager, type AgentEvent, type ChannelAwakening } from "../src/index.js";
import { PinStoreCASConflictError } from "../src/local_aw.js";
import { canonicalJSON } from "../src/identity/signing.js";

// A message is judged by what is saved at that moment, also by another process.

afterEach(() => vi.restoreAllMocks());
const home = JSON.parse(readFileSync(new URL("../../../test-vectors/trust/identity-home-v1.json", import.meta.url), "utf8")) as { stable_id: string; keys: Record<string, string>; key_seeds: Record<string, string>; logs: Record<string, any[]> };
const HOME = "https://home.registry.test", id = home.stable_id, address = "acme.example/ann";
const reader = new Uint8Array(32).fill(81);
const self = { alias: "bob", address: "home.example/bob", did: computeDIDKey(ed.getPublicKey(reader)), stableID: "did:aw:3RbiWWrBobBobBobBobBobBobBob" };

/** The store of a reader who accepted key with this log. */
function accepted(key: string, log: string): string {
  const store = new PinStore(), last = home.logs[log].at(-1);
  store.recordConfirmedIdentity(id, address, id, home.keys[key]);
  store.advanceReceivedIdentityCheckpoint(HOME, id, { seq: last.seq, entryHash: last.entry_hash, currentDidKey: home.keys[key], stateHash: "", fetchedAt: 1 });
  return store.toYAML();
}

function message(kind: "mail" | "chat", key: string, n: number) {
  const message_id = `22222222-2222-4222-8222-${String(n).padStart(12, "0")}`, conversation_id = "33333333-3333-4333-8333-333333333333", timestamp = "2026-12-24T00:00:00Z", did = home.keys[key];
  const signed_payload = canonicalJSON({ body: "text", conversation_id, from: address, from_did: did, from_stable_id: id, message_id, subject: kind === "mail" ? "s" : "", timestamp, to: self.address, to_did: self.did, to_stable_id: self.stableID, type: kind });
  return { message_id, conversation_id, from_agent_id: "a", from_agent: "ann", from_alias: "ann", from_address: address, from_did: did, from_stable_id: id, to_did: self.did, to_stable_id: self.stableID, to_address: self.address,
    subject: kind === "mail" ? "s" : "", body: "text", priority: "normal", created_at: timestamp, timestamp, sender_leaving: false, signing_key_id: did, signed_payload,
    signature: Buffer.from(ed.sign(Buffer.from(signed_payload), Uint8Array.from(Buffer.from(home.key_seeds[key], "hex")))).toString("base64").replace(/=+$/, "") };
}

/** A channel that started with K1, and what it says of messages after the file was changed. */
async function channel(silent: boolean) {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const path = join(await mkdtemp(join(tmpdir(), "saved-state-")), "known_agents.yaml");
  await writeFile(path, accepted("K1", "K1"));
  const pinStore = await loadPinStore(path), last = home.logs["K1,K2"].at(-1);
  const registry = new RegistryResolver((async (input: RequestInfo | URL) => {
    if (silent) return new Response("", { status: 503 });
    const { pathname } = new URL(String(input));
    return Response.json(pathname.includes("/addresses/") ? { did_aw: id, current_did_key: home.keys.K2 } : pathname.endsWith("/log") ? home.logs["K1,K2"]
      : { did_aw: id, current_did_key: home.keys.K2, log_head: last, id_tree: { enrolled: false } });
  }) as typeof fetch, async () => [[`awid=v1; controller=${home.keys.K1}; registry=${HOME};`]], undefined, { fallbackRegistryURL: "https://own.registry.test", identityAddress: self.address, defaultRegistryURL: null });
  const client = new APIClient("https://aweb.example", { did: self.did, stableID: self.stableID, signingKey: reader, teamID: "crew:home.example", authMode: "team", teamCertificateHeader: "x" });
  const trust = new SenderTrustManager(client, registry, "crew:other.example", self.did, self.stableID);
  // Who answers for the sender is not what is asked here.
  vi.spyOn(trust, "verifyResponsibility").mockResolvedValue({ outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason: "legacy_no_chain" } as never);
  let n = 0;
  /** With meanwhile, the message is set aside as the wake does, and it is changed while the message waits. */
  const say = async (kind: "mail" | "chat", key: string, meanwhile?: () => Promise<void>) => {
    const row = message(kind, key, n++), shown: string[] = [];
    vi.spyOn(client, "get").mockResolvedValue({ messages: [row] } as never);
    vi.spyOn(client, "post").mockResolvedValue({} as never);
    async function* events(): AsyncGenerator<AgentEvent> { yield (kind === "mail" ? { type: "mail_message", message_id: row.message_id } : { type: "chat_message", message_id: row.message_id, session_id: row.conversation_id }) as AgentEvent;
      if (!meanwhile) return;
      await vi.waitFor(async () => expect(await readFile(`${path}.delivered`, "utf8")).toContain("held:"));
      await meanwhile();
      for (let i = 0; i < 100 && shown.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 5));
    }
    await consumeAgentEvents({ client, trust, self, pinStore, pinStorePath: path,
      // As aw: what is written goes on from what is saved, or is refused.
      pinStoreWriter: { compareAndSet: async (file: string, expected: string, desired: string) => {
        if ((await loadPinStore(file)).toYAML() !== PinStore.fromYAML(expected).toYAML()) throw new PinStoreCASConflictError("changed");
        await save(desired);
      } },
      ...(meanwhile ? { setAside: { command: (words) => `aweb ${words}`, everyMs: 5, now: () => Date.now() * 100 }, deliveryStore: await DeliveryStore.load(`${path}.delivered`) } : {}),
      onAwakening: ({ kind, meta }: ChannelAwakening) => { if (kind !== "channel") shown.push(meta.trust_status); } } as never, new Set(), events());
    return shown[0];
  };
  const save = async (text: string) => { await writeFile(`${path}.new`, text); await rename(`${path}.new`, path); };
  return { say, save, path, pinStore };
}

describe.each(["mail", "chat"] as const)("when another process saved a sender's new key, a %s", (kind) => {
  test.each([[true, "verification_stale"], [false, "identity_mismatch"]])("under the replaced one is never taken for good, and one under the new is (home silent: %s)", async (silent, replaced) => {
    const { say, save } = await channel(silent);
    if (silent) expect(await say(kind, "K1")).toBe("verified"); // As it was saved then.
    await save(accepted("K2", "K1,K2"));
    expect(await say(kind, "K1")).toBe(replaced);
    expect(await say(kind, "K2")).toBe("verified");
  });
});

test("an entry that a person removed vouches for nobody", async () => {
  const { say, save, path } = await channel(true);
  expect(await say("mail", "K1")).toBe("verified");
  await save(new PinStore().toYAML());
  expect(await say("mail", "K1")).toBe("verification_stale");
  expect(await readFile(path, "utf8")).toBe(new PinStore().toYAML());
});

test.each([["is empty", ""], ["is broken", "pins:\n  did:aw:x: [\n"]])("a store that %s is not one without entries: the message waits, and nothing is written", async (_, text) => {
  const { say, save, path } = await channel(true);
  await save(text);
  expect(await say("mail", "K1")).toBe("verification_stale");
  expect(await readFile(path, "utf8")).toBe(text);
  await save(accepted("K1", "K1"));
  expect(await say("mail", "K1")).toBe("verified");
});

describe.each(["mail", "chat"] as const)("a %s that was set aside is judged by the store of the moment in which it is tried again", (kind) => {
  test("one under the key that another process saved meanwhile comes out", async () => {
    const { say, save } = await channel(true);
    expect(await say(kind, "K2", () => save(accepted("K2", "K1,K2")))).toBe("verified");
  });

  test("one under the key that was replaced meanwhile stays", async () => {
    const { say, save } = await channel(true);
    await save(new PinStore().toYAML());
    expect(await say(kind, "K1", () => save(accepted("K2", "K1,K2")))).toBeUndefined();
  });
});
