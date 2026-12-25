import { readFileSync } from "node:fs";
import { expect, test, vi } from "vitest";
import { channelInstructions } from "../src/channel_instructions.js";
import { dispatchAgentEvent, type ChannelAwakening } from "../src/channel.js";
import { APIError } from "../src/api/client.js";
import { PinStore } from "../src/identity/pinstore.js";
import { type SenderMembership, SenderTrustManager } from "../src/identity/trust.js";
import { registryOf } from "./support/registry_answer.js";

// How a sender without a did:aw is shown, and when they are verified
// (docs/identity-messaging-contract.md): one file of cases for Go and channel-core.
interface Vector {
  name: string; from_did: string; from_stable_id: string | null; row_alias: string; row_address: string | null;
  signed_from: string | null; signed_team: string | null; sender_membership: SenderMembership;
  roster?: { answer: "member" | "absent" | "unreadable" | "unsupported"; did_key?: string };
  stored?: { address: string; stable_id: string | null; did_key: string };
  expected: { status: string; name: string; team: string | null; from_address: string | null };
}
const file = JSON.parse(readFileSync(new URL("../../../test-vectors/trust/sender-label-v1.json", import.meta.url), "utf8")) as
  { schema: string; selected_team: string; vectors: Vector[] };

test("the shared cases are the ones this reader knows", () => {
  expect(file.schema).toBe("aweb.trust.sender-label.v1");
  expect(file.vectors.length).toBeGreaterThan(0);
});

test.each(file.vectors.map((vector) => [vector.name, vector] as const))("%s", async (_name, vector) => {
  const looked: string[] = [];
  const permanent = !!vector.from_stable_id?.startsWith("did:aw:");
  const roster = permanent
    // The control: the member's own row, which the registry's log confirms.
    ? { answer: "member" as const, did_key: vector.from_did } : vector.roster;
  const client = {
    get: async () => { throw new Error("the roster list is read"); },
    hasTeamCertificateAuth: () => true,
    memberByAlias: async (alias: string) => {
      looked.push(alias);
      if (roster?.answer === "absent") throw new APIError(404, JSON.stringify({ detail: { code: "member_not_found" } }));
      if (roster?.answer === "unsupported") throw new APIError(404, JSON.stringify({ detail: "Not Found" }));
      if (roster?.answer !== "member") throw new APIError(500, "unavailable");
      return { team_id: file.selected_team, standing: "active", alias, did_key: roster.did_key,
        ...(permanent ? { did_aw: vector.from_stable_id, identity_scope: "global" } : { identity_scope: "local" }) };
    },
  };
  const registry = { verifyStableIdentity: registryOf(vector.from_stable_id ? { [vector.from_stable_id]: vector.from_did } : {}),
    // Whose the address is, its domain's registry says.
    resolveIdentity: async (address: string) => ({ did: "", stableID: vector.from_stable_id, address, controllerDid: "", custody: "self", identityScope: "global" }) };
  const trust = new SenderTrustManager(client as never, registry as never, file.selected_team, "");
  const store = new PinStore();
  if (vector.stored) store.recordConfirmedIdentity(vector.stored.stable_id ?? vector.stored.did_key, vector.stored.address, vector.stored.stable_id ?? undefined, vector.stored.did_key);
  const before = store.toYAML();
  // As the message comes to its checks: read, its signature verified, and opened.
  const row = {
    message_id: "22222222-2222-4222-8222-222222222222", from_agent_id: "a", from_alias: vector.row_alias, subject: "s", body: "text", priority: "normal",
    created_at: "2026-12-24T00:00:00Z", from_did: vector.from_did, from_stable_id: vector.from_stable_id ?? undefined,
    from_address: vector.row_address ?? undefined, sender_membership: vector.sender_membership,
  };
  const presented: ChannelAwakening[] = [];
  const seen: Array<{ status: string; address: string }> = [];
  const original = trust.normalizeResolvedTrust.bind(trust);
  vi.spyOn(trust, "resolveTrustMetadata").mockImplementation(async (_status, address, stable, toDID, toStable, context) =>
    SenderTrustManager.prototype.resolveTrustMetadata.call(trust, "verified", address, stable, toDID, toStable,
      { ...context!, signedName: vector.signed_from ?? "", senderTeamID: vector.signed_team ?? "", projectedSenderDID: vector.from_did,
        verificationAddress: vector.signed_from ?? "" }));
  vi.spyOn(trust, "normalizeResolvedTrust").mockImplementation(async (pins, _status, ...rest) => original(pins, "verified", ...rest));
  vi.spyOn(trust, "verifyResponsibility").mockImplementation(async (msg, authenticated) => {
    seen.push({ status: String(authenticated), address: msg.from_address ?? "" });
    return { outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason: "legacy_no_chain" };
  });
  await dispatchAgentEvent({
    client: { get: async () => ({ messages: [row] }), post: async () => ({}) } as never,
    self: { alias: "bob", address: "", did: "did:key:bob", stableID: "" }, teamID: file.selected_team,
    pinStore: store, pinStoreWriter: { compareAndSet: async () => {} }, trust, onAwakening: async (awakening: ChannelAwakening) => { presented.push(awakening); },
  } as never, new Set(), { type: "mail_message", message_id: row.message_id } as never);

  const { status, name, team, from_address } = vector.expected;
  expect(presented).toHaveLength(1);
  expect(presented[0].meta.trust_status).toBe(status);
  // A bare name is an active member of the reader's team, and nobody else.
  const shown = vector.sender_membership.state !== "active" ? `${name} (team not known)` : team === file.selected_team ? name : `${team}/${name}`;
  expect(presented[0].meta.from).toBe(from_address ?? shown);
  if (status !== "identity_mismatch") expect(presented[0].meta.sender_team_id).toBe(team ?? undefined);
  expect(seen).toEqual([{ status: String(status === "verified"), address: from_address ?? "" }]);
  if (permanent) return;
  expect(looked).toEqual(vector.roster ? [vector.row_alias] : []);
  expect(store.toYAML()).toBe(before);
});

// A bare name says nothing of the team, so an answer by name could reach a
// member of the reader's own team in the place of the sender.
test("the channel teaches an answer to a chat by its session, not by the sender's name", () => {
  const text = channelInstructions({ command: "aweb", label: "the aweb CLI" });
  expect(text).toContain("aweb chat send --session-id <session_id> --body-file <file>");
  expect(text).not.toContain("<from>");
});
