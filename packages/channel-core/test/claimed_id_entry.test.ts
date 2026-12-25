import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { PinStore } from "../src/identity/pinstore.js";
import { SenderTrustManager } from "../src/identity/trust.js";
import { answeringRegistry, registryOf, silentHome } from "./support/registry_answer.js";

// What a stored entry at the signed address vouches for when a message claims a
// permanent ID: one file of cases for Go and channel-core.
interface Entry { under: string; stable_id: string | null; did_key: string }
const file = JSON.parse(readFileSync(new URL("../../../test-vectors/trust/claimed-id-entry-v1.json", import.meta.url), "utf8")) as {
  schema: string; address: string; from_did: string;
  vectors: Array<{ name: string; entry: Entry | null; claimed_id: string; registry: "confirms" | "absent" | "unavailable"; expected_status: string; /** Absent when the entry is the same after. */ expected_entry?: Entry | null }>;
};

test.each(file.vectors.map((vector) => [vector.name, vector] as const))("%s", async (_name, vector) => {
  expect(file.schema).toBe("aweb.trust.claimed-id-entry.v1");
  const store = new PinStore();
  if (vector.entry) store.recordVerifiedIdentity(vector.entry.under, file.address, vector.entry.stable_id ?? undefined, vector.entry.did_key);
  // An entry that names an ID stands beside the state accepted at the ID's home.
  if (vector.entry?.stable_id) {
    store.advanceReceivedIdentityCheckpoint(answeringRegistry, vector.entry.stable_id, { seq: 1, entryHash: "a".repeat(64), currentDidKey: vector.entry.did_key, stateHash: "", fetchedAt: 1 });
  }
  const registry = {
    verifyStableIdentity: registryOf(vector.registry === "confirms" ? { [vector.claimed_id]: file.from_did } : {}),
    verifyAtHome: silentHome,
    resolveIdentity: async () => {
      if (vector.registry === "absent") throw Object.assign(new Error("no such address"), { statusCode: 404 });
      if (vector.registry === "unavailable") throw new Error("registry unavailable");
      return { did: file.from_did, stableID: vector.claimed_id, address: file.address, custody: "self", identityScope: "global" };
    },
  };
  const trust = new SenderTrustManager({} as never, registry as never, "ops:other.test", "");
  const { status } = await trust.normalizeTrust(store, "verified", file.address, file.from_did, vector.claimed_id, undefined);
  expect(status).toBe(vector.expected_status);
  const under = store.addresses.get(file.address);
  const pin = under === undefined ? undefined : store.pins.get(under);
  // An entry of a key alone is kept under that key, and names it nowhere else.
  expect(under === undefined ? null : { under, stable_id: pin?.stable_id || null, did_key: pin?.did_key || under })
    .toEqual(vector.expected_entry === undefined ? vector.entry : vector.expected_entry);
});
