import { expect, test } from "vitest";
import { PinStore } from "../src/identity/pinstore.js";
import { SenderTrustManager } from "../src/identity/trust.js";

// A name passes from one member to another. What is stored for the one who
// holds it now is not touched by mail of the one who held it before.
const team = "backend:acme.com";
const former = "did:key:z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs";
const holder = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const holderID = "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg";

test.each([
  ["at the team's name", `${team}/yara`, "yara"],
  ["at the bare name", "yara", "yara"],
  ["at the address", "acme.com/yara", "acme.com/yara"],
])("mail of a name's former holder, who has no permanent ID, leaves the key stored %s", async (_where, stored, label) => {
  const store = new PinStore();
  store.recordConfirmedIdentity(holderID, stored, holderID, holder);
  const before = store.toYAML();
  const trust = new SenderTrustManager({ hasTeamCertificateAuth: () => true } as never, {} as never, team, "");
  // The service still calls the former holder active, as for up to a minute after they are removed.
  const context = { pinStore: store, fromDID: former, projectedSenderDID: former, verificationAddress: label, senderTeamID: team,
    senderMembership: { team_id: team, state: "active" as const, member_did_aw: null, member_did_key: former, member_alias: "yara" } };
  const resolved = await trust.resolveTrustMetadata("verified", label, undefined, undefined, undefined, context);
  const result = await trust.normalizeResolvedTrust(store, "verified", label, former, undefined, undefined, undefined, undefined, undefined, label, resolved);
  expect(result).toEqual({ status: "verified", stored: false });
  expect(store.toYAML()).toBe(before);
});
