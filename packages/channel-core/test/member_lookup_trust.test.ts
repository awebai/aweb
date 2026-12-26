import * as ed from "@noble/ed25519";
import { afterEach, expect, test, vi } from "vitest";
import { APIClient, computeDIDKey, PinStore, SenderTrustManager } from "../src/index.js";
import { verifySignedPayload } from "../src/identity/signing.js";

// A sender with no permanent ID and no member row, under a name of the reader's
// own team, is read as one member by that name, never through the roster. The
// answer can contradict them and never verify them.

afterEach(() => vi.unstubAllGlobals());
const team = "backend:acme.com";
const seed = (n: number) => new Uint8Array(32).fill(n);
const did = (key: Uint8Array) => computeDIDKey(ed.getPublicKey(key));

test.each([
  ["active", "verification_stale"],
  ["other-key", "identity_mismatch"],
  ["member-not-found", "identity_mismatch"],
  ["inactive", "identity_mismatch"],
  ["unknown", "verification_stale"],
  ["wrong-team", "verification_stale"],
])("lookup %s => %s", async (variant, expected) => {
  const receiver = seed(81), sender = seed(82);
  const payload = JSON.stringify({ body: "synthetic", from_did: did(sender), to_did: did(receiver) });
  const signature = Buffer.from(ed.sign(Buffer.from(payload), sender)).toString("base64").replace(/=+$/, "");
  const verified = await verifySignedPayload(payload, signature, did(sender), did(sender));
  const client = new APIClient("https://aweb.example", {
    did: did(receiver), stableID: "", signingKey: receiver, teamID: team,
    teamCertificateHeader: "synthetic-certificate",
  });
  const paths: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const path = new URL(url).pathname;
    paths.push(path);
    expect(path).toBe("/v1/agents/by-alias/alice");
    expect(new Headers(init.headers).get("Cache-Control")).toBe("no-cache");
    if (variant === "member-not-found") {
      return new Response(JSON.stringify({ detail: { code: "member_not_found" } }), { status: 404 });
    }
    return new Response(JSON.stringify({
      alias: "alice",
      did_key: did(variant === "other-key" ? seed(83) : sender),
      identity_scope: "local",
      team_id: variant === "wrong-team" ? "other:acme.com" : team,
      standing: variant === "inactive" || variant === "unknown" ? variant : "active",
    }), { status: 200 });
  }));
  const registry = { resolveIdentity: vi.fn(async () => { throw new Error("no registry fallback"); }) };
  const trust = new SenderTrustManager(client, registry as never, team, did(receiver));
  const result = await trust.normalizeTrust(new PinStore(), verified, "alice", did(sender), undefined, did(receiver));
  expect(result.status).toBe(expected);
  expect(paths).toEqual(["/v1/agents/by-alias/alice"]);
  expect(registry.resolveIdentity).not.toHaveBeenCalled();
});
