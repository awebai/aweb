import { readFileSync } from "node:fs";
import { afterEach, expect, test, vi } from "vitest";
import { APIClient, createRegistryResolver, PinStore, SenderTrustManager } from "../src/index.js";

// Which registry is asked about a sender, over the table Go runs too.

const read = (path: string) => JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
interface Case {
  name: string;
  reader: { address: string | null; team: string; registry: string | null; team_registry: string | null };
  dns: Record<string, { answer: "record" | "none" | "two-records" | "malformed" | "fails"; registry?: string | null }>;
  sender: { address: string | null; id_chain?: string | null; verified_at?: string[]; permanent_id?: false };
  asked: string | null;
}
const { vectors } = read("test-vectors/trust/registry-asked-v1.json") as { vectors: Case[] };
const ids = read("docs/vectors/id-certificates-v1.json");
const leaf = ids.verification_cases.find((row: { name: string }) => row.name === "human-leaf-is-itself");
const chainOf = (name: string) => ({
  v: 1, type: "aweb.id-chain",
  certificates: ids.verification_cases.find((row: { name: string }) => row.name === name).chain.map((certificate: string) => ids.certificates[certificate].signed),
});
const controller = ids.status_fixtures[leaf.status].namespace.epochs.at(-1).did_key;
const [HOME, TEAM] = ["https://home.registry.test", "https://team.registry.test"];
const { id: senderID, did_key: senderKey } = leaf.subject;

afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); vi.restoreAllMocks(); });

test.each(vectors)("$name", async ({ reader, dns, sender, asked }) => {
  vi.stubEnv("AWID_REGISTRY_URL", "");
  vi.spyOn(console, "error").mockImplementation(() => {});
  const registries = new Set<string>();
  const forbidden: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    registries.add(new URL(String(input)).origin);
    return Response.json({ detail: "not found" }, { status: 404 });
  }));
  const registry = createRegistryResolver({
    registryURL: reader.registry ?? "", address: reader.address ?? "", teamID: reader.team, teamRegistryURL: reader.team_registry ?? "", defaultRegistryURL: null,
  }, async (name) => {
    const domain = name.replace(/^_awid\./, "");
    const found = dns[domain];
    if (!found) {
      forbidden.push(domain);
      throw new Error(`${domain} must not be looked up`);
    }
    if (found.answer === "malformed") return [["awid=v2; nothing"]];
    if (found.answer === "two-records") return [HOME, TEAM].map((url) => [`awid=v1; controller=${controller}; registry=${url};`]);
    if (found.answer !== "record") {
      const code = found.answer === "fails" ? "ESERVFAIL" : "ENOTFOUND";
      throw Object.assign(new Error(`queryTxt ${code} ${name}`), { code });
    }
    return [[`awid=v1; controller=${controller};${found.registry ? ` registry=${found.registry};` : ""}`]];
  });
  const pinStore = new PinStore();
  // Written as a file gives them: the store itself takes a state of one registry alone.
  if (sender.verified_at?.length) {
    const heads = sender.verified_at.map((url) => `  "${url}":\n    "${senderID}": {Seq: 1, EntryHash: ${"a".repeat(64)}, CurrentDIDKey: "${senderKey}"}\n`);
    Object.assign(pinStore, PinStore.fromYAML(`pins: {}\naddresses: {}\nreceived_identity_heads:\n${heads.join("")}`));
  }
  const client = { get: vi.fn(async () => { throw new Error("no roster here"); }) } as unknown as APIClient;
  const trust = new SenderTrustManager(client, registry, reader.team, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
  const address = sender.address ?? "";
  const permanentID = sender.permanent_id === false ? undefined : senderID;
  await trust.resolveTrustMetadata("verified", address || "carol", permanentID, undefined, undefined, {
    pinStore, fromDID: senderKey, verificationAddress: address, senderAddress: address,
    senderMembership: { team_id: reader.team, state: "active", ...(permanentID ? { member_did_aw: senderID } : { member_did_aw: null, member_did_key: senderKey, member_alias: "carol" }) },
    senderIdChain: sender.id_chain ? chainOf(sender.id_chain) : null,
  });
  expect(forbidden).toEqual([]);
  expect([...registries]).toEqual(asked ? [asked] : []);
});
