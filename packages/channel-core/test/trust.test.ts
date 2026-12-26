import { afterEach, describe, expect, test, vi } from "vitest";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import yaml from "js-yaml";
import {
  APIClient,
  computeDIDKey,
  PinStore,
  SenderTrustManager,
  canonicalReplacementJSON,
  canonicalRotationJSON,
  type ReplacementAnnouncement,
  type RotationAnnouncement,
} from "../src/index.js";
import { olderServerWithoutMemberLookup } from "./support/older_server.js";
import { answeringRegistry, registryOf, silentHome } from "./support/registry_answer.js";

// Delegate to the real verifier while observing whether malformed input reaches it.
const verifyCalls = vi.hoisted(() => vi.fn());
vi.mock("@noble/ed25519", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@noble/ed25519")>();
  return {
    ...actual,
    verify: (...args: Parameters<typeof actual.verify>) => {
      verifyCalls();
      return actual.verify(...args);
    },
  };
});

ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

afterEach(() => vi.unstubAllGlobals());

function seed(byte: number): Uint8Array {
  return new Uint8Array(32).fill(byte);
}

async function didFromSeed(byte: number): Promise<{ seed: Uint8Array; did: string }> {
  const priv = seed(byte);
  const pub = await ed.getPublicKeyAsync(priv);
  return { seed: priv, did: computeDIDKey(pub) };
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64").replace(/=+$/, "");
}

function localRoster(agent: Record<string, unknown>, alias: string = "alice") {
  return {
    team_id: "backend:acme.com",
    agents: [{ alias, ...agent }],
  };
}

function authenticatedTeamClient(methods: Record<string, unknown>) {
  return {
    hasTeamCertificateAuth: (teamID: string) => teamID === "backend:acme.com",
    ...methods,
  } as never;
}

describe("SenderTrustManager", () => {
  test.each(["verified", "verified_legacy", "verified_custodial"] as const)(
    "marks %s recipient binding mismatches as identity_mismatch without roster recovery",
    async (status) => {
      const { did } = await didFromSeed(1);
      const get = vi.fn();
      const getFresh = vi.fn();
      const trust = new SenderTrustManager(
        authenticatedTeamClient({ get, getFresh }),
        { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
        "backend:acme.com",
        "did:key:zrecipient",
      );

      const result = await trust.normalizeTrust(new PinStore(), status, "alice", did, undefined, "did:key:zwrong");
      expect(result.status).toBe("identity_mismatch");
      expect(get).not.toHaveBeenCalled();
      expect(getFresh).not.toHaveBeenCalled();
    },
  );

  test("binds recipients to the did:key a key rotation gave this identity", async () => {
    const { did } = await didFromSeed(2);
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: registryOf({ "did:aw:custodial": did }),
        resolveIdentity: async () => ({
          did,
          stableID: "did:aw:custodial",
          address: "acme.com/alice",
          controllerDid: "did:key:zcontroller",
          custody: "custodial",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "did:key:zretired",
    );
    trust.renewSelfDID("did:key:zrotated");

    const toRotated = await trust.normalizeTrust(new PinStore(), "verified", "acme.com/alice", did, "did:aw:custodial", "did:key:zrotated", undefined);
    expect(toRotated.status).toBe("verified_custodial");
    const toRetired = await trust.normalizeTrust(new PinStore(), "verified", "acme.com/alice", did, "did:aw:custodial", "did:key:zretired", undefined);
    expect(toRetired.status).toBe("identity_mismatch");
  });

  test("returns verified_custodial for custodial senders", async () => {
    const { did } = await didFromSeed(2);
    const store = new PinStore();
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: registryOf({ "did:aw:custodial": did }),
        resolveIdentity: async () => ({
          did,
          stableID: "did:aw:custodial",
          address: "acme.com/alice",
          controllerDid: "did:key:zcontroller",
          custody: "custodial",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(store, "verified", "acme.com/alice", did, "did:aw:custodial", undefined);
    expect(result.status).toBe("verified_custodial");
    expect(store.addresses.get("acme.com/alice")).toBe("did:aw:custodial");
  });

  test("does not consult the roster after signature verification fails", async () => {
    const { did } = await didFromSeed(48);
    const get = vi.fn();
    const getFresh = vi.fn();
    const trust = new SenderTrustManager(
      { get, getFresh } as never,
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
    );
    const result = await trust.normalizeTrust(new PinStore(), "failed", "alice", did, undefined, undefined);
    expect(result.status).toBe("failed");
    expect(get).not.toHaveBeenCalled();
    expect(getFresh).not.toHaveBeenCalled();
  });

  test("does not use an unauthenticated roster client as local proof", async () => {
    const self = await didFromSeed(49);
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const client = new APIClient("https://aweb.example", {
      did: self.did,
      stableID: "",
      signingKey: self.seed,
      teamID: "backend:acme.com",
      teamCertificateHeader: "",
    });
    const trust = new SenderTrustManager(
      client,
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
    );
    const result = await trust.normalizeTrust(new PinStore(), "verified", "alice", self.did, undefined, undefined);
    expect(result.status).toBe("verification_stale");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // Every accepted message from an already-pinned global sender used to refresh
  // last_seen and so report stored=true, forcing a pin-store commit per message.
  // With several resident processes sharing one known_agents.yaml that made CAS
  // conflicts the steady state and each conflict deferred a wake (aweb-abdk).
  // The sender must be GLOBAL: a local-scope sender is not pinned at all, so the
  // same test built from one would pass without exercising this path.
  test.each(["verified", "verified_legacy"] as const)(
    "a %s message signed in a pinned sender's name by another key is an identity mismatch",
    async (status) => {
      // verified_legacy names a signed envelope without a conversation claim;
      // it runs the same sender checks, and keeps its name only when they pass.
      const owner = await didFromSeed(72);
      const impostor = await didFromSeed(73);
      const store = new PinStore();
      const trust = new SenderTrustManager(
        authenticatedTeamClient({
          get: async () => localRoster(
            { did_key: owner.did, did_aw: "did:aw:grace", identity_scope: "global" },
            "grace",
          ),
        }),
        { verifyStableIdentity: registryOf({ "did:aw:grace": owner.did }) } as never,
        "backend:acme.com",
        "",
      );

      const genuine = await trust.normalizeTrust(store, status, "grace", owner.did, "did:aw:grace", undefined);
      expect(genuine.status).toBe(status);

      const forged = await trust.normalizeTrust(store, status, "grace", impostor.did, "did:aw:grace", undefined);
      expect(forged.status).toBe("identity_mismatch");
    },
  );

  test("an already-pinned global sender stops forcing a commit on every message", async () => {
    const globalIdentity = await didFromSeed(71);
    const store = new PinStore();
    const trust = new SenderTrustManager(
      authenticatedTeamClient({
        get: async () => localRoster(
          { did_key: globalIdentity.did, did_aw: "did:aw:grace", identity_scope: "global" },
          "grace",
        ),
      }),
      { verifyStableIdentity: registryOf({ "did:aw:grace": globalIdentity.did }) } as never,
      "backend:acme.com",
      "",
    );

    const first = await trust.normalizeTrust(store, "verified", "grace", globalIdentity.did, "did:aw:grace", undefined);
    expect(first.status).toBe("verified");
    expect(first.stored).toBe(true);

    const second = await trust.normalizeTrust(store, "verified", "grace", globalIdentity.did, "did:aw:grace", undefined);
    expect(second.status).toBe("verified");
    expect(second.stored).toBe(false);
  });

  test("shares one roster request across concurrent distinct aliases", async () => {
    const alice = await didFromSeed(55);
    const bob = await didFromSeed(56);
    let releaseRoster!: (roster: ReturnType<typeof localRoster>) => void;
    const rosterPending = new Promise<ReturnType<typeof localRoster>>((resolve) => {
      releaseRoster = resolve;
    });
    const get = vi.fn(() => rosterPending);
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: registryOf({ "did:aw:alice": alice.did, "did:aw:bob": bob.did }) } as never,
      "backend:acme.com",
      "",
    );

    const aliceTrust = trust.normalizeTrust(new PinStore(), "verified", "alice", alice.did, "did:aw:alice", undefined);
    const bobTrust = trust.normalizeTrust(new PinStore(), "verified", "bob", bob.did, "did:aw:bob", undefined);
    await vi.waitFor(() => expect(get).toHaveBeenCalledTimes(1));

    releaseRoster({
      team_id: "backend:acme.com",
      agents: [
        { alias: "alice", did_key: alice.did, did_aw: "did:aw:alice", identity_scope: "global" },
        { alias: "bob", did_key: bob.did, did_aw: "did:aw:bob", identity_scope: "global" },
      ],
    });
    await expect(Promise.all([aliceTrust, bobTrust])).resolves.toEqual([
      { status: "verified", stored: true },
      { status: "verified", stored: true },
    ]);
    expect(get).toHaveBeenCalledTimes(1);
  });

  test("keeps a successful authenticated roster for sixty seconds", async () => {
    let now = 0;
    const get = vi.fn(async () => localRoster({ did_key: "did:key:zAlice", identity_scope: "local" }));
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
      "",
      () => now,
    ) as SenderTrustManager & {
      resolveAuthenticatedTeamRoster(): Promise<{ byAlias: ReadonlyMap<string, { did_key?: string }> }>;
    };

    await trust.resolveAuthenticatedTeamRoster();
    now = 59_999;
    await trust.resolveAuthenticatedTeamRoster();
    expect(get).toHaveBeenCalledTimes(1);

    now = 60_001;
    await trust.resolveAuthenticatedTeamRoster();
    expect(get).toHaveBeenCalledTimes(2);
  });

  test("shares a roster failure and starts jittered backoff when the request finishes", async () => {
    let now = 0;
    const failure = new Error("roster timed out");
    let rejectRoster!: (error: Error) => void;
    const rosterPending = new Promise<ReturnType<typeof localRoster>>((_resolve, reject) => {
      rejectRoster = reject;
    });
    const get = vi.fn()
      .mockImplementationOnce(() => rosterPending)
      .mockResolvedValueOnce(localRoster({ did_key: "did:key:zretry", identity_scope: "local" }));
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
      "",
      () => now,
      () => 0.5,
    ) as SenderTrustManager & {
      resolveAuthenticatedTeamRoster(): Promise<{ byAlias: ReadonlyMap<string, { did_key?: string }> }>;
    };

    const requests = [
      trust.resolveAuthenticatedTeamRoster(),
      trust.resolveAuthenticatedTeamRoster(),
      trust.resolveAuthenticatedTeamRoster(),
    ];
    await vi.waitFor(() => expect(get).toHaveBeenCalledTimes(1));
    now = 30_000;
    rejectRoster(failure);
    const settled = await Promise.allSettled(requests);
    expect(settled).toHaveLength(3);
    for (const result of settled) {
      expect(result.status).toBe("rejected");
      if (result.status === "rejected") expect(result.reason).toBe(failure);
    }

    now = 49_999;
    await expect(trust.resolveAuthenticatedTeamRoster()).rejects.toBe(failure);
    expect(get).toHaveBeenCalledTimes(1);

    now = 50_001;
    expect((await trust.resolveAuthenticatedTeamRoster()).byAlias.get("alice")?.did_key).toBe("did:key:zretry");
    expect(get).toHaveBeenCalledTimes(2);
  });

  test("jitters roster failure backoff between ten and thirty seconds", async () => {
    let shortNow = 0;
    let longNow = 0;
    const shortFailure = new Error("short backoff");
    const longFailure = new Error("long backoff");
    const shortGet = vi.fn()
      .mockRejectedValueOnce(shortFailure)
      .mockResolvedValueOnce(localRoster({ did_key: "did:key:zShort", identity_scope: "local" }));
    const longGet = vi.fn()
      .mockRejectedValueOnce(longFailure)
      .mockResolvedValueOnce(localRoster({ did_key: "did:key:zLong", identity_scope: "local" }));
    const short = new SenderTrustManager(
      authenticatedTeamClient({ get: shortGet }),
      {} as never,
      "backend:acme.com",
      "",
      "",
      () => shortNow,
      () => 0,
    ) as SenderTrustManager & {
      resolveAuthenticatedTeamRoster(): Promise<{ byAlias: ReadonlyMap<string, { did_key?: string }> }>;
    };
    const long = new SenderTrustManager(
      authenticatedTeamClient({ get: longGet }),
      {} as never,
      "backend:acme.com",
      "",
      "",
      () => longNow,
      () => 0.999999,
    ) as SenderTrustManager & {
      resolveAuthenticatedTeamRoster(): Promise<{ byAlias: ReadonlyMap<string, { did_key?: string }> }>;
    };

    await expect(short.resolveAuthenticatedTeamRoster()).rejects.toBe(shortFailure);
    await expect(long.resolveAuthenticatedTeamRoster()).rejects.toBe(longFailure);
    shortNow = 10_001;
    longNow = 10_001;
    expect((await short.resolveAuthenticatedTeamRoster()).byAlias.get("alice")?.did_key).toBe("did:key:zShort");
    await expect(long.resolveAuthenticatedTeamRoster()).rejects.toBe(longFailure);
    expect(shortGet).toHaveBeenCalledTimes(2);
    expect(longGet).toHaveBeenCalledTimes(1);

    longNow = 30_001;
    expect((await long.resolveAuthenticatedTeamRoster()).byAlias.get("alice")?.did_key).toBe("did:key:zLong");
    expect(longGet).toHaveBeenCalledTimes(2);
  });

  test("caches unavailable identity metadata for a jittered failure interval", async () => {
    let now = 0;
    const resolveIdentity = vi.fn(async () => { throw new Error("registry timed out"); });
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        resolveIdentity,
        verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
      } as never,
      "backend:acme.com",
      "",
      "",
      () => now,
      () => 0.5,
    );

    await trust.resolveTrustMetadata("verified", "acme.com/alice", undefined, undefined, undefined);
    now = 44_999;
    await trust.resolveTrustMetadata("verified", "acme.com/alice", undefined, undefined, undefined);
    expect(resolveIdentity).toHaveBeenCalledTimes(1);

    now = 45_001;
    await trust.resolveTrustMetadata("verified", "acme.com/alice", undefined, undefined, undefined);
    expect(resolveIdentity).toHaveBeenCalledTimes(2);
  });

  test("uses prepared roster metadata without retrying inside the trust decision", async () => {
    let now = 0;
    const currentIdentity = await didFromSeed(57);
    const get = vi.fn()
      .mockRejectedValueOnce(new Error("roster timed out"))
      .mockResolvedValueOnce(localRoster({
        did_key: currentIdentity.did,
        identity_scope: "local",
      }));
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
      "",
      () => now,
    );

    const resolved = await trust.resolveTrustMetadata("verified", "alice", undefined, undefined, undefined);
    now = 2_000;
    const result = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "alice",
      currentIdentity.did,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      resolved,
    );

    expect(result).toEqual({ status: "verification_stale", stored: false });
    expect(get).toHaveBeenCalledTimes(1);
  });

  test("ignores forged prepared metadata", async () => {
    const rosterIdentity = await didFromSeed(59);
    const attacker = await didFromSeed(60);
    const get = vi.fn(async () => localRoster({
      did_key: rosterIdentity.did,
      did_aw: "did:aw:alice",
      identity_scope: "global",
    }));
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: registryOf({ "did:aw:alice": rosterIdentity.did }) } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "alice",
      attacker.did,
      "did:aw:alice",
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      {
        trustAddress: "backend:acme.com/alice",
        meta: {
          did: attacker.did,
          stableID: "did:aw:alice",
          identityScope: "global",
          custody: "self",
          resolved: true,
        },
      },
    );

    expect(result.status).toBe("identity_mismatch");
    expect(get).toHaveBeenCalledTimes(1);
  });

  test("accepts prepared metadata only for its address and first decision", async () => {
    let now = 0;
    const previousAlice = await didFromSeed(61);
    const currentAlice = await didFromSeed(62);
    const bob = await didFromSeed(63);
    const get = vi.fn()
      .mockResolvedValueOnce({
        team_id: "backend:acme.com",
        agents: [{ alias: "alice", did_key: previousAlice.did, did_aw: "did:aw:alice", identity_scope: "global" }],
      })
      .mockResolvedValueOnce({
        team_id: "backend:acme.com",
        agents: [{ alias: "bob", did_key: bob.did, did_aw: "did:aw:bob", identity_scope: "global" }],
      })
      .mockResolvedValueOnce({
        team_id: "backend:acme.com",
        agents: [{ alias: "alice", did_key: currentAlice.did, did_aw: "did:aw:alice", identity_scope: "global" }],
      });
    const trust = new SenderTrustManager(
      authenticatedTeamClient({ get }),
      { verifyStableIdentity: registryOf({ "did:aw:alice": currentAlice.did, "did:aw:bob": bob.did }) } as never,
      "backend:acme.com",
      "",
      "",
      () => now,
    );

    const resolvedAlice = await trust.resolveTrustMetadata(
      "verified",
      "alice",
      "did:aw:alice",
      undefined,
      undefined,
    );
    now = 60_001;
    const bobResult = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "bob",
      bob.did,
      "did:aw:bob",
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      resolvedAlice,
    );
    expect(bobResult.status).toBe("verified");
    expect(get).toHaveBeenCalledTimes(2);

    now = (60 * 60 * 1000) + 1;
    const aliceResult = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "alice",
      currentAlice.did,
      "did:aw:alice",
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      resolvedAlice,
    );
    expect(aliceResult.status).toBe("verified");
    expect(get).toHaveBeenCalledTimes(3);
  });

  // An entry from before permanent IDs holds a key alone. It vouches for that
  // key, never for a permanent ID that the message claims beside it.
  test.each([
    ["the registry cannot be asked", undefined, "did:aw:other", "verification_stale", false],
    ["the address is another ID's, and the claimed ID's log cannot be read", "did:aw:alice", "did:aw:other", "identity_mismatch", false],
    ["the registry gives the address to the claimed ID", "did:aw:alice", "did:aw:alice", "verified", true],
  ] as const)("an entry of a key alone, where %s", async (_name, registered, claimed, expected, moves) => {
    const sender = await didFromSeed(81);
    const address = "acme.com/alice";
    const store = new PinStore();
    store.storePin(sender.did, address, "", "");
    const before = store.toYAML();
    const trust = new SenderTrustManager({ get: vi.fn() } as never, {
      verifyStableIdentity: registryOf({ "did:aw:alice": sender.did }),
      resolveIdentity: async () => {
        if (!registered) throw new Error("registry unavailable");
        return { did: sender.did, stableID: registered, address, custody: "self", identityScope: "global" };
      },
    } as never, "backend:acme.com", "");
    const result = await trust.normalizeTrust(store, "verified", address, sender.did, claimed, undefined);
    expect(result).toEqual({ status: expected, stored: moves });
    if (moves) expect(store.addresses.get(address)).toBe(claimed);
    else expect(store.toYAML()).toBe(before);
  });

  test("an entry of a key alone is no entry for a claimed ID whose address the registry does not have", async () => {
    const sender = await didFromSeed(84);
    const read = async (store: PinStore, claimed: string) => {
      const before = store.toYAML();
      const trust = new SenderTrustManager({ get: vi.fn() } as never, {
        verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
        resolveIdentity: async () => { throw Object.assign(new Error("no such address"), { statusCode: 404 }); },
      } as never, "backend:acme.com", "");
      const { status } = await trust.normalizeTrust(store, "verified", "acme.com/alice", sender.did, claimed, undefined);
      expect(store.toYAML()).toBe(before);
      return status;
    };
    const keyAlone = new PinStore(), confirmed = new PinStore();
    keyAlone.storePin(sender.did, "acme.com/alice", "", "");
    confirmed.recordConfirmedIdentity("did:aw:alice", "acme.com/alice", "did:aw:alice", sender.did);
    expect(await read(new PinStore(), "did:aw:alice")).toBe("identity_mismatch");
    expect(await read(keyAlone, "did:aw:alice")).toBe("identity_mismatch");
    expect(await read(confirmed, "did:aw:alice")).toBe("verification_stale");
  });

  test("an ID confirmed at two addresses is vouched for at both while the registry cannot be asked", async () => {
    const sender = await didFromSeed(85), other = await didFromSeed(86);
    let away = false;
    const store = new PinStore();
    // The entry of the key alone is at the second address: the ID has its own at the first.
    store.recordConfirmedIdentity("did:aw:alice", "acme.com/alice", "did:aw:alice", sender.did);
    store.storePin(sender.did, "other.test/alice", "", "");
    store.advanceReceivedIdentityCheckpoint(answeringRegistry, "did:aw:alice", { seq: 1, entryHash: "a".repeat(64), currentDidKey: sender.did, stateHash: "", fetchedAt: 1 });
    const registry = {
      verifyStableIdentity: async (address: string, id: string, did: string) =>
        away ? { outcome: "OK_DEGRADED" as const } : registryOf({ "did:aw:alice": sender.did })(address, id, did),
      verifyAtHome: silentHome,
      resolveIdentity: async (address: string) => {
        if (away) throw new Error("registry unavailable");
        return { did: sender.did, stableID: "did:aw:alice", address, custody: "self", identityScope: "global" };
      },
    };
    // A client of its own for each read: none has the registry's answer cached.
    const read = async (did: string, claimed: string) => (await new SenderTrustManager({ get: vi.fn() } as never, registry as never, "backend:acme.com", "")
      .normalizeTrust(store, "verified", "other.test/alice", did, claimed, undefined)).status;
    expect(await read(sender.did, "did:aw:alice")).toBe("verified");
    away = true;
    expect(await read(sender.did, "did:aw:alice")).toBe("verified");
    expect(await read(sender.did, "did:aw:other")).toBe("verification_stale");
    expect(await read(other.did, "did:aw:alice")).toBe("verification_stale");
  });

  test("an entry under the claimed ID vouches for its key while the registry cannot be asked", async () => {
    const sender = await didFromSeed(82), other = await didFromSeed(83);
    const store = new PinStore();
    store.recordConfirmedIdentity("did:aw:alice", "acme.com/alice", "did:aw:alice", sender.did);
    store.advanceReceivedIdentityCheckpoint(answeringRegistry, "did:aw:alice", { seq: 1, entryHash: "a".repeat(64), currentDidKey: sender.did, stateHash: "", fetchedAt: 1 });
    const trust = new SenderTrustManager({ get: vi.fn() } as never, {
      verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
      verifyAtHome: silentHome,
      resolveIdentity: async () => { throw new Error("registry unavailable"); },
    } as never, "backend:acme.com", "");
    const read = async (did: string, stableID: string) => (await trust.normalizeTrust(store, "verified", "acme.com/alice", did, stableID, undefined)).status;
    expect(await read(sender.did, "did:aw:alice")).toBe("verified");
    expect(await read(other.did, "did:aw:alice")).toBe("verification_stale");
    expect(await read(sender.did, "did:aw:other")).toBe("verification_stale");
  });

  test("prepares public identity resolution before the trust decision", async () => {
    const currentIdentity = await didFromSeed(58);
    const resolveIdentity = vi.fn(async () => ({
      did: currentIdentity.did,
      address: "acme.com/alice",
      custody: "self",
      identityScope: "global",
    }));
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        resolveIdentity,
        verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
      } as never,
      "backend:acme.com",
      "",
    );

    const resolved = await trust.resolveTrustMetadata(
      "verified",
      "acme.com/alice",
      undefined,
      undefined,
      undefined,
    );
    expect(resolveIdentity).toHaveBeenCalledTimes(1);

    const result = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "acme.com/alice",
      currentIdentity.did,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      resolved,
    );
    expect(result.status).toBe("verified");
    expect(resolveIdentity).toHaveBeenCalledTimes(1);
  });

  test("uses prepared metadata for the identity-mismatch fallback without resolving under the pin lock", async () => {
    const pinned = await didFromSeed(65);
    const sender = await didFromSeed(66);
    const store = new PinStore();
    store.storePin(pinned.did, "backend:acme.com/alice", "", "");
    const trust = new SenderTrustManager(
      authenticatedTeamClient({
        get: vi.fn(async () => localRoster({
          did_key: sender.did,
          did_aw: "did:aw:alice",
          identity_scope: "global",
        })),
      }),
      { verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }) } as never,
      "backend:acme.com",
      "",
    ) as SenderTrustManager & {
      resolveAgentMeta(address: string): Promise<unknown>;
      normalizeResolvedTrust(
        target: PinStore,
        verificationStatus: "verified",
        rawAddress: string,
        fromDID: string,
        fromStableID: string,
        toDID: undefined,
        toStableID: undefined,
        rotationAnnouncement: undefined,
        replacementAnnouncement: undefined,
        verificationAddress: string,
        resolvedMetadata: unknown,
      ): Promise<{ status: string | undefined; stored: boolean }>;
    };
    let lockHeld = false;
    const originalResolveAgentMeta = trust.resolveAgentMeta.bind(trust);
    const resolutionLockStates: boolean[] = [];
    vi.spyOn(trust, "resolveAgentMeta").mockImplementation(async (address) => {
      resolutionLockStates.push(lockHeld);
      return originalResolveAgentMeta(address);
    });
    const prepared = await trust.resolveTrustMetadata(
      "verified",
      "alice",
      "did:aw:alice",
      undefined,
      undefined,
      { pinStore: store, fromDID: sender.did, verificationAddress: "alice" },
    );

    const result = await store.runExclusive(async () => {
      lockHeld = true;
      try {
        return await trust.normalizeResolvedTrust(
          store, "verified", "alice", sender.did, "did:aw:alice", undefined, undefined,
          undefined, undefined, "alice", prepared,
        );
      } finally {
        lockHeld = false;
      }
    });

    expect(result).toEqual({ status: "identity_mismatch", stored: false });
    expect(resolutionLockStates).toEqual([false]);
  });

  test("uses a cache-respecting certificate-authenticated roster read before verifying a sender", async () => {
    const self = await didFromSeed(41);
    const globalIdentity = await didFromSeed(50);
    const requests: Array<{ authorization: string; certificate: string; cacheControl: string }> = [];
    vi.stubGlobal("fetch", vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const older = olderServerWithoutMemberLookup(_input);
      if (older) return older;
      const headers = new Headers(init?.headers);
      requests.push({
        authorization: headers.get("Authorization") || "",
        certificate: headers.get("X-AWID-Team-Certificate") || "",
        cacheControl: headers.get("Cache-Control") || "",
      });
      return new Response(JSON.stringify({
        team_id: "backend:acme.com",
        agents: [
          { alias: "grace", did_key: globalIdentity.did, did_aw: "did:aw:grace", identity_scope: "global" },
        ],
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }));

    const client = new APIClient("https://aweb.example", {
      did: self.did,
      stableID: "",
      signingKey: self.seed,
      teamID: "backend:acme.com",
      teamCertificateHeader: "certificate-header",
    });
    const store = new PinStore();
    const trust = new SenderTrustManager(
      client,
      { verifyStableIdentity: registryOf({ "did:aw:grace": globalIdentity.did }) } as never,
      "backend:acme.com",
      "",
    );

    expect((await trust.normalizeTrust(store, "verified_legacy", "backend:acme.com/grace", globalIdentity.did, "did:aw:grace", undefined)).status).toBe("verified_legacy");
    expect((await trust.normalizeTrust(store, "verified", "backend:acme.com/grace", globalIdentity.did, "did:aw:grace", undefined)).status).toBe("verified");
    expect(requests).toHaveLength(1);
    expect(requests[0].authorization).toMatch(/^DIDKey /);
    expect(requests[0].certificate).toBe("certificate-header");
    expect(requests[0].cacheControl).toBe("");
    expect(store.pins.size).toBe(1);
  });

  test.each([
    ["absent", "identity_mismatch"],
    ["empty", "identity_mismatch"],
    ["malformed", "verification_stale"],
    ["non-local", "identity_mismatch"],
    ["different-key-with-forged-stable-id", "identity_mismatch"],
    ["verified-legacy-bare-alias", "identity_mismatch"],
    ["unavailable", "verification_stale"],
  ] as const)("rejects %s authenticated roster refreshes", async (variant, expected) => {
    const self = await didFromSeed(44);
    const currentIdentity = await didFromSeed(46);
    const differentIdentity = await didFromSeed(47);
    let requests = 0;
    vi.stubGlobal("fetch", vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const older = olderServerWithoutMemberLookup(_input);
      if (older) return older;
      requests += 1;
      const headers = new Headers(init?.headers);
      expect(headers.get("Authorization")).toMatch(/^DIDKey /);
      expect(headers.get("X-AWID-Team-Certificate")).toBe("certificate-header");
      expect(headers.get("Cache-Control")).toBeNull();
      if (variant === "unavailable") {
        return new Response("unavailable", { status: 503 });
      }
      const agents = variant === "absent" ? [] : [{
        alias: "alice",
        did_key: variant === "empty" ? "" : variant === "malformed" ? "did:key:not-valid" : variant === "different-key-with-forged-stable-id" || variant === "verified-legacy-bare-alias" ? differentIdentity.did : currentIdentity.did,
        identity_scope: variant === "non-local" ? "global" : "local",
      }];
      return new Response(JSON.stringify({ team_id: "backend:acme.com", agents }), { status: 200 });
    }));
    const client = new APIClient("https://aweb.example", {
      did: self.did,
      stableID: "",
      signingKey: self.seed,
      teamID: "backend:acme.com",
      teamCertificateHeader: "certificate-header",
    });
    const store = new PinStore();
    const trust = new SenderTrustManager(
      client,
      {
        verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
        resolveIdentity: async () => { throw Object.assign(new Error("no such address"), { statusCode: 404 }); },
      } as never,
      "backend:acme.com",
      "",
    );
    const stableID = "did:aw:forged";
    const sender = variant === "verified-legacy-bare-alias" ? "alice" : "backend:acme.com/alice";
    const status = variant === "verified-legacy-bare-alias" ? "verified_legacy" : "verified";
    expect((await trust.normalizeTrust(store, status, sender, currentIdentity.did, stableID, undefined)).status).toBe(expected);
  });

  test("rejects malformed announcement signatures before invoking the verifier", async () => {
    const oldIdentity = await didFromSeed(41);
    const newIdentity = await didFromSeed(42);
    const controller = await didFromSeed(43);
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const trust = new SenderTrustManager(
      {} as never,
      {} as never,
      "backend:acme.com",
      "",
    ) as unknown as {
      verifyRotationAnnouncement(
        announcement: RotationAnnouncement,
        messageDID: string,
        pinnedDID: string,
      ): boolean;
      verifyReplacementAnnouncement(
        address: string,
        announcement: ReplacementAnnouncement,
        messageDID: string,
        pinnedDID: string,
        meta: { controllerDid?: string },
      ): boolean;
    };
    verifyCalls.mockClear();
    expect(trust.verifyRotationAnnouncement({
      old_did: oldIdentity.did,
      new_did: newIdentity.did,
      timestamp,
      old_key_signature: "YWJj=",
    }, newIdentity.did, oldIdentity.did)).toBe(false);
    expect(trust.verifyReplacementAnnouncement("acme.com/alice", {
      address: "acme.com/alice",
      old_did: oldIdentity.did,
      new_did: newIdentity.did,
      controller_did: controller.did,
      timestamp,
      controller_signature: "YWJj=",
    }, newIdentity.did, oldIdentity.did, { controllerDid: controller.did })).toBe(false);
    expect(verifyCalls).not.toHaveBeenCalled();
  });

  test("a rotation announcement moves no entry for a sender with a permanent ID", async () => {
    const oldIdentity = await didFromSeed(4);
    const newIdentity = await didFromSeed(5);
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const signature = await ed.signAsync(
      new TextEncoder().encode(canonicalRotationJSON(oldIdentity.did, newIdentity.did, timestamp)),
      oldIdentity.seed,
    );
    const announcement: RotationAnnouncement = {
      old_did: oldIdentity.did,
      new_did: newIdentity.did,
      timestamp,
      old_key_signature: b64(signature),
    };

    const store = new PinStore();
    store.storePin(oldIdentity.did, "acme.com/alice", "", "");
    const trust = new SenderTrustManager(
      {} as never,
      {
        verifyStableIdentity: registryOf({ "did:aw:test": newIdentity.did }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID: "did:aw:test",
          address: "acme.com/alice",
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      "acme.com/alice",
      newIdentity.did,
      "did:aw:test",
      undefined,
      undefined,
      announcement,
    );
    expect(result.status).toBe("identity_mismatch");
    expect(store.addresses.get("acme.com/alice")).toBe(oldIdentity.did);
  });

  test("accepts valid replacement announcements for public addresses", async () => {
    const oldIdentity = await didFromSeed(6);
    const newIdentity = await didFromSeed(7);
    const controller = await didFromSeed(8);
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const signature = await ed.signAsync(
      new TextEncoder().encode(
        canonicalReplacementJSON("acme.com/alice", controller.did, oldIdentity.did, newIdentity.did, timestamp),
      ),
      controller.seed,
    );
    const announcement: ReplacementAnnouncement = {
      address: "acme.com/alice",
      old_did: oldIdentity.did,
      new_did: newIdentity.did,
      controller_did: controller.did,
      timestamp,
      controller_signature: b64(signature),
    };

    const store = new PinStore();
    store.storePin(oldIdentity.did, "acme.com/alice", "", "");
    const trust = new SenderTrustManager(
      { get: async () => ({}) } as never,
      {
        verifyStableIdentity: registryOf({ "did:aw:test": newIdentity.did }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID: "did:aw:test",
          address: "acme.com/alice",
          controllerDid: controller.did,
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      "acme.com/alice",
      newIdentity.did,
      "did:aw:test",
      undefined,
      undefined,
      undefined,
      announcement,
    );
    expect(result.status).toBe("verified");
    expect(store.addresses.get("acme.com/alice")).toBe("did:aw:test");
  });

  test("an address that its domain gives to another ID moves with the controller's announcement, and that ID has a home of its own", async () => {
    const first = await didFromSeed(61), second = await didFromSeed(62), controller = await didFromSeed(63);
    const address = "acme.com/alice", ID1 = "did:aw:first", ID2 = "did:aw:second", home1 = "https://first.example";
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const announce = async (old: string): Promise<ReplacementAnnouncement> => ({
      address, old_did: old, new_did: second.did, controller_did: controller.did, timestamp,
      controller_signature: b64(await ed.signAsync(new TextEncoder().encode(canonicalReplacementJSON(address, controller.did, old, second.did, timestamp)), controller.seed)),
    });
    // A real announcement names the ID that is replaced, and never its key.
    for (const [announcement, status, holder] of [[await announce(ID1), "verified", ID2], [await announce(first.did), "identity_mismatch", ID1], [undefined, "identity_mismatch", ID1]] as const) {
      const store = new PinStore();
      store.recordConfirmedIdentity(ID1, address, ID1, first.did);
      store.advanceReceivedIdentityCheckpoint(home1, ID1, { seq: 1, entryHash: "c".repeat(64), currentDidKey: first.did, stateHash: "", fetchedAt: 1 });
      const trust = new SenderTrustManager({ get: vi.fn() } as never, {
        verifyStableIdentity: registryOf({ [ID2]: second.did }),
        resolveIdentity: async () => ({ did: "", stableID: ID2, address, controllerDid: controller.did, custody: "self", identityScope: "global" }),
      } as never, "backend:acme.com", "");
      expect((await trust.normalizeTrust(store, "verified", address, second.did, ID2, undefined, undefined, undefined, announcement)).status).toBe(status);
      expect(store.addresses.get(address)).toBe(holder);
      expect(store.identityCheckpointRegistries(ID1)).toEqual([home1]);
      expect(store.identityCheckpointRegistries(ID2)).toEqual(status === "verified" ? [answeringRegistry] : []);
    }
  });

  test("authorized replacement cleanup cannot resurrect removed unknown pin fields", async () => {
    const oldIdentity = await didFromSeed(32);
    const newIdentity = await didFromSeed(33);
    const controller = await didFromSeed(34);
    const address = "acme.com/alice";
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const signature = await ed.signAsync(
      new TextEncoder().encode(
        canonicalReplacementJSON(address, controller.did, oldIdentity.did, newIdentity.did, timestamp),
      ),
      controller.seed,
    );
    const announcement: ReplacementAnnouncement = {
      address,
      old_did: oldIdentity.did,
      new_did: newIdentity.did,
      controller_did: controller.did,
      timestamp,
      controller_signature: b64(signature),
    };
    const store = PinStore.fromYAML([
      "pins:",
      `  ${oldIdentity.did}:`,
      `    address: ${address}`,
      "    first_seen: 2026-02-22T10:00:00Z",
      "    last_seen: 2026-02-22T11:00:00Z",
      "    future_anti_rollback_anchor: {seq: 9, hash: abc}",
      "addresses:",
      `  ${address}: ${oldIdentity.did}`,
      "",
    ].join("\n"));
    const trust = new SenderTrustManager(
      { get: async () => ({}) } as never,
      {
        verifyStableIdentity: registryOf({ "did:aw:newAlice": newIdentity.did }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID: "did:aw:newAlice",
          address,
          controllerDid: controller.did,
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      address,
      newIdentity.did,
      "did:aw:newAlice",
      undefined,
      undefined,
      undefined,
      announcement,
    );
    expect(result.status).toBe("verified");
    expect(store.addresses.get(address)).toBe("did:aw:newAlice");

    for (const [key, pin] of [...store.pins]) {
      if (pin.address === address) store.deletePin(key);
    }
    expect(store.addresses.has(address)).toBe(false);
    store.storePin(oldIdentity.did, address, "", "");
    const emitted = yaml.load(store.toYAML(), { schema: yaml.JSON_SCHEMA }) as {
      pins: Record<string, Record<string, unknown>>;
    };
    expect(emitted.pins[oldIdentity.did].future_anti_rollback_anchor).toBeUndefined();
  });

  test("pins the local namespace address when the registry verifies the public address", async () => {
    const { did } = await didFromSeed(9);
    const stableID = "did:aw:test";
    const store = new PinStore();
    const client = {
      hasTeamCertificateAuth: (teamID: string) => teamID === "backend:acme.com",
      get: vi.fn(async (path: string) => {
        expect(path).toBe("/v1/agents");
        return localRoster({
          did_key: did,
          did_aw: stableID,
          address: "acme.com/alice",
          identity_scope: "global",
        });
      }),
    };
    const registry = {
      verifyStableIdentity: vi.fn(async (address: string, stable: string) => {
        expect(address).toBe("acme.com/alice");
        expect(stable).toBe(stableID);
        return registryOf({ [stableID]: did })(address, stable, did);
      }),
    };
    const trust = new SenderTrustManager(client as never, registry as never, "backend:acme.com", "");

    const result = await trust.normalizeTrust(
      store,
      "verified",
      "alice",
      did,
      stableID,
      undefined,
      undefined,
      undefined,
      undefined,
      "acme.com/alice",
    );

    expect(result.status).toBe("verified");
    expect(store.addresses.get("backend:acme.com/alice")).toBe(stableID);
    expect(store.addresses.has("acme.com/alice")).toBe(false);
    expect(store.pins.get(stableID)?.did_key).toBe(did);
  });

  test("stable-id migration declines an occupied target without losing either pin", async () => {
    const identity = await didFromSeed(36);
    const stableID = "did:aw:stableCollision";
    const address = "acme.com/alice";
    // The stable id is occupied because the same agent is already pinned at
    // ANOTHER address. Two pins claiming one address is not a state the loader
    // accepts in either runtime, so it cannot be the fixture here.
    const store = PinStore.fromYAML([
      "pins:",
      `  ${identity.did}:`,
      `    address: ${address}`,
      "    first_seen: 2026-02-22T10:00:00Z",
      "    last_seen: 2026-02-22T11:00:00Z",
      "    future_old: {seq: 1}",
      `  ${stableID}:`,
      "    address: acme.com/bob",
      "    first_seen: 2026-02-22T09:00:00Z",
      "    last_seen: 2026-02-22T09:30:00Z",
      "    future_stable: {seq: 9}",
      "addresses:",
      `  ${address}: ${identity.did}`,
      "  acme.com/bob: did:aw:stableCollision",
      "",
    ].join("\n"));
    const trust = new SenderTrustManager(
      { get: async () => ({}) } as never,
      {
        resolveIdentity: async () => ({
          did: identity.did,
          stableID,
          address,
          controllerDid: identity.did,
          custody: "self",
          identityScope: "global",
        }),
        verifyStableIdentity: registryOf({ [stableID]: identity.did }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      address,
      identity.did,
      stableID,
      undefined,
      undefined,
    );

    // Declining the migration must not fail the sender: being reachable at two
    // addresses is ordinary operation, not an identity conflict.
    expect(result).toEqual({ status: "verified", stored: true });
    expect(new Set(store.pins.keys())).toEqual(new Set([identity.did, stableID]));
    expect(store.addresses.get(address)).toBe(identity.did);
    expect(store.pins.get(stableID)?.address).toBe("acme.com/bob");
    const emitted = yaml.load(store.toYAML(), { schema: yaml.JSON_SCHEMA }) as {
      pins: Record<string, Record<string, unknown>>;
    };
    expect(emitted.pins[identity.did].future_old).toEqual({ seq: 1 });
    expect(emitted.pins[stableID].future_stable).toEqual({ seq: 9 });
  });

  test("stable-id migration preserves unknown per-pin fields", async () => {
    const identity = await didFromSeed(35);
    const stableID = "did:aw:stableAlice";
    const address = "acme.com/alice";
    const store = PinStore.fromYAML([
      "pins:",
      `  ${identity.did}:`,
      `    address: ${address}`,
      "    first_seen: 2026-02-22T10:00:00Z",
      "    last_seen: 2026-02-22T11:00:00Z",
      "    future_anti_rollback_anchor: {seq: 9, hash: abc}",
      "addresses:",
      `  ${address}: ${identity.did}`,
      "",
    ].join("\n"));
    const trust = new SenderTrustManager(
      { get: async () => ({}) } as never,
      {
        resolveIdentity: async () => ({
          did: identity.did,
          stableID,
          address,
          controllerDid: identity.did,
          custody: "self",
          identityScope: "global",
        }),
        verifyStableIdentity: registryOf({ [stableID]: identity.did }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      address,
      identity.did,
      stableID,
      undefined,
      undefined,
    );
    expect(result.status).toBe("verified");
    expect(store.addresses.get(address)).toBe(stableID);

    const emitted = yaml.load(store.toYAML(), { schema: yaml.JSON_SCHEMA }) as {
      pins: Record<string, Record<string, unknown>>;
    };
    expect(emitted.pins[identity.did]).toBeUndefined();
    expect(emitted.pins[stableID].future_anti_rollback_anchor).toEqual({ seq: 9, hash: "abc" });
  });

  test("updates a stable-id pin when registry verifies the current did:key", async () => {
    const oldIdentity = await didFromSeed(11);
    const newIdentity = await didFromSeed(12);
    const stableID = "did:aw:amy";
    const store = new PinStore();
    store.storePin(stableID, "acme.com/amy", "", "");
    store.pins.get(stableID)!.stable_id = stableID;
    store.pins.get(stableID)!.did_key = oldIdentity.did;

    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: registryOf({ [stableID]: newIdentity.did }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID,
          address: "acme.com/amy",
          controllerDid: "did:key:zcontroller",
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(store, "verified", "acme.com/amy", newIdentity.did, stableID, undefined);

    expect(result.status).toBe("verified");
    expect(result.stored).toBe(true);
    expect(store.addresses.get("acme.com/amy")).toBe(stableID);
    expect(store.pins.get(stableID)?.did_key).toBe(newIdentity.did);
  });

  // A registry-verified DID log for a DIFFERENT stable identity is not authority
  // to take over an address pinned to someone else: the log proves did:aw ->
  // did:key, never address -> did:aw. Without a namespace-controller-signed
  // replacement announcement the existing pin stands (default-aajc.8).
  test("does not replace a stale address pin when registry verifies a different stable identity", async () => {
    const oldIdentity = await didFromSeed(13);
    const newIdentity = await didFromSeed(14);
    const oldStableID = "did:aw:oldAmy";
    const newStableID = "did:aw:newAmy";
    const store = new PinStore();
    store.storePin(oldStableID, "acme.com/amy", "", "");
    store.pins.get(oldStableID)!.stable_id = oldStableID;
    store.pins.get(oldStableID)!.did_key = oldIdentity.did;

    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: registryOf({ [newStableID]: newIdentity.did }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID: newStableID,
          address: "acme.com/amy",
          controllerDid: "did:key:zcontroller",
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(store, "verified", "acme.com/amy", newIdentity.did, newStableID, undefined);

    expect(result.status).toBe("identity_mismatch");
    expect(store.addresses.get("acme.com/amy")).toBe(oldStableID);
    expect(store.pins.get(oldStableID)?.did_key).toBe(oldIdentity.did);
    expect(store.pins.has(newStableID)).toBe(false);
  });

  test("does not replace a stale address pin when registry verification degrades", async () => {
    const oldIdentity = await didFromSeed(15);
    const newIdentity = await didFromSeed(16);
    const oldStableID = "did:aw:oldAmy";
    const newStableID = "did:aw:newAmy";
    const store = new PinStore();
    store.storePin(oldStableID, "acme.com/amy", "", "");
    store.pins.get(oldStableID)!.stable_id = oldStableID;
    store.pins.get(oldStableID)!.did_key = oldIdentity.did;

    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: async () => ({ outcome: "OK_DEGRADED" }),
        resolveIdentity: async () => ({
          did: newIdentity.did,
          stableID: newStableID,
          address: "acme.com/amy",
          controllerDid: "did:key:zcontroller",
          custody: "self",
          identityScope: "global",
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(store, "verified", "acme.com/amy", newIdentity.did, newStableID, undefined);

    expect(result.status).toBe("identity_mismatch");
    expect(store.addresses.get("acme.com/amy")).toBe(oldStableID);
  });

  test("refuses invalid verified-head sequences before persisting checkpoints", () => {
    const stableID = "did:aw:checkpoint";
    const store = new PinStore();
    store.storePin(stableID, "acme.com/alice", "", "");
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {} as never,
      "backend:acme.com",
      "",
    ) as unknown as {
      recordState(target: PinStore, stableID: string, state: {
        registryURL: string;
        head: { seq: number; entryHash: string; stateHash: string; currentDidKey: string; fetchedAt: number };
      }): boolean | "refused";
    };

    for (const seq of [1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
      expect(trust.recordState(store, stableID, {
        registryURL: "https://registry.example",
        head: { seq, entryHash: "a".repeat(64), stateHash: "b".repeat(64), currentDidKey: "did:key:zcheckpoint", fetchedAt: 0 },
      })).toBe("refused");
    }

    expect(store.identityCheckpointRegistries(stableID)).toEqual([]);
  });

  test("two first messages of an addressed sender that are checked at once are both verified", async () => {
    const identity = await didFromSeed(87);
    const stableID = "did:aw:atOnce", address = "acme.com/alice", registryURL = "https://registry.example";
    const head = { seq: 1, entryHash: "a".repeat(64), stateHash: "b".repeat(64), currentDidKey: identity.did, fetchedAt: 1 };
    const store = new PinStore();
    const trust = new SenderTrustManager({ get: vi.fn() } as never, {
      resolveIdentity: async () => ({ did: identity.did, stableID, address, custody: "self", identityScope: "global" }),
      verifyStableIdentity: async (_address: string, _id: string, _did: string) => {
        return { outcome: "OK_VERIFIED", currentDidKey: identity.did, verifiedHead: head, registryURL };
      },
    } as never, "backend:acme.com", "");
    const prepare = () => trust.resolveTrustMetadata("verified", address, stableID, undefined, undefined,
      { pinStore: store, fromDID: identity.did, verificationAddress: address });
    const statuses = [];
    for (const prepared of await Promise.all([prepare(), prepare()])) {
      statuses.push((await trust.normalizeResolvedTrust(store, "verified", address, identity.did, stableID, undefined, undefined, undefined, undefined, address, prepared)).status);
    }
    expect(statuses).toEqual(["verified", "verified"]);
  });

  test("rejects prepared registry evidence when its checkpoint changed in flight", async () => {
    const identity = await didFromSeed(64);
    const stableID = "did:aw:checkpointRace";
    const address = "acme.com/alice";
    const store = new PinStore();
    store.storePin(stableID, address, "", "");
    const pin = store.pins.get(stableID)!;
    pin.stable_id = stableID;
    pin.did_key = identity.did;
    pin.log_seq = 1;
    pin.log_entry_hash = "a".repeat(64);
    const registryURL = "https://registry.example";
    const answers = [
      { seq: 2, entryHash: "b".repeat(64), stateHash: "c".repeat(64), currentDidKey: identity.did, fetchedAt: 1 },
      { seq: 3, entryHash: "d".repeat(64), stateHash: "e".repeat(64), currentDidKey: identity.did, fetchedAt: 2 },
    ];
    const seeds: unknown[] = [];
    const verifyStableIdentity = vi.fn(async (_address: string, _stableID: string, _did: string,
      _home: unknown, checkpointFor?: (registry: string) => unknown) => {
      seeds.push(checkpointFor?.(registryURL));
      return { outcome: "OK_VERIFIED", currentDidKey: identity.did, verifiedHead: answers[seeds.length - 1],
        registryURL };
    });
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        resolveIdentity: vi.fn(async () => ({
          did: identity.did,
          stableID,
          address,
          controllerDid: "did:key:zcontroller",
          custody: "self",
          identityScope: "global",
        })),
        verifyStableIdentity,
      } as never,
      "backend:acme.com",
      "",
    ) as SenderTrustManager & {
      normalizeResolvedTrust(
        target: PinStore,
        verificationStatus: "verified",
        rawAddress: string,
        fromDID: string,
        fromStableID: string,
        toDID: undefined,
        toStableID: undefined,
        rotationAnnouncement: undefined,
        replacementAnnouncement: undefined,
        verificationAddress: string,
        resolvedMetadata: unknown,
      ): Promise<{ status: string | undefined; stored: boolean }>;
    };
    const context = { pinStore: store, fromDID: identity.did, verificationAddress: address };

    const firstPrepared = await trust.resolveTrustMetadata(
      "verified", address, stableID, undefined, undefined, context,
    );
    const secondPrepared = await trust.resolveTrustMetadata(
      "verified", address, stableID, undefined, undefined, context,
    );
    // Both verifications were seeded from the legacy pin anchor.
    expect(seeds).toEqual([expect.objectContaining({ seq: 1 }), expect.objectContaining({ seq: 1 })]);
    expect(store.pins.get(stableID)?.log_seq).toBe(1);

    const first = await trust.normalizeResolvedTrust(
      store, "verified", address, identity.did, stableID, undefined, undefined,
      undefined, undefined, address, firstPrepared,
    );
    expect(first).toEqual({ status: "verified", stored: true, keyFrom: { registryURL } });
    // The first evidence carries the anchor into the registry's checkpoint.
    expect(store.receivedIdentityCheckpoint(registryURL, stableID)).toMatchObject({ seq: 2, entryHash: "b".repeat(64) });
    expect(store.pins.get(stableID)?.log_seq).toBeUndefined();

    const stale = await trust.normalizeResolvedTrust(
      store, "verified", address, identity.did, stableID, undefined, undefined,
      undefined, undefined, address, secondPrepared,
    );
    // The second was seeded from the anchor the first replaced: stale.
    expect(stale).toEqual({ status: "verification_stale", stored: false, moved: true });
    expect(store.receivedIdentityCheckpoint(registryURL, stableID)).toMatchObject({ seq: 2, entryHash: "b".repeat(64) });
  });

  test("surfaces stale verifier cache honestly instead of claiming identity mismatch", async () => {
    const { did } = await didFromSeed(17);
    const stableID = "did:aw:freshAlice";
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: vi.fn(async () => ({ outcome: "STALE_CACHE" })),
        resolveIdentity: vi.fn(async () => ({
          did,
          stableID,
          address: "acme.com/alice",
          controllerDid: "did:key:zcontroller",
          custody: "self",
          identityScope: "global",
        })),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      new PinStore(),
      "verified",
      "acme.com/alice",
      did,
      stableID,
      undefined,
    );

    expect(result.status).toBe("verification_stale");
    expect(result.stored).toBe(false);
  });

  test("degrades without creating a TOFU pin when public-address resolution fails", async () => {
    const { did } = await didFromSeed(10);
    const stableID = "did:aw:test";
    const store = new PinStore();
    const trust = new SenderTrustManager(
      { get: vi.fn() } as never,
      {
        verifyStableIdentity: vi.fn(async () => ({ outcome: "OK_DEGRADED" })),
        resolveIdentity: vi.fn(async () => {
          throw new Error("registry unavailable");
        }),
      } as never,
      "backend:acme.com",
      "",
    );

    const result = await trust.normalizeTrust(
      store,
      "verified",
      "acme.com/alice",
      did,
      stableID,
      undefined,
      undefined,
      undefined,
      undefined,
      "acme.com/alice",
    );

    expect(result.status).toBe("verification_stale");
    expect(result.stored).toBe(false);
    expect(store.pins.size).toBe(0);
    expect(store.addresses.size).toBe(0);
  });
});
