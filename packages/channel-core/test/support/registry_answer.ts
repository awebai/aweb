import type { StableIdentityVerification } from "../../src/identity/registry.js";

export const answeringRegistry = "https://registry.example";

/**
 * verifyStableIdentity of a registry that knows the present key of each ID, as
 * the resolver answers: verified with the log's head for that key, a mismatch
 * for any other, and unread for an ID that it is not given.
 */
export function registryOf(keys: Record<string, string>, registryURL = answeringRegistry) {
  return async (_address: string, stableID: string, expected: string): Promise<StableIdentityVerification> => {
    const currentDidKey = keys[stableID];
    if (!currentDidKey) return { outcome: "OK_DEGRADED", registryURL };
    if (currentDidKey !== expected) return { outcome: "HARD_ERROR", currentDidKey, registryURL, error: "registry key does not match the signed current key" };
    return { outcome: "OK_VERIFIED", currentDidKey, registryURL,
      verifiedHead: { seq: 1, entryHash: "a".repeat(64), stateHash: "b".repeat(64), currentDidKey, fetchedAt: 1 } };
  };
}

/** verifyAtHome of a home that cannot be read. */
export const silentHome = async (): Promise<StableIdentityVerification> => ({ outcome: "OK_DEGRADED", registryURL: answeringRegistry, claimedAddress: "unread" });
