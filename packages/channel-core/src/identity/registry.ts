import { escapeJSONString as escapeJSON } from "./canonical.js";
import { verifyBytes } from "./signature_wire.js";
import { decodeIdChain, keyResponseIdTree, type IdChain, type IdTreeEnrollment } from "./id_certificates.js";
import { canonicalJSONValue } from "./canonical.js";
import { idStatusRequest, verifyIdChain, type IdSubject } from "./id_verification.js";
import { IdStatusClient } from "./id_status.js";
import * as dns from "node:dns/promises";
import { isIP } from "node:net";
import { sha256 } from "@noble/hashes/sha2.js";
import { getDomain } from "tldts";
import { computeStableID, extractPublicKey } from "./did.js";
import { decodeRawStdBase64 } from "./base64.js";
import { KeptAnswers } from "./kept_answers.js";
import { Pieces } from "./listening.js";
import { answered, NotAsked, RegistryReads } from "./registry_reads.js";
import { readBoundedJSON, readSafeErrorExcerpt } from "../api/response.js";

export const DEFAULT_AWID_REGISTRY_URL = "https://api.awid.ai";

const REGISTRY_DISCOVERY_TTL_MS = 15 * 60 * 1000;
const REGISTRY_ADDRESS_TTL_MS = 5 * 60 * 1000;
const REGISTRY_KEY_TTL_MS = 15 * 60 * 1000;
/** One read per sender per interval that a disagreeing cached answer may
 * force (docs/trust-model.md, bounded refetch). */
const FAILED_DOMAINS_MAX = 256;
/** About what a resolver takes with nothing in it. */
const RESOLVER_BYTES = 4 * 1024;
/** How old an answer may be to say whether an ID is enrolled. */
const ENROLLMENT_MAX_AGE_MS = 60_000;
/** A log that does not verify is not checked again for this long. */
const BAD_LOG_MS = 30_000;
/** So many entries of a log are checked in one go, about 50 ms. */
const LOG_PIECE = 8;
const DATED_AHEAD_MAX_MS = 5 * 60_000;
const DATED_AHEAD = "the sender's key history has an entry dated ahead of this clock";
const REGISTRY_FORCED_READ_INTERVAL_MS = 30 * 1000;
/** How long before its use a key read that began at a mail's event may have
 * begun. An older one is dropped, and the mail's own read runs. */
const EARLY_KEY_READ_MAX_AGE_MS = 5 * 1000;

export interface DomainAuthority {
  controllerDid: string;
  registryURL: string;
  dnsName: string;
  inherited: boolean;
}

export interface DidKeyEvidence {
  seq: number;
  operation: string;
  previous_did_key?: string | null;
  new_did_key: string;
  prev_entry_hash?: string | null;
  entry_hash: string;
  state_hash: string;
  authorized_by: string;
  signature: string;
  timestamp: string;
}

export interface DidKeyResolution {
  id_tree?: unknown;
  did_aw: string;
  current_did_key: string;
  log_head?: DidKeyEvidence | null;
}

/**
 * The key read of one mail's sender, begun at the mail's event, beside the
 * inbox read (RegistryResolver.startReceivedKeyRead). It is the request that
 * verifyReceivedIdentity makes for that mail, begun sooner, and no other.
 * Nothing of it reaches a cache before a check takes it, and one check takes it:
 * a second check reads again.
 */
export class EarlyReceivedKeyRead {
  private taken = false;
  constructor(
    private readonly teamID: string,
    private readonly stableID: string,
    /** When the request began, by the resolver's clock. */
    private readonly startedAt: number,
    /** It rejects when the read fails, as the read in the check does. */
    private readonly answer: Promise<EarlyKeyAnswer>,
  ) {}

  /**
   * The read, for the first check that asks, when it is that check's own: the
   * same team and sender, begun at most EARLY_KEY_READ_MAX_AGE_MS before.
   */
  take(teamID: string, stableID: string, now: number): Promise<EarlyKeyAnswer> | undefined {
    if (this.taken) return undefined;
    this.taken = true;
    const age = now - this.startedAt;
    return teamID === this.teamID && stableID === this.stableID && age >= 0 && age <= EARLY_KEY_READ_MAX_AGE_MS
      ? this.answer
      : undefined;
  }
}

interface EarlyKeyAnswer {
  registryURL: string;
  response: DidKeyResolution;
  /** When the registry's answer was read. */
  readAt: number;
}

export type StableIdentityOutcome =
  | "OK_VERIFIED"
  | "OK_DEGRADED"
  | "STALE_CACHE"
  | "HARD_ERROR";

/** An enrollment, and when the registry gave it. */
export interface ReadEnrollment extends IdTreeEnrollment { readAt: number }

export interface StableIdentityVerification {
  /** What the answer that gave the key says of the ID's enrollment. */
  enrollment?: ReadEnrollment;
  outcome: StableIdentityOutcome;
  currentDidKey?: string;
  error?: string;
  /**
   * The log head this verification established, carried out so the caller can
   * persist it as an anti-rollback checkpoint alongside the pin
   * (default-aajc.8). Set when outcome is OK_VERIFIED, and when it is a
   * HARD_ERROR only because the verified current key is not the expected one.
   */
  verifiedHead?: VerifiedLogHead;
  /** The registry that was asked for the key; a checkpoint belongs to it. */
  registryURL?: string;
  /**
   * That registry was not silent, and there is nothing that counts for a key: it
   * has no such ID, refused the question, or dates an entry ahead of the reader's
   * clock; or it was not asked, since a limit was used up. Without it, an outcome
   * that is not verified means that it was asked and could not be read.
   */
  countsForNone?: boolean;
  /**
   * The registry of the claimed address could not say whose it is now ("unread"),
   * or said another's before ("anothers"); the ID's home was asked all the same.
   */
  claimedAddress?: "unread" | "anothers";
}

/** The one registry that a reader takes an ID's key from, and the state it accepted there (docs/trust-model.md). */
export interface IdentityHome {
  registryURL: string;
  head: VerifiedLogHead;
}

/** The caller's persisted checkpoint for an identity at one registry. */
export type CheckpointLookup = (registryURL: string) => VerifiedLogHead | undefined;

/** A verified log head is one registry's view of an identity. */
function registryKey(registryURL: string, stableID: string): string {
  return `${registryURL.trim().replace(/\/+$/, "")}|${stableID.trim()}`;
}

export interface ResolvedRegistryIdentity {
  did: string;
  stableID: string;
  address: string;
  controllerDid: string;
  custody: "self";
  identityScope: "global";
}

function pathSafeSegment(value: string): string {
  return encodeURIComponent(value).replace(/%3A/gi, ":");
}

export interface VerifiedLogHead {
  seq: number;
  entryHash: string;
  stateHash: string;
  currentDidKey: string;
  fetchedAt: number;
}

export function isValidDidLogSequence(seq: number): boolean {
  return Number.isSafeInteger(seq) && seq >= 1;
}

interface AddressResponse {
  address_id: string;
  domain: string;
  name: string;
  did_aw: string;
  current_did_key: string;
  created_at: string;
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

export type ResolveTxt = (hostname: string) => Promise<string[][]>;

interface RegistryResolverOptions {
  /** The identity's selected registry: pinned for the domain of its address, and
   * asked for a domain whose look-up answers and names none. */
  fallbackRegistryURL?: string;
  identityAddress?: string;
  /** The reader's team. Its domain is the reader's own when it has no address. */
  teamID?: string;
  /** The registry the reader's home pins for its team: asked for its members
   * with no look-up, and in fallbackRegistryURL's place when there is none. */
  teamRegistryURL?: string;
  /** The registry a missing _awid record or an omitted registry= selects:
   * DEFAULT_AWID_REGISTRY_URL when undefined. null is the clean client's
   * rule (aweb-cli.md §3): such a domain names no registry, only
   * fallbackRegistryURL stands in, and DEFAULT_AWID_REGISTRY_URL, frozen for
   * that client, is refused wherever it is named. */
  defaultRegistryURL?: string | null;
}

/** The clean client's registry for authority (aweb-cli.md §3): the one its
 * record names, else the selected fallback; never the frozen former default. */
export function selectedRegistryAuthority(authority: DomainAuthority, fallbackRegistryURL: string): DomainAuthority {
  const named = authority.registryURL;
  if (named) {
    if (isFrozenRegistry(named)) {
      throw new Error(`${authority.dnsName} names the frozen registry ${named}`);
    }
    return authority;
  }
  if (!fallbackRegistryURL) {
    throw new Error(`${authority.dnsName}: no registry is selected: the record names none, and none was chosen`);
  }
  return { ...authority, registryURL: fallbackRegistryURL };
}

function isFrozenRegistry(origin: string): boolean {
  return canonicalServerOrigin(origin) === canonicalServerOrigin(DEFAULT_AWID_REGISTRY_URL);
}

export class RegistryResolver {
  readonly idStatus: IdStatusClient;
  private readonly registryCache: Map<string, CacheEntry<DomainAuthority>>;
  private readonly addressCache: Map<string, CacheEntry<{ registryURL: string; response: AddressResponse }>>;
  /** By registry and ID: one registry's answer is not another's. */
  private readonly keyCache: Map<string, CacheEntry<DidKeyResolution>>;
  private readonly headCache: Map<string, VerifiedLogHead>;
  private readonly receivedRegistries: Map<string, RegistryResolver>;
  private readonly reads: RegistryReads;
  /** The last read a disagreeing cached answer forced, per sender address or key. */
  private readonly forcedReads: Map<string, { at: number; failed: boolean }>;
  private readonly fallbackRegistryURL: string;
  private readonly teamRegistryURL: string;
  /** Asked at ownRegistryURL with no look-up. */
  private readonly ownDomain: string;
  private readonly ownRegistryURL: string;
  /** The domains whose failed look-up was reported, until one answers. */
  private readonly failedDomains: Map<string, true>;
  /** By ID and the log itself: one that does not verify, which is not checked again at once. */
  private readonly badLogs: Map<string, { at: number; error: string }>;
  private readonly defaultRegistryURL: string | null;

  constructor(
    fetchImpl: typeof fetch = fetch,
    resolveTxtImpl: ResolveTxt = dns.resolveTxt,
    private readonly now: () => number = () => Date.now(),
    private readonly options?: RegistryResolverOptions,
    /** Of the resolver that this one reads for. */
    reads?: RegistryReads,
  ) {
    this.defaultRegistryURL = options?.defaultRegistryURL === undefined ? DEFAULT_AWID_REGISTRY_URL : options.defaultRegistryURL;
    const selected = (value: string | undefined) => {
      const registryURL = value?.trim() ? canonicalServerOrigin(value) : "";
      if (this.defaultRegistryURL === null && registryURL && isFrozenRegistry(registryURL)) {
        throw new Error(`the selected registry ${registryURL} is the frozen registry`);
      }
      return registryURL;
    };
    this.teamRegistryURL = selected(options?.teamRegistryURL);
    this.fallbackRegistryURL = selected(options?.fallbackRegistryURL) || this.teamRegistryURL;
    const own = new Set([this.teamRegistryURL, this.fallbackRegistryURL].filter(Boolean).map((url) => new URL(url).origin));
    this.reads = reads ?? new RegistryReads(fetchImpl, resolveTxtImpl, now, own);
    const { kept } = this.reads;
    this.registryCache = kept.map();
    this.addressCache = kept.map();
    this.keyCache = kept.map();
    this.headCache = kept.map();
    this.receivedRegistries = kept.map(() => RESOLVER_BYTES);
    this.forcedReads = kept.map();
    this.failedDomains = new KeptAnswers(FAILED_DOMAINS_MAX).map();
    this.badLogs = kept.map();
    // Who answers for a sender is asked only of one who came out verified, and
    // from a time of its own: strangers who do not use up none of it.
    const accountability = new RegistryReads(fetchImpl, resolveTxtImpl, now, own);
    this.idStatus = new IdStatusClient(accountability.fetch, accountability.resolveTxt, now, {
      defaultRegistryURL: this.defaultRegistryURL,
      fallbackRegistryURL: this.fallbackRegistryURL,
    });
    const identityAddress = (options?.identityAddress || "").trim();
    const splitIdentityAddress = identityAddress ? splitRegistryAddress(identityAddress) : null;
    if (identityAddress && !splitIdentityAddress) {
      throw new Error("identity address must be domain/name");
    }
    this.ownDomain = splitIdentityAddress?.domain || canonicalizeDomain(teamNamespace(options?.teamID || ""));
    this.ownRegistryURL = (!splitIdentityAddress && this.teamRegistryURL) || this.fallbackRegistryURL;
  }

  async verifyStableIdentity(
    address: string,
    stableID: string,
    expectedCurrentDidKey: string = "",
    home?: IdentityHome,
    checkpointFor?: CheckpointLookup,
  ): Promise<StableIdentityVerification> {
    const split = splitRegistryAddress(address);
    if (!split || !stableID.trim()) {
      return { outcome: "OK_DEGRADED" };
    }

    let resolvedAddress: { registryURL: string; response: AddressResponse };
    try {
      resolvedAddress = await this.resolveAddress(split.domain, split.name);
    } catch (error) {
      if (home && !answered(error)) return this.verifyAtHome(stableID, expectedCurrentDidKey, home, "unread");
      return { outcome: "OK_DEGRADED", error: String(error), countsForNone: answered(error) };
    }

    if (resolvedAddress.response.did_aw !== stableID) {
      const readKey = `address:${split.domain}/${split.name}`;
      const claim = this.claimForcedRead(readKey);
      const notReadAgain = (error: string) => (home ? this.verifyAtHome(stableID, expectedCurrentDidKey, home, "anothers")
        : { outcome: "STALE_CACHE", error, countsForNone: true, claimedAddress: "anothers" } as const);
      if (!claim.allowed && claim.lastFailed) return notReadAgain("registry address could not be read again in this interval");
      if (claim.allowed) {
        try {
          resolvedAddress = await this.resolveAddress(split.domain, split.name, true);
          this.recordForcedRead(readKey);
        } catch (error) {
          this.recordForcedRead(readKey, error);
          return notReadAgain(String(error));
        }
      }
      if (resolvedAddress.response.did_aw !== stableID) {
        return { outcome: "HARD_ERROR", error: "registry address did:aw mismatch" };
      }
    }

    // The address's registry has said whose the address is. Which key that ID
    // has, its home says; without one, this registry. The state accepted there
    // seeds the anchor (seeding only advances).
    const registryURL = home?.registryURL ?? resolvedAddress.registryURL;
    if (home) this.reads.asHome(registryURL, stableID);
    const checkpoint = home?.head ?? checkpointFor?.(registryURL);
    if (checkpoint) this.seedVerifiedHead(registryURL, stableID, checkpoint);
    return { ...await this.verifyStableIdentityAtRegistry(registryURL, stableID, expectedCurrentDidKey), registryURL };
  }

  /** The key of stableID at its home, while the registry of the claimed address cannot say whose that is. */
  async verifyAtHome(
    stableID: string, expectedCurrentDidKey: string, { registryURL, head }: IdentityHome, claimedAddress: "unread" | "anothers",
  ): Promise<StableIdentityVerification> {
    this.reads.asHome(registryURL, stableID);
    this.seedVerifiedHead(registryURL, stableID, head);
    return { ...await this.verifyStableIdentityAtRegistry(registryURL, stableID, expectedCurrentDidKey), registryURL, claimedAddress };
  }

  /**
   * Whether a cached answer that disagrees with a signed message may be read
   * again from the registry now: once per REGISTRY_FORCED_READ_INTERVAL_MS for
   * that sender. When it may not, lastFailed says whether the read that used
   * the interval failed; the cache then still holds the older answer.
   */
  private claimForcedRead(key: string): { allowed: boolean; lastFailed: boolean } {
    const now = this.now();
    const last = this.forcedReads.get(key);
    if (last && now - last.at < REGISTRY_FORCED_READ_INTERVAL_MS) {
      return { allowed: false, lastFailed: last.failed };
    }
    this.forcedReads.set(key, { at: now, failed: false });
    return { allowed: true, lastFailed: false };
  }

  /** How a claimed read ended. One that was not asked used nothing: it is asked when there is time. */
  private recordForcedRead(key: string, error?: unknown): void {
    const read = this.forcedReads.get(key);
    if (error instanceof NotAsked) this.forcedReads.delete(key);
    else if (read) this.forcedReads.set(key, { ...read, failed: error !== undefined });
  }

  /** An addressless sender's key is read at the registry their presented ID
   * chain selects when that registry's status evidence verifies the chain for
   * this exact sender and key, otherwise at the selected delivery team's
   * (docs/identity-messaging-contract.md, "Received global senders without an
   * address"; aweb-adyx.43.2). Each registry has independent key/log caches;
   * no address is manufactured. An ID that has a home is read there, whatever a
   * chain names. */
  async verifyReceivedIdentity(
    teamID: string, stableID: string, did: string, home?: IdentityHome, idChain?: unknown, early?: EarlyReceivedKeyRead,
  ): Promise<StableIdentityVerification> {
    try {
      // With a home, the team's registry matters only for a read that began there.
      const teamRegistryURL = home && !early ? "" : await this.teamRegistry(teamID).catch((error) => {
        if (home) return "";
        throw error;
      });
      const registryURL = home?.registryURL ?? await this.senderChainRegistry(teamRegistryURL, idChain, stableID, did);
      if (registryURL === null) throw new Error("the domain of the sender's ID chain could not be looked up, or the registry it names does not verify the chain");
      let scoped = this.receivedRegistries.get(registryURL);
      if (!scoped) {
        scoped = new RegistryResolver(undefined, undefined, this.now, { defaultRegistryURL: this.defaultRegistryURL }, this.reads);
        this.receivedRegistries.set(registryURL, scoped);
      }
      if (home) {
        this.reads.asHome(registryURL, stableID);
        scoped.seedVerifiedHead(registryURL, stableID, home.head);
      }
      // A read that began at this mail's event is this check's own fresh read.
      // One for another sender or team, or one that began too long ago, is not.
      // It was read at the team's registry, so only a check that reads there
      // takes it: another registry, a home or one that the sender's ID chain
      // selects, is read anew, and the team's read, also one that failed,
      // decides nothing there.
      const taken = early?.take(teamID, stableID, this.now());
      const answer = registryURL === teamRegistryURL ? taken : undefined;
      return { ...await scoped.verifyStableIdentityAtRegistry(registryURL, stableID, did, true, answer), registryURL };
    } catch (error) {
      return { outcome: "OK_DEGRADED", error: String(error) };
    }
  }

  /**
   * Begin, at a mail's event, the fresh key read that verifyReceivedIdentity
   * makes for that mail's sender, so that it runs beside the inbox read and not
   * after it. The same request to the same registry, with no cache; it writes
   * nothing here. The event that names the sender is not authority: the check
   * still runs on the message, and takes this read only for that sender.
   */
  startReceivedKeyRead(teamID: string, stableID: string): EarlyReceivedKeyRead | undefined {
    if (!stableID.startsWith("did:aw:")) return undefined;
    const startedAt = this.now();
    const answer = (async (): Promise<EarlyKeyAnswer> => {
      const registryURL = await this.teamRegistry(teamID);
      const response = await this.readDidKey(registryURL, stableID, true, true);
      return { registryURL, response, readAt: this.now() };
    })();
    // A read that no check takes must not end the process when it fails.
    answer.catch(() => {});
    return new EarlyReceivedKeyRead(teamID, stableID, startedAt, answer);
  }

  /** The registry of a delivery team: the one the home pins for its own team, else by the team's domain. */
  private async teamRegistry(teamID: string): Promise<string> {
    const domain = teamNamespace(teamID);
    if (!domain) throw new Error("invalid delivery team");
    if (this.teamRegistryURL && teamID === this.options?.teamID) return this.teamRegistryURL;
    return (await this.discoverRegistry(domain)).replace(/\/+$/, "");
  }

  /** The registry a presented ID chain selects for an addressless sender, the
   * team's registry when it selects none, or null when the selection decides
   * nothing. The chain's domain is a lookup hint: its own _awid record, read
   * independently of the team's pin, names the registry, and a registry other
   * than the team's is used only when its status evidence verifies the chain
   * for this sender and key, as the server's selected_id_registry requires.
   * The team's registry is never asked in place of a selection that fails, nor
   * of a domain that cannot be looked up: the first registry stays the ID's home. */
  private async senderChainRegistry(teamRegistryURL: string, idChain: unknown, stableID: string, did: string): Promise<string | null> {
    if (idChain === undefined || idChain === null) return teamRegistryURL;
    let chain: IdChain;
    try {
      const decoded = decodeIdChain(new TextEncoder().encode(canonicalJSONValue(idChain, "invalid chain")));
      if (!decoded.ok) return teamRegistryURL;
      chain = decoded.value;
    } catch { return teamRegistryURL; }
    const subject: IdSubject = { id: stableID, did_key: did, team_member_did_aw: null, team_member_did_key: null };
    const plan = idStatusRequest(chain, subject);
    if (plan.lookup !== "status") return teamRegistryURL;
    const domain = plan.request.domain;
    let authority: DomainAuthority;
    try {
      authority = await discoverAuthoritativeRegistry(domain, this.reads.resolveTxt, null);
    } catch { return null; }
    // No record, or one that names no registry: the chain selects nothing.
    if (!authority.registryURL) return teamRegistryURL;
    if (isFrozenRegistry(authority.registryURL)) return null;
    let selected: string;
    try { selected = canonicalServerOrigin(authority.registryURL); } catch { return null; }
    if (selected === canonicalServerOrigin(teamRegistryURL)) return teamRegistryURL;
    if (!authority.controllerDid) return null;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await this.reads.fetch(`${selected}/v1/id-certificates/status`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(plan.request),
        redirect: "error", signal: controller.signal,
      });
      if (!response.ok) return null;
      const status = await readBoundedJSON(response);
      if (!status || typeof status !== "object" || Array.isArray(status)) return null;
      const evidence = {
        status: status as Record<string, unknown>, age_seconds: 0,
        namespace_authority: { domain, dns_name: authority.dnsName, inherited: authority.inherited, controller_key: authority.controllerDid },
      };
      return verifyIdChain(chain, subject, evidence).identity_valid === true ? selected : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Whether stableID is enrolled. Key and enrollment come from one answer
   * (docs/id-certificates.md), so the one that proved the key did says it, for a
   * minute; older, or without it, that same registry is asked again. No other
   * registry's word counts, nor an older one of its own.
   */
  async enrollmentAt(registryURL: string, stableID: string, did: string, proved?: ReadEnrollment): Promise<IdTreeEnrollment> {
    const age = this.now() - (proved?.readAt ?? NaN);
    if (proved && age >= 0 && age <= ENROLLMENT_MAX_AGE_MS) return { state: proved.state, domain: proved.domain };
    try {
      const answer = await this.resolveDidKey(registryURL, stableID, true);
      if (answer.did_aw === stableID && answer.current_did_key === did) return keyResponseIdTree(answer);
    } catch { /* A registry that cannot be read says nothing. */ }
    return { state: "unknown", domain: null };
  }

  private async verifyStableIdentityAtRegistry(
    registryURL: string, stableID: string, expectedCurrentDidKey: string, fresh = false,
    early?: Promise<EarlyKeyAnswer>,
  ): Promise<StableIdentityVerification> {
    let resolution: DidKeyResolution;
    try {
      resolution = await this.resolveDidKey(registryURL, stableID, fresh, early);
    } catch (error) {
      return { outcome: "OK_DEGRADED", error: String(error), countsForNone: answered(error) || error instanceof NotAsked };
    }
    const expectedKey = expectedCurrentDidKey.trim();
    if (expectedKey && resolution.current_did_key !== expectedKey && !fresh) {
      const readKey = `key:${registryURL}|${stableID}`;
      const claim = this.claimForcedRead(readKey);
      if (!claim.allowed && claim.lastFailed) {
        return {
          outcome: "STALE_CACHE",
          currentDidKey: resolution.current_did_key,
          error: "registry key could not be read again in this interval",
        };
      }
      if (claim.allowed) {
        const staleKey = resolution.current_did_key;
        try {
          resolution = await this.resolveDidKey(registryURL, stableID, true);
          this.recordForcedRead(readKey);
        } catch (error) {
          this.recordForcedRead(readKey, error);
          return { outcome: "STALE_CACHE", currentDidKey: staleKey, error: String(error), countsForNone: answered(error) || error instanceof NotAsked };
        }
      }
    }
    if (resolution.did_aw !== stableID) {
      return { outcome: "HARD_ERROR", error: "registry key did:aw mismatch" };
    }
    if (resolution.log_head && datedAhead(resolution.log_head, this.now())) {
      return { outcome: "OK_DEGRADED", error: DATED_AHEAD, countsForNone: true };
    }
    const kept = this.keyCache.get(registryKey(registryURL, stableID));
    const readAt = kept?.value === resolution ? kept.expiresAt - REGISTRY_KEY_TTL_MS : this.now();
    const verified = await this.verifyCurrentKey(registryURL, stableID, resolution);
    // A key counts only with a log that verifies, also against the message.
    return verified.outcome === "OK_VERIFIED" && expectedKey && resolution.current_did_key !== expectedKey
      ? { ...verified, outcome: "HARD_ERROR", error: "registry key does not match the signed current key" }
      : { ...verified, enrollment: { ...keyResponseIdTree(resolution), readAt } };
  }

  /** The key that a registry gives for stableID, by the head it gives with it or by the whole log. */
  private async verifyCurrentKey(registryURL: string, stableID: string, resolution: DidKeyResolution): Promise<StableIdentityVerification> {

    const cached = this.headCache.get(registryKey(registryURL, stableID));
    const verification = verifyDidKeyResolution(resolution, cached, this.now());
    if (verification.outcome === "OK_VERIFIED" && verification.nextHead) {
      this.headCache.set(registryKey(registryURL, stableID), verification.nextHead);
    }
    // An unanchored seq>1 head (first contact or a seq gap) degrades; recover by
    // anchoring the full log to genesis, matching the Go resolver.
    if (verification.outcome === "OK_DEGRADED" && !verification.error) {
      return this.verifyStableIdentityViaFullLog(
        registryURL,
        stableID,
        resolution.current_did_key,
      );
    }
    return {
      outcome: verification.outcome,
      currentDidKey: resolution.current_did_key,
      error: verification.error,
      verifiedHead: verification.nextHead,
    };
  }

  /**
   * Install a previously verified log head as the anti-rollback anchor for
   * stableID at registryURL. Callers restore it from the persisted checkpoint
   * so a restart does not forget which sequence was already verified — without
   * it a registry can serve a valid truncated prefix and roll a rotated identity
   * back to a retired key (default-aajc.8). Seeding never moves the anchor
   * backwards.
   */
  seedVerifiedHead(registryURL: string, stableID: string, head: VerifiedLogHead): void {
    const id = stableID.trim();
    if (!id || !head || !isValidDidLogSequence(head.seq) || !isLowerHex(head.entryHash.trim())) return;
    const key = registryKey(registryURL, id);
    const existing = this.headCache.get(key);
    if (existing && existing.seq >= head.seq) return;
    this.headCache.set(key, head);
  }

  private async verifyStableIdentityViaFullLog(
    registryURL: string,
    stableID: string,
    currentDidKey: string,
  ): Promise<StableIdentityVerification> {
    let log: CheckedLog;
    try {
      log = await this.readDidLog(registryURL, stableID);
    } catch (error) {
      return { outcome: "OK_DEGRADED", currentDidKey, error: String(error), countsForNone: answered(error) || error instanceof NotAsked };
    }
    const { entries, head, error } = log;
    if (error) {
      return { outcome: "HARD_ERROR", currentDidKey, error };
    }
    if (entries.some((entry) => datedAhead(entry, this.now()))) {
      return { outcome: "OK_DEGRADED", error: DATED_AHEAD, countsForNone: true };
    }
    if (!head) {
      return { outcome: "OK_DEGRADED", currentDidKey, error: "missing verified audit log head" };
    }
    if (head.currentDidKey.trim() !== currentDidKey.trim()) {
      return { outcome: "HARD_ERROR", currentDidKey, error: "audit log current did:key mismatch" };
    }
    // A log that verifies from genesis is still not acceptable if it contradicts
    // what we already verified: it must CONTAIN our checkpoint entry and extend
    // it. Otherwise a registry can serve a valid truncated prefix (rollback to a
    // retired key) or a valid fork that never included our entry
    // (default-aajc.8).
    const checkpoint = this.headCache.get(registryKey(registryURL, stableID));
    if (checkpoint) {
      if (head.seq < checkpoint.seq) {
        return { outcome: "HARD_ERROR", currentDidKey, error: "audit log behind verified checkpoint" };
      }
      if (!didLogContainsEntry(entries, checkpoint.seq, checkpoint.entryHash)) {
        return {
          outcome: "HARD_ERROR",
          currentDidKey,
          error: "audit log does not extend verified checkpoint",
        };
      }
    }
    this.headCache.set(registryKey(registryURL, stableID), head);
    return { outcome: "OK_VERIFIED", currentDidKey, verifiedHead: head };
  }

  /**
   * Every key that stableID has had by registryURL's own log, which must end in
   * current and hold the head that was verified. Undefined for one that
   * could not be read, does not verify, or moved on meanwhile.
   */
  async historyKeys(registryURL: string, stableID: string, current: string, verified?: VerifiedLogHead): Promise<string[] | undefined> {
    let log: CheckedLog;
    try {
      log = await this.readDidLog(registryURL, stableID);
    } catch {
      return undefined;
    }
    const { entries, head, error } = log;
    if (error || !head || entries.some((entry) => datedAhead(entry, this.now()))) return undefined;
    if (head.currentDidKey !== current || (verified && !didLogContainsEntry(entries, verified.seq, verified.entryHash))) return undefined;
    return entries.map((entry) => entry.new_did_key);
  }

  /** An ID's whole log, read and checked in the time of one question. */
  private async readDidLog(registryURL: string, stableID: string): Promise<CheckedLog> {
    return this.getJSON(
      registryURL,
      `/v1/did/${pathSafeSegment(stableID)}/log`,
      true,
      (answer): answer is DidKeyEvidence[] => Array.isArray(answer) && answer.length > 0 && answer.every((entry) => named(entry, "new_did_key", "entry_hash")),
      async (entries, signal) => {
        // What was found is kept with exactly what was checked: a log that is mended is another.
        const key = `${stableID} ${bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(entries))))}`;
        const bad = this.badLogs.get(key);
        if (bad && this.now() - bad.at < BAD_LOG_MS) return { entries, error: bad.error };
        const check = await checkDidLogInPieces(stableID, entries, this.now(), signal);
        if (check.error) this.badLogs.set(key, { at: this.now(), error: check.error });
        return { entries, ...check };
      },
    );
  }

  async resolveAddressIdentity(address: string): Promise<{ did: string; stableID: string }> {
    const identity = await this.resolveIdentity(address);
    return { did: identity.did, stableID: identity.stableID };
  }

  /**
   * Whose address it is, as its domain's registry says, and that ID's key there.
   * Without withKey the key is not read, and did is "": of a sender with a
   * permanent ID, the ID's home says the key (docs/trust-model.md).
   */
  async resolveIdentity(address: string, withKey = true): Promise<ResolvedRegistryIdentity> {
    const split = splitRegistryAddress(address);
    if (!split) {
      throw new Error(`invalid address ${address}`);
    }
    const authority = await this.discoverAuthority(split.domain);
    const resolvedAddress = await this.resolveAddress(split.domain, split.name);
    const holder = {
      stableID: resolvedAddress.response.did_aw, address: `${split.domain}/${split.name}`, controllerDid: authority.controllerDid,
      custody: "self", identityScope: "global",
    } as const;
    if (!withKey) return { did: "", ...holder };
    const resolution = await this.resolveDidKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw);
    if (resolution.did_aw !== resolvedAddress.response.did_aw) {
      throw new Error("registry key did:aw mismatch");
    }
    if (
      resolvedAddress.response.current_did_key.trim()
      && resolvedAddress.response.current_did_key !== resolution.current_did_key
    ) {
      throw new Error("registry address/key mismatch");
    }
    const verification = verifyDidKeyResolution(
      resolution,
      this.headCache.get(registryKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw)),
      this.now(),
    );
    if (verification.outcome === "HARD_ERROR") {
      throw new Error(verification.error || "invalid log head");
    }
    if (verification.outcome === "OK_VERIFIED" && verification.nextHead) {
      this.headCache.set(registryKey(resolvedAddress.registryURL, resolvedAddress.response.did_aw), verification.nextHead);
    }
    return { did: resolution.current_did_key, ...holder };
  }

  async discoverRegistry(domain: string): Promise<string> {
    return (await this.discoverAuthority(domain)).registryURL;
  }

  private async discoverAuthority(domain: string): Promise<DomainAuthority> {
    domain = canonicalizeDomain(domain);
    if (this.ownRegistryURL && domain === this.ownDomain) {
      return {
        controllerDid: "",
        registryURL: this.ownRegistryURL,
        dnsName: awidTXTName(domain),
        inherited: false,
      };
    }
    const cached = this.registryCache.get(domain);
    if (cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    // A look-up that failed is the answer: which registry speaks for the domain
    // is not known, and no other is asked in its place.
    let authority: DomainAuthority;
    try {
      authority = await discoverAuthoritativeRegistry(domain, this.reads.resolveTxt, this.defaultRegistryURL);
      this.failedDomains.delete(domain);
    } catch (error) {
      if (!this.failedDomains.has(domain)) {
        // One that is forgotten is at worst named once more.
        this.failedDomains.set(domain, true);
        console.error(`aweb: the registry of ${quoted(domain)} could not be looked up, so its senders cannot be checked now: ${quoted(error instanceof Error ? error.message : String(error))}`);
      }
      throw error;
    }
    const resolvedAuthority = this.defaultRegistryURL === null
      ? selectedRegistryAuthority(authority, this.fallbackRegistryURL)
      : !authority.controllerDid && this.fallbackRegistryURL
        ? { ...authority, registryURL: this.fallbackRegistryURL }
        : authority;
    this.registryCache.set(domain, {
      value: resolvedAuthority,
      expiresAt: this.now() + REGISTRY_DISCOVERY_TTL_MS,
    });
    return resolvedAuthority;
  }

  private async resolveAddress(domain: string, name: string, fresh = false): Promise<{ registryURL: string; response: AddressResponse }> {
    const key = `${domain}/${name}`;
    const cached = this.addressCache.get(key);
    if (!fresh && cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    const registryURL = await this.discoverRegistry(domain);
    const response = await this.getJSON<AddressResponse>(
      registryURL,
      `/v1/namespaces/${pathSafeSegment(domain)}/addresses/${pathSafeSegment(name)}`,
      fresh,
      (answer): answer is AddressResponse => named(answer, "did_aw"),
    );
    const value = { registryURL, response };
    this.addressCache.set(key, { value, expiresAt: this.now() + REGISTRY_ADDRESS_TTL_MS });
    return value;
  }

  private async resolveDidKey(
    registryURL: string, stableID: string, fresh = false, early?: Promise<EarlyKeyAnswer>,
  ): Promise<DidKeyResolution> {
    const cached = this.keyCache.get(registryKey(registryURL, stableID));
    if (!fresh && cached && this.now() <= cached.expiresAt) {
      return cached.value;
    }
    if (fresh && early) {
      // The fresh read of this check, begun at the mail's event. Its failure is
      // this read's failure. Its answer enters the cache with the time at which
      // the registry gave it, so its age is its true age.
      const answer = await early;
      if (answer.registryURL === registryURL) {
        this.keyCache.set(registryKey(registryURL, stableID), { value: answer.response, expiresAt: answer.readAt + REGISTRY_KEY_TTL_MS });
        return answer.response;
      }
    }
    const response = await this.readDidKey(registryURL, stableID, fresh);
    this.keyCache.set(registryKey(registryURL, stableID), {
      value: response,
      expiresAt: this.now() + REGISTRY_KEY_TTL_MS,
    });
    return response;
  }

  /** Alone: a read that another check may not join, since how old it may be is its taker's rule. */
  private readDidKey(registryURL: string, stableID: string, fresh: boolean, alone = false): Promise<DidKeyResolution> {
    return this.getJSON(registryURL, `/v1/did/${pathSafeSegment(stableID)}/key`, fresh,
      (answer): answer is DidKeyResolution => named(answer, "did_aw", "current_did_key"), async (answer) => answer, alone);
  }

  /** An answer that names nobody, or cannot be parsed, is none: the registry then could not be read. */
  private getJSON<T>(baseURL: string, path: string, bypassCache: boolean, says: (answer: unknown) => answer is T): Promise<T>;
  /** What check makes of the answer, in the time of the question. */
  private getJSON<T, C>(baseURL: string, path: string, bypassCache: boolean, says: (answer: unknown) => answer is T, check: (answer: T, signal: AbortSignal) => Promise<C>, alone?: boolean): Promise<C>;
  private getJSON<T, C>(
    baseURL: string, path: string, bypassCache: boolean, says: (answer: unknown) => answer is T, check?: (answer: T, signal: AbortSignal) => Promise<C>, alone = false,
  ): Promise<T | C> {
    const headers = { Accept: "application/json", ...(bypassCache ? { "Cache-Control": "no-cache" } : {}) };
    return this.reads.read<T | C>(`${baseURL.replace(/\/+$/, "")}${path}`, headers, async (response, signal) => {
      if (!response.ok) {
        // The status lets trust tell a registry's definitive "no such
        // identity" (404) from a registry that could not answer.
        throw Object.assign(
          new Error(await readSafeErrorExcerpt(response).catch(() => `${response.status}`)),
          { statusCode: response.status },
        );
      }
      let answer: unknown;
      try { answer = await readBoundedJSON(response); } catch { answer = undefined; }
      if (!isText(answer) || !says(answer)) throw new Error(`${new URL(baseURL).origin} gave an answer that names nobody`);
      return check ? check(answer, signal) : answer;
    }, alone);
  }
}

/** Whether every string of an answer is text: half of a surrogate pair is broken, as bytes that are no text are. */
function isText(answer: unknown): boolean {
  if (typeof answer === "string") return !/\p{Surrogate}/u.test(answer);
  return typeof answer !== "object" || answer === null || Object.entries(answer).every(([name, value]) => isText(name) && isText(value));
}

/** Whether an answer is an object that has text in each of these fields. */
function named(answer: unknown, ...fields: string[]): boolean {
  return typeof answer === "object" && answer !== null
    && fields.every((field) => typeof (answer as Record<string, unknown>)[field] === "string" && (answer as Record<string, string>)[field].trim() !== "");
}

/** defaultRegistryURL is what a missing record or an omitted registry=
 * selects; null selects none (registryURL ""), the clean client's rule. */
export async function discoverAuthoritativeRegistry(
  domain: string,
  resolveTxtImpl: ResolveTxt = dns.resolveTxt,
  defaultRegistryURL: string | null = DEFAULT_AWID_REGISTRY_URL,
): Promise<DomainAuthority> {
  const canonical = canonicalizeDomain(domain);
  const candidates = candidateDomainsForLookup(canonical);
  for (const candidate of candidates) {
    const qname = awidTXTName(candidate);
    let records: string[][];
    try {
      records = await resolveTxtImpl(qname);
    } catch (error) {
      if (isTxtNotFound(error)) {
        continue;
      }
      throw error;
    }
    const awidRecords = records
      .map((parts) => parts.join("").trim())
      .filter((record) => record.startsWith("awid="));
    if (awidRecords.length === 0) {
      continue;
    }
    if (awidRecords.length > 1) {
      throw new Error(`multiple awid TXT records found at ${qname}`);
    }
    const authority = parseAwidTXTRecord(awidRecords[0], qname, defaultRegistryURL);
    return {
      ...authority,
      inherited: candidate !== canonical,
    };
  }
  return {
    controllerDid: "",
    registryURL: defaultRegistryURL ?? "",
    dnsName: awidTXTName(domain),
    inherited: false,
  };
}

export function parseAwidTXTRecord(
  record: string,
  dnsName: string,
  defaultRegistryURL: string | null = DEFAULT_AWID_REGISTRY_URL,
): DomainAuthority {
  const fields = new Map<string, string>();
  for (const rawPart of record.split(";")) {
    const part = rawPart.trim();
    if (!part.includes("=")) continue;
    const idx = part.indexOf("=");
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (fields.has(key)) {
      throw new Error(`duplicate ${key} field in awid TXT record`);
    }
    fields.set(key, value);
  }

  if (fields.get("awid") !== "v1") {
    throw new Error(`unsupported awid version: ${fields.get("awid") || ""}`);
  }
  const controller = (fields.get("controller") || "").trim();
  if (!controller) {
    throw new Error("missing controller field in awid TXT record");
  }
  extractPublicKey(controller);

  const registryValue = (fields.get("registry") || "").trim();
  const registryURL = registryValue ? validateRegistryOrigin(registryValue) : defaultRegistryURL ?? "";

  return {
    controllerDid: controller,
    registryURL,
    dnsName,
    inherited: false,
  };
}

function awidTXTName(domain: string): string {
  return `_awid.${canonicalizeDomain(domain)}`;
}

function candidateDomainsForLookup(domain: string): string[] {
  const canonical = canonicalizeDomain(domain);
  if (!canonical) return [];
  const labels = canonical.split(".");
  const boundary = registeredDomainBoundary(canonical);
  const boundaryLabels = boundary.split(".");
  const maxIndex = Math.max(0, labels.length - boundaryLabels.length);
  const out: string[] = [];
  for (let index = 0; index <= maxIndex; index += 1) {
    out.push(labels.slice(index).join("."));
  }
  return out;
}

function registeredDomainBoundary(domain: string): string {
  return canonicalizeDomain(getDomain(domain) || domain);
}

export function verifyDidKeyResolution(
  resolution: DidKeyResolution,
  cached: VerifiedLogHead | undefined,
  nowMs: number,
): { outcome: StableIdentityOutcome; nextHead?: VerifiedLogHead; error?: string } {
  if (!resolution.did_aw?.startsWith("did:aw:")) {
    return { outcome: "HARD_ERROR", error: `invalid did:aw ${resolution.did_aw}` };
  }
  try {
    extractPublicKey(resolution.current_did_key);
  } catch (error) {
    return { outcome: "HARD_ERROR", error: `invalid current did:key: ${error}` };
  }
  const head = resolution.log_head;
  if (!head) {
    return { outcome: "OK_DEGRADED" };
  }
  if (head.new_did_key !== resolution.current_did_key) {
    return { outcome: "HARD_ERROR", error: "log_head new_did_key mismatch" };
  }
  if (!isValidDidLogSequence(head.seq)) {
    return { outcome: "HARD_ERROR", error: "log_head seq must be a positive safe integer" };
  }
  if (head.seq === 1) {
    if (head.operation !== "create" && head.operation !== "register_did") {
      return { outcome: "HARD_ERROR", error: "seq=1 requires create/register_did operation" };
    }
    if (head.prev_entry_hash != null) {
      return { outcome: "HARD_ERROR", error: "seq=1 requires null prev_entry_hash" };
    }
    if (head.previous_did_key != null) {
      return { outcome: "HARD_ERROR", error: "seq=1 requires null previous_did_key" };
    }
    // Genesis is self-authorizing: the identity holder signs its own
    // registration with the key being bound.
    if (head.authorized_by !== head.new_did_key) {
      return { outcome: "HARD_ERROR", error: "genesis authorized_by must equal new_did_key" };
    }
    // The did:aw must be the canonical derivation of the genesis key, so a
    // forged genesis cannot claim an unrelated identity.
    let genesisPub: Uint8Array;
    try {
      genesisPub = extractPublicKey(head.new_did_key);
    } catch (error) {
      return { outcome: "HARD_ERROR", error: `invalid genesis new_did_key: ${error}` };
    }
    if (computeStableID(genesisPub) !== resolution.did_aw) {
      return { outcome: "HARD_ERROR", error: "did:aw not derived from genesis key" };
    }
  } else {
    if (head.operation !== "rotate_key") {
      return { outcome: "HARD_ERROR", error: "seq>1 requires rotate_key operation" };
    }
    if (!head.prev_entry_hash || !isLowerHex(head.prev_entry_hash)) {
      return { outcome: "HARD_ERROR", error: "seq>1 requires hex prev_entry_hash" };
    }
    if (!head.previous_did_key) {
      return { outcome: "HARD_ERROR", error: "seq>1 requires previous_did_key" };
    }
    try {
      extractPublicKey(head.previous_did_key);
    } catch (error) {
      return { outcome: "HARD_ERROR", error: `invalid previous_did_key: ${error}` };
    }
    // A rotation is authorized only by the retiring key signing its own
    // replacement.
    if (head.authorized_by !== head.previous_did_key) {
      return { outcome: "HARD_ERROR", error: "rotation authorized_by must equal previous_did_key" };
    }
  }
  try {
    extractPublicKey(head.authorized_by);
  } catch (error) {
    return { outcome: "HARD_ERROR", error: `invalid authorized_by: ${error}` };
  }
  if (!isLowerHex(head.entry_hash) || !isLowerHex(head.state_hash)) {
    return { outcome: "HARD_ERROR", error: "invalid entry/state hash" };
  }
  // state_hash must be the canonical hash of the resulting identity state, so
  // a valid signature over a mismatched state cannot pass.
  if (head.state_hash !== stableIdentityStateHash(resolution.did_aw, head.new_did_key)) {
    return { outcome: "HARD_ERROR", error: "state_hash mismatch" };
  }
  if (!isCanonicalTimestamp(head.timestamp)) {
    return { outcome: "HARD_ERROR", error: "timestamp must be RFC3339 second precision" };
  }

  const payload = canonicalDidLogPayload(resolution.did_aw, head);
  const computedEntryHash = bytesToHex(sha256(new TextEncoder().encode(payload)));
  if (computedEntryHash !== head.entry_hash) {
    return { outcome: "HARD_ERROR", error: "entry_hash mismatch" };
  }

  let validSignature = false;
  try {
    validSignature = verifyBytes({signature: b64Decode(head.signature), message: new TextEncoder().encode(payload), publicKey: extractPublicKey(head.authorized_by)});
  } catch (error) {
    return { outcome: "HARD_ERROR", error: String(error) };
  }
  if (!validSignature) {
    return { outcome: "HARD_ERROR", error: "invalid log_head signature" };
  }

  if (cached) {
    if (head.seq < cached.seq) {
      return { outcome: "HARD_ERROR", error: "log_head seq regression" };
    }
    if (head.seq === cached.seq && head.entry_hash !== cached.entryHash) {
      return { outcome: "HARD_ERROR", error: "log_head split view" };
    }
    if (head.seq === cached.seq + 1) {
      if (head.previous_did_key !== cached.currentDidKey) {
        return { outcome: "HARD_ERROR", error: "log_head previous_did_key discontinuity" };
      }
      if (head.prev_entry_hash !== cached.entryHash) {
        return { outcome: "HARD_ERROR", error: "log_head broken chain" };
      }
    }
    if (head.seq > cached.seq + 1) {
      return { outcome: "OK_DEGRADED" };
    }
  }

  // Only genesis (self-anchored via its did:aw derivation) or a head adjacent
  // to a previously verified head can be OK_VERIFIED. An unanchored seq>1 head
  // proves internal consistency but not the transition from genesis, so it
  // must degrade and force full-log verification before it can be trusted.
  if (head.seq > 1 && !cached) {
    return { outcome: "OK_DEGRADED" };
  }

  return {
    outcome: "OK_VERIFIED",
    nextHead: {
      seq: head.seq,
      entryHash: head.entry_hash,
      stateHash: head.state_hash,
      currentDidKey: resolution.current_did_key,
      fetchedAt: nowMs,
    },
  };
}

interface LogCheck { head?: VerifiedLogHead; error?: string }
type CheckedLog = LogCheck & { entries: DidKeyEvidence[] };

// Mirror of Go VerifyDidLogEntries: verify a full DID log from genesis, walking
// each entry with the previously verified head as its cached anchor.
export function verifyDidLogEntries(didAW: string, entries: DidKeyEvidence[], nowMs: number): LogCheck {
  const check = checkDidLog(didAW, entries, nowMs);
  let step = check.next();
  while (!step.done) step = check.next();
  return step.value;
}

/** One log is checked at a time in the whole process. */
const logPieces = new Pieces();

/** As verifyDidLogEntries, letting other work go on in between, until the signal ends it. */
async function checkDidLogInPieces(didAW: string, entries: DidKeyEvidence[], nowMs: number, signal: AbortSignal): Promise<LogCheck> {
  const check = checkDidLog(didAW, entries, nowMs);
  for (let left = entries.length; ; left -= LOG_PIECE) {
    await logPieces.turn(left);
    signal.throwIfAborted();
    for (let i = 0; i < LOG_PIECE; i += 1) {
      const step = check.next();
      if (step.done) return step.value;
    }
  }
}

/** One step for each entry. */
function* checkDidLog(didAW: string, entries: DidKeyEvidence[], nowMs: number): Generator<void, LogCheck, void> {
  didAW = didAW.trim();
  if (!didAW.startsWith("did:aw:")) {
    return { error: `invalid did:aw ${didAW}` };
  }
  if (entries.length === 0) {
    return { error: "missing audit log entries" };
  }
  let cached: VerifiedLogHead | undefined;
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    const result = verifyDidKeyResolution(
      { did_aw: didAW, current_did_key: entry.new_did_key, log_head: entry },
      cached,
      nowMs,
    );
    if (result.error) {
      return { error: result.error };
    }
    if (result.outcome !== "OK_VERIFIED" || !result.nextHead) {
      return { error: `unexpected verification outcome ${result.outcome} at seq ${entry.seq}` };
    }
    if (index === 0 && entry.seq !== 1) {
      return { error: "audit log must start at seq 1" };
    }
    if (index > 0 && entry.seq !== entries[index - 1].seq + 1) {
      return { error: `audit log sequence gap at seq ${entry.seq}` };
    }
    cached = result.nextHead;
    yield;
  }
  return { head: cached };
}

function stableIdentityStateHash(didAW: string, currentDidKey: string): string {
  const payload = `{"current_did_key":"${escapeJSON(currentDidKey)}","did_aw":"${escapeJSON(didAW)}"}`;
  return bytesToHex(sha256(new TextEncoder().encode(payload)));
}

export function canonicalDidLogPayload(didAW: string, head: DidKeyEvidence): string {
  const fields = [
    `"authorized_by":"${escapeJSON(head.authorized_by)}"`,
    `"did_aw":"${escapeJSON(didAW)}"`,
    `"new_did_key":"${escapeJSON(head.new_did_key)}"`,
    `"operation":"${escapeJSON(head.operation)}"`,
    `"prev_entry_hash":${head.prev_entry_hash == null ? "null" : `"${escapeJSON(head.prev_entry_hash)}"`}`,
    `"previous_did_key":${head.previous_did_key == null ? "null" : `"${escapeJSON(head.previous_did_key)}"`}`,
    `"seq":${head.seq}`,
    `"state_hash":"${escapeJSON(head.state_hash)}"`,
    `"timestamp":"${escapeJSON(head.timestamp)}"`,
  ];
  return `{${fields.join(",")}}`;
}

/** Text that a sender may have written, for a log: one line, with no control characters, cut to 300. */
function quoted(text: string): string {
  return JSON.stringify(text.slice(0, 300))
    .replace(/[\u007f-\u009f\u2028\u2029]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/**
 * Whether an entry of a key history is dated ahead of the reader's clock. An
 * honest registry takes none that is; the reader's own clock may be behind, so
 * such a history is no mismatch, and counts for no key.
 */
function datedAhead(entry: DidKeyEvidence, nowMs: number): boolean {
  return Date.parse(entry.timestamp) > nowMs + DATED_AHEAD_MAX_MS;
}

function canonicalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, "");
}

/** The namespace of team:namespace, or nothing. */
export function teamNamespace(teamID: string): string {
  const parts = teamID.split(":");
  return parts.length === 2 && parts[0] && parts[1] ? parts[1] : "";
}

function splitRegistryAddress(address: string): { domain: string; name: string } | null {
  const trimmed = address.trim();
  const idx = trimmed.indexOf("/");
  if (idx <= 0) return null;
  const domain = canonicalizeDomain(trimmed.slice(0, idx));
  const name = trimmed.slice(idx + 1).trim();
  if (!domain || !name || name.includes("/")) return null;
  return { domain, name };
}

function isTxtNotFound(error: unknown): boolean {
  const code = (error as { code?: string } | undefined)?.code;
  return code === "ENOTFOUND" || code === "ENODATA" || code === "ENOENT";
}

function validateRegistryOrigin(value: string): string {
  const canonical = canonicalServerOrigin(value);
  const url = new URL(canonical);
  const host = (url.hostname || "").toLowerCase();
  if (!host) {
    throw new Error("registry URL must include a host");
  }
  if (url.protocol !== "https:" && !isExplicitDevelopmentEnvironment()) {
    throw new Error("registry URL must use https unless APP_ENV=development");
  }
  if (host === "localhost" || host.endsWith(".localhost")) {
    throw new Error("registry URL must not target localhost");
  }
  if (isIP(host) !== 0) {
    throw new Error("registry URL must not use a literal IP address");
  }
  return canonical;
}

function isExplicitDevelopmentEnvironment(): boolean {
  for (const name of ["APP_ENV", "ENVIRONMENT"]) {
    const value = (process.env[name] || "").trim().toLowerCase();
    if (!value) continue;
    return value === "dev" || value === "development" || value === "local";
  }
  return false;
}

function canonicalServerOrigin(raw: string): string {
  const value = raw.trim();
  if (!value) {
    throw new Error("server URL must be non-empty");
  }

  const url = new URL(value);
  const scheme = url.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    throw new Error("server URL scheme must be http or https");
  }
  if (url.username || url.password) {
    throw new Error("server URL must not include userinfo");
  }
  if (url.search) {
    throw new Error("server URL must not include query or fragment");
  }
  if (url.hash) {
    throw new Error("server URL must not include query or fragment");
  }
  if (url.pathname && url.pathname !== "/") {
    throw new Error("server URL must not include a path");
  }

  const host = url.hostname.toLowerCase();
  if (!host) {
    throw new Error("server URL must include a host");
  }

  let port = url.port;
  if ((scheme === "http:" && port === "80") || (scheme === "https:" && port === "443")) {
    port = "";
  }
  const hostOut = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `${scheme}//${hostOut}${port ? `:${port}` : ""}`;
}

function isLowerHex(value: string): boolean {
  return /^[0-9a-f]+$/.test(value.trim());
}

function isCanonicalTimestamp(value: string): boolean {
  const trimmed = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$/.test(trimmed)) {
    return false;
  }
  return !Number.isNaN(Date.parse(trimmed));
}

function b64Decode(value: string): Uint8Array {
  // DID-log heads are remote signed data. Throw on malformed raw base64 before
  // ed.verify so rejection does not depend on how the verifier treats an empty
  // signature.
  return decodeRawStdBase64(value);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Whether the served log carries the exact entry we previously verified at seq,
 * identifying a truncated prefix or a forked log that dropped it.
 */
function didLogContainsEntry(
  entries: DidKeyEvidence[],
  seq: number,
  entryHash: string,
): boolean {
  const want = entryHash.trim();
  if (!want) return false;
  for (const entry of entries) {
    if (entry.seq === seq) return String(entry.entry_hash ?? "").trim() === want;
  }
  return false;
}
