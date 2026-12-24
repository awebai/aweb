import { verifyBytes } from "./signature_wire.js";
import { isTrustedVerificationStatus } from "./signing.js";
import { readReceivedIdChain, type ReceivedIdChain } from "./received_id_chain.js";
import type { APIClient } from "../api/client.js";
import type { VerificationStatus } from "./signing.js";
import { extractPublicKey } from "./did.js";
import {
  RegistryResolver,
  isValidDidLogSequence,
  type EarlyReceivedKeyRead,
  type StableIdentityVerification,
  type VerifiedLogHead,
} from "./registry.js";
import { PinStore, type IdentityScope } from "./pinstore.js";
import { decodeRawStdBase64 } from "./base64.js";
import { canonicalStringObject } from "./canonical.js";

const ANNOUNCEMENT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const AGENT_META_CACHE_TTL_MS = 60 * 60 * 1000;
const AGENT_META_FAILURE_CACHE_MIN_MS = 30_000;
const AGENT_META_FAILURE_CACHE_JITTER_MS = 30_000;
const TEAM_ROSTER_CACHE_TTL_MS = 60_000;
const PRESENTATION_ROSTER_MAX_AGE_MS = 10_000;
const TEAM_ROSTER_FAILURE_BACKOFF_MIN_MS = 10_000;
const TEAM_ROSTER_FAILURE_BACKOFF_JITTER_MS = 20_000;

export interface RotationAnnouncement {
  old_did: string;
  new_did: string;
  timestamp: string;
  old_key_signature: string;
}

export interface ReplacementAnnouncement {
  address: string;
  old_did: string;
  new_did: string;
  controller_did: string;
  timestamp: string;
  controller_signature: string;
}

interface ResolvedIdentity {
  did: string;
  stableID?: string;
  address: string;
  controllerDid?: string;
  custody: string;
  identityScope: IdentityScope;
}

interface LocalAgentResolution {
  alias?: string;
  did_key?: string;
  did_aw?: string;
  address?: string;
  identity_scope?: string;
  lifetime?: string;
}

/** One member by key: a roster entry, its team and its standing (aweb-aegq.4.9). */
interface MemberLookupResponse extends LocalAgentResolution {
  team_id?: string;
  standing?: string;
}

/** A server without the member lookup routes: a 404 or 405 without member_not_found. */
const MEMBER_LOOKUP_UNSUPPORTED = Symbol("member lookup unsupported");

function lookupRefusal(error: unknown): "member_not_found" | typeof MEMBER_LOOKUP_UNSUPPORTED | undefined {
  const status = (error as { statusCode?: unknown } | null)?.statusCode;
  if (status !== 404 && status !== 405) return undefined;
  if (status === 404) {
    try {
      const body = String((error as { body?: unknown }).body ?? "");
      if ((JSON.parse(body) as { detail?: { code?: unknown } }).detail?.code === "member_not_found") {
        return "member_not_found";
      }
    } catch {
      // Not the lookup's coded answer.
    }
  }
  return MEMBER_LOOKUP_UNSUPPORTED;
}

interface LocalAgentsResponse {
  team_id?: string;
  agents?: LocalAgentResolution[];
  truncated?: boolean;
  has_more?: boolean;
  next_cursor?: string;
}

interface TeamRosterSnapshot {
  byAlias: ReadonlyMap<string, LocalAgentResolution>;
  incomplete: boolean;
  receivedAt: number;
}

export type PresentationRoster = (alias: string, senderDID?: string) => Promise<TeamRosterSnapshot>;

class IncompleteTeamRosterError extends Error {
  constructor() {
    super("local alias is absent from an incomplete authenticated team roster");
  }
}

function isIncompleteRoster(roster: LocalAgentsResponse): boolean {
  return roster.truncated === true || roster.has_more === true || !!roster.next_cursor?.trim();
}

interface AgentMeta {
  did?: string;
  stableID?: string;
  identityScope: IdentityScope;
  custody: string;
  controllerDid?: string;
  resolved: boolean;
  resolutionError?: "not_found" | "unavailable" | "incomplete";
}

interface PinCheckpoint {
  seq: number;
  entryHash: string;
}

/** The checkpoint a registry verification was seeded from, if any. */
interface CheckpointSeed {
  registryURL: string;
  checkpoint: PinCheckpoint | undefined;
  /** The seed was the anchor an earlier client kept on the pin. */
  fromPin: boolean;
}

interface PreparedStableIdentityCheck {
  seed: CheckpointSeed | undefined;
  result: StableIdentityVerification;
}

/** What the registry pass established for one message. */
interface RegistryEvidence {
  status: VerificationStatus | undefined;
  confirmedCurrentKey: boolean;
  /**
   * The answering registry held no checkpoint for this identity while another
   * does: across the move only the pin's key binding protects.
   */
  movedRegistry: boolean;
  verifiedHead?: VerifiedLogHead;
  registryURL?: string;
  carriesPinAnchor: boolean;
}

export interface SenderMembership {
  team_id: string;
  member_did_aw?: string | null;
  state: "active" | "inactive" | "unknown";
  /** The member row's current did:key, sent only while active; a server that predates it sends none. */
  member_did_key?: string | null;
  member_alias?: string | null;
}

interface ReceivedSenderCheck {
  fromDID: string;
  stableID: string;
  status: VerificationStatus;
  registryURL?: string;
  checkpoint?: PinCheckpoint;
  head?: VerifiedLogHead;
}

interface ResolvedTrustMetadata {
  trustAddress: string;
  meta: AgentMeta;
  stableIdentityCheck?: PreparedStableIdentityCheck;
  receivedSender?: ReceivedSenderCheck;
  receivedLocalSender?: { did: string; status: VerificationStatus };
  projectedLocalSender?: { did: string; status: VerificationStatus };
}

interface ResolveTrustContext {
  pinStore: PinStore;
  fromDID: string | undefined;
  verificationAddress: string;
  senderAddress?: string;
  senderMembership?: SenderMembership;
  senderTeamID?: string;
  projectedSenderDID?: string;
  /** The sender's address in the row, if it gives one. */
  projectedSenderAddress?: string;
  presentationRoster?: PresentationRoster;
  /** The ID chain the read presents for its sender, unverified: a lookup hint. */
  senderIdChain?: unknown;
  /** The key read that began at this mail's event; for this check alone. */
  earlyKeyRead?: EarlyReceivedKeyRead;
}

interface AgentMetaCacheEntry {
  meta: AgentMeta;
  expiresAt: number;
}

type TeamRosterCacheEntry =
  | { roster: TeamRosterSnapshot; expiresAt: number }
  | { error: unknown; expiresAt: number };

export interface TrustResult {
  status: VerificationStatus | undefined;
  stored: boolean;
}

export function normalizeIdentityScope(
  identityScope: string | undefined,
  legacyLifetime: string | undefined,
  defaultScope: IdentityScope,
): IdentityScope {
  const normalizedScope = (identityScope || "").trim().toLowerCase();
  if (normalizedScope === "global" || normalizedScope === "local") return normalizedScope;

  const normalizedLegacy = (legacyLifetime || "").trim().toLowerCase();
  if (normalizedLegacy === "persistent") return "global";
  if (normalizedLegacy === "ephemeral") return "local";

  return defaultScope;
}

export class SenderTrustManager {
  private readonly metaCache = new Map<string, AgentMetaCacheEntry>();
  private readonly preparedMetadata = new WeakSet<ResolvedTrustMetadata>();
  private readonly localMismatchRefreshAfter = new Map<string, number>();
  private teamRosterCache: TeamRosterCacheEntry | undefined;
  private teamRosterRequest: Promise<TeamRosterSnapshot> | undefined;
  private memberLookupUnsupported = false;

  constructor(
    private readonly client: APIClient,
    private readonly registry: RegistryResolver,
    private readonly teamID: string,
    private selfDid: string,
    private readonly selfStableID: string = "",
    private readonly now: () => number = () => Date.now(),
    private readonly random: () => number = () => Math.random(),
  ) {}

  /** Reuse recent roster evidence for matching senders, with at most one refresh per presentation. */
  newPresentationRoster(): PresentationRoster {
    let reused: TeamRosterSnapshot | undefined;
    let refresh: Promise<TeamRosterSnapshot> | undefined;
    return (alias, senderDID) => {
      if (refresh) return refresh;
      if (!reused) {
        const cached = this.teamRosterCache;
        if (cached && "roster" in cached) {
          const age = this.now() - cached.roster.receivedAt;
          if (age >= 0 && age <= PRESENTATION_ROSTER_MAX_AGE_MS) reused = cached.roster;
        }
      }
      const member = reused?.byAlias.get(alias);
      if (reused && senderDID && member?.did_key?.trim() === senderDID) {
        return Promise.resolve(reused);
      }
      // Absence (even in a partial snapshot) or a changed key may mean a
      // member joined or rotated since the reusable roster was received.
      refresh = this.resolveAuthenticatedTeamRoster(true);
      return refresh;
    };
  }

  /** A key rotation gave this identity another did:key; recipients are bound to it. */
  renewSelfDID(did: string): void {
    this.selfDid = did;
  }

  /**
   * At a mail's event, beside the inbox read: begin the registry reads that the
   * checks of this mail make for the sender that the event names. They are the
   * checks' own requests, begun sooner; the checks still run on the message, and
   * the event is not authority. Only for a sender with no address: it is the one
   * whose key the delivery team's registry is asked for at every message.
   */
  startEarlySenderReads(stableID: string, address: string): EarlyReceivedKeyRead | undefined {
    if (!this.teamID || !stableID.startsWith("did:aw:") || address.includes("/")) return undefined;
    this.registry.idStatus.refreshIfStale(stableID);
    return this.registry.startReceivedKeyRead(this.teamID, stableID);
  }

  verifyResponsibility(message: ReceivedIdChain, authenticated: boolean) {
    return readReceivedIdChain(message, authenticated, {
      evidence: (chain, subject, domain) => this.registry.idStatus.evidence(chain, subject, domain),
      enrollmentFor: (id, address) => address.includes("/")
        ? this.registry.idStatus.enrollmentFor(id, address)
        : this.registry.receivedIdEnrollment(this.teamID, id, message.from_did || ""),
    });
  }

  async resolveTrustMetadata(
    verificationStatus: VerificationStatus | undefined,
    rawAddress: string,
    fromStableID: string | undefined,
    toDID: string | undefined,
    toStableID: string | undefined,
    context?: ResolveTrustContext,
  ): Promise<ResolvedTrustMetadata | undefined> {
    const status = this.checkRecipientBinding(statusToCheck(verificationStatus), toDID, toStableID);
    const trimmedAddress = rawAddress.trim();
    const local = context && !fromStableID && this.prepareReceivedLocalSender(status, context);
    if (local) {
      const resolved: ResolvedTrustMetadata = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress), meta: this.unavailableAgentMeta(),
        receivedLocalSender: local,
      };
      this.preparedMetadata.add(resolved);
      return resolved;
    }
    const projected = context && !fromStableID && this.prepareProjectedSameTeamSender(status, trimmedAddress, context);
    if (projected) {
      const resolved: ResolvedTrustMetadata = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress), meta: this.unavailableAgentMeta(),
        projectedLocalSender: projected,
      };
      this.preparedMetadata.add(resolved);
      return resolved;
    }
    if (context && context.senderAddress === "" && fromStableID?.startsWith("did:aw:")) {
      const resolved: ResolvedTrustMetadata = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress),
        meta: this.unavailableAgentMeta(),
        receivedSender: await this.prepareReceivedSender(status, fromStableID, context),
      };
      this.preparedMetadata.add(resolved);
      return resolved;
    }
    if (!status || !trimmedAddress) return undefined;
    if (
      context
      && !context.fromDID
      && isTrustedVerificationStatus(status)
    ) {
      return undefined;
    }
    const rosterAlias = this.teamRosterAliasReference(trimmedAddress);
    if (
      !isTrustedVerificationStatus(status)
      && rosterAlias !== undefined
      && !fromStableID
    ) {
      return undefined;
    }
    const trustAddress = this.canonicalTrustAddress(trimmedAddress);
    const presentationRoster = rosterAlias !== undefined && isTrustedVerificationStatus(status)
      ? context?.presentationRoster
      : undefined;
    let meta: AgentMeta;
    if (presentationRoster) {
      // The presentation owns roster freshness. Keep the ordinary registry
      // fallback for a projected address missing from a complete roster.
      meta = await this.resolveAgentMeta(trimmedAddress, false,
        (alias) => presentationRoster(alias, context?.fromDID));
    } else {
      const cachedMeta = this.metaCache.get(trustAddress);
      const cachedRoster = this.teamRosterCache;
      const usedCachedMetadata = (cachedMeta && this.now() <= cachedMeta.expiresAt)
        || (cachedRoster && "roster" in cachedRoster && this.now() <= cachedRoster.expiresAt);
      meta = await this.resolveAgentMeta(trimmedAddress);
      const localKeyMismatch = meta.resolved && meta.identityScope === "local"
        && meta.did && meta.did !== context?.fromDID;
      const cachedAbsence = !meta.resolved && meta.resolutionError === "not_found";
      if (
        usedCachedMetadata
        && rosterAlias !== undefined
        && isTrustedVerificationStatus(status)
        && context?.fromDID
        && !fromStableID?.startsWith("did:aw:")
        && (localKeyMismatch || cachedAbsence)
        && this.now() >= (this.localMismatchRefreshAfter.get(trustAddress) ?? 0)
      ) {
        // Resolve before the pin lock. Local aliases follow the authenticated
        // roster, not global TOFU continuity. A cached absence can predate a new
        // member. Concurrent refreshes share the roster request; repeated
        // non-member keys get a short quiet interval.
        meta = await this.resolveAgentMeta(trimmedAddress, true);
        if (meta.resolved && meta.identityScope === "local" && meta.did === context.fromDID) {
          // The matching row is cached. Let a subsequent authorized transition
          // refresh immediately, including re-init just after a member joins.
          this.localMismatchRefreshAfter.delete(trustAddress);
        } else {
          this.localMismatchRefreshAfter.set(trustAddress, this.now() + this.jitteredTTL(
            TEAM_ROSTER_FAILURE_BACKOFF_MIN_MS,
            TEAM_ROSTER_FAILURE_BACKOFF_JITTER_MS,
          ));
        }
      }
    }
    const stableIdentityCheck = context && meta.resolved && meta.identityScope !== "local"
      ? await this.prepareStableIdentityRegistry(
        context.pinStore,
        status,
        context.verificationAddress,
        context.fromDID,
        fromStableID,
      )
      : undefined;
    const resolved = { trustAddress, meta, stableIdentityCheck };
    this.preparedMetadata.add(resolved);
    return resolved;
  }

  async normalizeTrust(
    store: PinStore,
    verificationStatus: VerificationStatus | undefined,
    rawAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    toDID: string | undefined,
    toStableID: string | undefined,
    rotationAnnouncement?: RotationAnnouncement,
    replacementAnnouncement?: ReplacementAnnouncement,
    verificationAddress?: string,
    resolvedMetadata?: ResolvedTrustMetadata,
  ): Promise<TrustResult> {
    let resolved = this.consumeResolvedMetadata(rawAddress, resolvedMetadata);
    if (
      resolved
      && this.requiresStableIdentityCheck(
        this.checkRecipientBinding(verificationStatus, toDID, toStableID),
        fromDID,
        fromStableID,
      )
      && resolved.meta.identityScope !== "local"
      && !resolved.stableIdentityCheck
      && !resolved.receivedSender
    ) {
      resolved = undefined;
    }
    if (!resolved) {
      const prepared = await this.resolveTrustMetadata(
        verificationStatus,
        rawAddress,
        fromStableID,
        toDID,
        toStableID,
        {
          pinStore: store,
          fromDID,
          verificationAddress: (verificationAddress || rawAddress).trim(),
        },
      );
      resolved = this.consumeResolvedMetadata(rawAddress, prepared);
    }
    return checkedAsVerified(verificationStatus, (status) => this.normalizeTrustDecision(
      store,
      status,
      rawAddress,
      fromDID,
      fromStableID,
      toDID,
      toStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      resolved,
    ));
  }

  async normalizeResolvedTrust(
    store: PinStore,
    verificationStatus: VerificationStatus | undefined,
    rawAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    toDID: string | undefined,
    toStableID: string | undefined,
    rotationAnnouncement?: RotationAnnouncement,
    replacementAnnouncement?: ReplacementAnnouncement,
    _verificationAddress?: string,
    resolvedMetadata?: ResolvedTrustMetadata,
  ): Promise<TrustResult> {
    const resolved = this.consumeResolvedMetadata(rawAddress, resolvedMetadata);
    return checkedAsVerified(verificationStatus, (status) => this.normalizeTrustDecision(
      store,
      status,
      rawAddress,
      fromDID,
      fromStableID,
      toDID,
      toStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      resolved,
    ));
  }

  private consumeResolvedMetadata(
    rawAddress: string,
    resolvedMetadata: ResolvedTrustMetadata | undefined,
  ): ResolvedTrustMetadata | undefined {
    if (!resolvedMetadata || !this.preparedMetadata.delete(resolvedMetadata)) return undefined;
    return resolvedMetadata.trustAddress === this.canonicalTrustAddress(rawAddress)
      ? resolvedMetadata
      : undefined;
  }

  private normalizeTrustDecision(
    store: PinStore,
    verificationStatus: VerificationStatus | undefined,
    rawAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    toDID: string | undefined,
    toStableID: string | undefined,
    rotationAnnouncement: RotationAnnouncement | undefined,
    replacementAnnouncement: ReplacementAnnouncement | undefined,
    resolved: ResolvedTrustMetadata | undefined,
  ): TrustResult {
    let status = this.checkRecipientBinding(verificationStatus, toDID, toStableID);
    const acceptedInput = isTrustedVerificationStatus(verificationStatus);
    const recipientBindingMismatch = acceptedInput && status === "identity_mismatch";
    if (resolved?.receivedLocalSender) {
      const local = resolved.receivedLocalSender;
      if (!acceptedInput || recipientBindingMismatch) return { status, stored: false };
      if (local.did !== fromDID || fromStableID) return { status: "verification_stale", stored: false };
      return { status: local.status, stored: local.status === "verified"
        ? releaseTeamNamePin(store, rawAddress, rawAddress, this.now()) : false };
    }
    if (resolved?.projectedLocalSender) {
      const local = resolved.projectedLocalSender;
      if (!acceptedInput || recipientBindingMismatch) return { status, stored: false };
      if (local.did !== fromDID || fromStableID) return { status: "verification_stale", stored: false };
      return { status: local.status, stored: local.status === "verified"
        ? releaseTeamNamePin(store, rawAddress, resolved.trustAddress, this.now()) : false };
    }
    if (resolved?.receivedSender) {
      const received = resolved.receivedSender;
      if (!acceptedInput || recipientBindingMismatch || !fromDID) return { status, stored: false };
      if (received.fromDID !== fromDID || received.stableID !== fromStableID) {
        return { status: "verification_stale", stored: false };
      }
      if (received.status !== "verified" || !received.registryURL || !received.head) {
        return { status: received.status, stored: false };
      }
      try {
        const checkpoint = store.receivedIdentityCheckpoint(received.registryURL, received.stableID);
        if (!this.sameCheckpoint(checkpoint, received.checkpoint)) return { status: "verification_stale", stored: false };
        return { status: "verified", stored: store.advanceReceivedIdentityCheckpoint(
          received.registryURL, received.stableID, received.head) };
      } catch (error) {
        console.error("aweb: received sender checkpoint unavailable:", error);
        return { status: "verification_stale", stored: false };
      }
    }
    if (!status || !rawAddress.trim()) return { status, stored: false };

    const acceptedSignature = isTrustedVerificationStatus(status);
    if (!acceptedSignature || recipientBindingMismatch || !fromDID) return { status, stored: false };

    const trustAddress = this.canonicalTrustAddress(rawAddress);
    const meta = resolved?.meta || this.unavailableAgentMeta();
    if (!meta.resolved) {
      // A sender pinned earlier stays verified by its pin while the authority
      // for its address cannot be asked. Nothing is confirmed or written.
      if (meta.resolutionError === "unavailable" && this.pinnedToKey(store, trustAddress, fromDID, fromStableID)) {
        return { status, stored: false };
      }
      // The registry no longer has a pinned sender's address, and the message
      // is signed by the pinned key: not a forgery, not current either
      // (docs/trust-model.md; Antares 2e8881d7).
      if (meta.resolutionError === "not_found" && this.pinnedToKey(store, trustAddress, fromDID, fromStableID)) {
        return { status: "verification_stale", stored: false };
      }
      return this.unresolvedMetadataResult(meta);
    }

    if (this.teamRosterAliasReference(rawAddress.trim()) !== undefined && fromDID) {
      if (meta.identityScope === "local") {
        return this.verifyResolvedLocalSender(store, rawAddress.trim(), trustAddress, fromDID, fromStableID, meta, status);
      }
      if (!fromStableID) return { status: "identity_mismatch", stored: false };
    }

    const registryCheck = this.applyPreparedStableIdentityRegistry(
      store,
      status,
      fromDID,
      fromStableID,
      resolved?.stableIdentityCheck,
    );
    status = registryCheck.status;
    const pinResult = this.checkTOFUPinWithMeta(
      store,
      status,
      rawAddress.trim(),
      trustAddress,
      fromDID,
      fromStableID,
      rotationAnnouncement,
      replacementAnnouncement,
      meta,
      registryCheck,
    );
    // Advancing the checkpoint is itself a reason to persist the store. Relying
    // on the pin-write path to have set stored would be coincidental coupling:
    // a refactor of any return path would silently drop rollback protection.
    // The registry's verified head is recorded whatever the message's own
    // status: it is what this client has now seen of that registry's log.
    const persisted = this.persistIdentityCheckpoint(store, {
      registryURL: registryCheck.registryURL,
      stableID: fromStableID,
      head: registryCheck.verifiedHead,
      carriesPinAnchor: registryCheck.carriesPinAnchor,
    });
    if (persisted === "refused") {
      const verified = pinResult.status === "verified" || pinResult.status === "verified_custodial";
      return { status: verified ? "verification_stale" : pinResult.status, stored: pinResult.stored };
    }
    const checkpointAdvanced = persisted;
    if (
      pinResult.status === "identity_mismatch"
      && fromDID
      && this.teamRosterAliasReference(rawAddress.trim()) !== undefined
      && !fromStableID?.startsWith("did:aw:")
    ) {
      const localResult = this.verifyLocalSenderAgainstResolvedMetadata(
        store,
        rawAddress.trim(),
        trustAddress,
        fromDID,
        fromStableID,
        meta,
      );
      return checkpointAdvanced ? { ...localResult, stored: true } : localResult;
    }
    return checkpointAdvanced ? { ...pinResult, stored: true } : pinResult;
  }

  private prepareReceivedLocalSender(status: VerificationStatus | undefined, context: ResolveTrustContext)
    : { did: string; status: VerificationStatus } | undefined {
    const member = context.senderMembership;
    const selected = this.teamID;
    const namespace = (team: string) => {
      const parts = team.split(":");
      return parts.length === 2 && parts[0] && parts[1] ? parts[1] : "";
    };
    const protectedTeam = context.senderTeamID || "";
    const address = context.verificationAddress.trim();
    const addressed = address.includes("/");
    const addressNamespace = addressed ? address.slice(0, address.indexOf("/")) : "";
    const addressName = address.slice(address.indexOf("/") + 1);
    const referenceMatches = (team: string) => addressNamespace === team || addressNamespace === namespace(team);
    const crossTeam = selected && ((member?.team_id && member.team_id !== selected)
      || (protectedTeam && protectedTeam !== selected)
      || (addressNamespace && !referenceMatches(selected)));
    if (!crossTeam) return;
    const result = { did: context.fromDID || "", status: status || "unverified" };
    if (!isTrustedVerificationStatus(result.status)) return result;
    result.status = "verification_stale";
    if (!member) return result;
    if (member.member_did_aw || member.state === "inactive"
      // The member's current key, when the server sends it, must be the
      // signing key: mail signed before a replace-key does not verify
      // (aweb-aegm.11). A server without the field leaves today's check.
      || (member.member_did_key && member.member_did_key !== context.fromDID)
      || (protectedTeam && member.team_id && protectedTeam !== member.team_id)
      || (addressNamespace && member.team_id && !referenceMatches(member.team_id))
      || (addressed && member.member_alias && member.member_alias !== addressName)
      // The signed name must name the mail's own team too: a server that
      // holds no row for the sender names none.
      || (addressNamespace && protectedTeam && !referenceMatches(protectedTeam))
      || (context.projectedSenderDID && context.projectedSenderDID !== context.fromDID)) {
      result.status = "identity_mismatch";
      return result;
    }
    // A server that sends no member name confirms the address by the row's.
    if (member.state !== "active" || !namespace(member.team_id) || !context.projectedSenderDID || !context.fromDID
      || (addressed && !member.member_alias && context.projectedSenderAddress !== address)) return result;
    try { extractPublicKey(context.fromDID); } catch { result.status = "identity_mismatch"; return result; }
    result.status = "verified";
    return result;
  }

  /**
   * A same-team local sender settled by the read's own membership projection,
   * with no roster read (aweb-aegq.3.1). The projection comes from the same
   * authenticated delivery server as the roster, carries certificate standing
   * the roster does not, and names the member's current key. Only a
   * reference the live roster would answer (a member name, or an address in
   * the selected team's namespace) whose projection settles the question is
   * handled; anything else, including a server that omits
   * member_did_key, returns undefined and takes the live roster path.
   */
  private prepareProjectedSameTeamSender(
    status: VerificationStatus | undefined, rawAddress: string, context: ResolveTrustContext,
  ): { did: string; status: VerificationStatus } | undefined {
    const member = context.senderMembership;
    const selected = this.teamID;
    if (!member || !selected || member.team_id !== selected || member.member_did_aw) return;
    const alias = this.teamRosterAliasReference(rawAddress);
    if (alias === undefined) return;
    // A server that sends the member's current key sends its alias with it;
    // without both the roster path decides, as before.
    if (member.state === "active" && (!member.member_did_key || !member.member_alias)) return;
    const result = { did: context.fromDID || "", status: status || "unverified" };
    if (!isTrustedVerificationStatus(result.status)) return result;
    const protectedTeam = context.senderTeamID || "";
    if (member.state === "inactive"
      || (protectedTeam && protectedTeam !== member.team_id)
      || (context.projectedSenderDID && context.projectedSenderDID !== context.fromDID)) {
      result.status = "identity_mismatch";
    } else if (member.state !== "active" || !context.fromDID) {
      result.status = "verification_stale";
    } else if (member.member_did_key !== context.fromDID || member.member_alias !== alias) {
      // The signed sender name must be this member's current alias: the name
      // binds to the signing key at read time, as the roster made it.
      result.status = "identity_mismatch";
    } else {
      result.status = "verified";
    }
    return result;
  }

  private async prepareReceivedSender(
    status: VerificationStatus | undefined, stableID: string, context: ResolveTrustContext,
  ): Promise<ReceivedSenderCheck> {
    const check: ReceivedSenderCheck = { fromDID: context.fromDID || "", stableID, status: status || "unverified" };
    if (!isTrustedVerificationStatus(check.status) || !context.fromDID) return check;
    const membership = context.senderMembership;
    check.status = "verification_stale";
    if (!membership || membership.state === "unknown") return check;
    if (membership.state !== "active" || membership.member_did_aw !== stableID) {
      check.status = "identity_mismatch";
      return check;
    }
    if (!this.teamID || membership.team_id !== this.teamID) return check;
    const verified = await this.registry.verifyReceivedIdentity(this.teamID, stableID, context.fromDID, registryURL => {
      const head = context.pinStore.receivedIdentityCheckpoint(registryURL, stableID);
      check.checkpoint = head;
      return head;
    }, context.senderIdChain, registryURL => context.pinStore.receivedIdentityCheckpoint(registryURL, stableID) !== undefined,
    context.earlyKeyRead);
    if (verified.result.error) console.error("aweb: received sender identity verification:", verified.result.error);
    if (verified.result.outcome === "HARD_ERROR") check.status = "identity_mismatch";
    if (verified.result.outcome === "OK_VERIFIED" && verified.result.currentDidKey === context.fromDID
        && verified.result.verifiedHead) {
      check.status = "verified";
      check.registryURL = verified.registryURL;
      check.head = verified.result.verifiedHead;
    }
    return check;
  }

  private checkRecipientBinding(
    status: VerificationStatus | undefined,
    toDID: string | undefined,
    toStableID: string | undefined,
  ): VerificationStatus | undefined {
    if (!isTrustedVerificationStatus(status)) {
      return status;
    }
    const selfStableID = this.selfStableID.trim();
    const recipientStableID = (toStableID || "").trim();
    if (selfStableID && recipientStableID) {
      return recipientStableID.toLowerCase() === selfStableID.toLowerCase()
        ? status
        : "identity_mismatch";
    }
    const selfDID = this.selfDid.trim();
    const recipientDID = (toDID || "").trim();
    if (!recipientDID || !selfDID) {
      return status;
    }
    if (recipientDID.startsWith("did:aw:")) {
      if (recipientStableID) return status;
      // Legacy shape: stable did:aw was carried in to_did.
      // If we have a self stable_id, treat it as the recipient binding.
      if (selfStableID) {
        return recipientDID.toLowerCase() === selfStableID.toLowerCase() ? status : "identity_mismatch";
      }
      return status;
    }
    return recipientDID === selfDID ? status : "identity_mismatch";
  }

  private requiresStableIdentityCheck(
    status: VerificationStatus | undefined,
    fromDID: string | undefined,
    fromStableID: string | undefined,
  ): boolean {
    return status === "verified" && Boolean(fromDID) && Boolean(fromStableID?.startsWith("did:aw:"));
  }

  private unavailableAgentMeta(): AgentMeta {
    return {
      identityScope: "global",
      custody: "self",
      resolved: false,
      resolutionError: "unavailable",
    };
  }

  /** Whether the address is pinned to this sender and, for a stable identity, to this key. */
  private pinnedToKey(
    store: PinStore,
    trustAddress: string,
    fromDID: string,
    fromStableID: string | undefined,
  ): boolean {
    const pinKey = store.addresses.get(trustAddress);
    if (pinKey === undefined) return false;
    if (pinKey === fromDID) return true;
    return !!fromStableID && pinKey === fromStableID && store.pins.get(pinKey)?.did_key === fromDID;
  }

  private unresolvedMetadataResult(meta: AgentMeta): TrustResult {
    return {
      status: meta.resolutionError === "not_found" ? "identity_mismatch" : "verification_stale",
      stored: false,
    };
  }

  private async prepareStableIdentityRegistry(
    store: PinStore,
    status: VerificationStatus | undefined,
    trustAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
  ): Promise<PreparedStableIdentityCheck | undefined> {
    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) return undefined;

    // Registry verification can await DNS and HTTP. It is seeded from the
    // checkpoint held for whichever registry answers, recorded here, and the
    // same values are revalidated in the trust critical section before the
    // result applies.
    let seed: CheckpointSeed | undefined;
    const result = await this.registry.verifyStableIdentity(trustAddress, fromStableID!, fromDID, (registryURL) => {
      const held = this.heldCheckpoint(store, registryURL, fromStableID!);
      seed = { registryURL, checkpoint: held?.checkpoint, fromPin: held?.fromPin ?? false };
      return held?.head;
    });
    return { seed, result };
  }

  /**
   * The checkpoint held for stableID at registryURL; without one, the anchor an
   * earlier client kept on the pin, offered as the seed it is carried from. An
   * unreadable checkpoint seeds nothing: verification then runs from the log.
   */
  private heldCheckpoint(store: PinStore, registryURL: string, stableID: string)
    : { head: VerifiedLogHead; checkpoint: PinCheckpoint; fromPin: boolean } | undefined {
    let mapped: VerifiedLogHead | undefined;
    try {
      mapped = store.receivedIdentityCheckpoint(registryURL, stableID);
    } catch {
      mapped = undefined;
    }
    if (mapped) return { head: mapped, checkpoint: { seq: mapped.seq, entryHash: mapped.entryHash }, fromPin: false };
    const anchor = this.pinCheckpoint(store, stableID);
    if (!anchor) return undefined;
    return {
      head: { seq: anchor.seq, entryHash: anchor.entryHash, stateHash: "",
        currentDidKey: store.pins.get(stableID)?.did_key ?? "", fetchedAt: 0 },
      checkpoint: anchor,
      fromPin: true,
    };
  }

  private applyPreparedStableIdentityRegistry(
    store: PinStore,
    status: VerificationStatus | undefined,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    prepared: PreparedStableIdentityCheck | undefined,
  ): RegistryEvidence {
    const none = (result: VerificationStatus | undefined): RegistryEvidence =>
      ({ status: result, confirmedCurrentKey: false, movedRegistry: false, carriesPinAnchor: false });
    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) return none(status);
    if (!prepared) return none("verification_stale");

    // Evidence verified against an older anti-rollback anchor cannot be applied
    // after another decision advances or replaces that anchor. Degrade this
    // message rather than resolving again while holding the pin lock.
    if (prepared.seed) {
      const held = this.heldCheckpoint(store, prepared.seed.registryURL, fromStableID!);
      if (!this.sameCheckpoint(held?.checkpoint, prepared.seed.checkpoint)) return none("verification_stale");
    }

    const registryResult = prepared.result;
    if (registryResult.outcome === "STALE_CACHE") return none("verification_stale");
    if (registryResult.outcome === "HARD_ERROR") return none("identity_mismatch");
    if (
      registryResult.outcome === "OK_VERIFIED"
      && registryResult.currentDidKey
      && registryResult.currentDidKey !== fromDID
    ) {
      return none("identity_mismatch");
    }
    const registryURL = registryResult.registryURL;
    return {
      status,
      confirmedCurrentKey: registryResult.outcome === "OK_VERIFIED" && registryResult.currentDidKey === fromDID,
      movedRegistry: !!registryResult.newCheckpoint && !!registryURL
        && store.identityCheckpointRegistries(fromStableID!).some((registry) => registry !== registryURL),
      verifiedHead: registryResult.verifiedHead,
      registryURL,
      carriesPinAnchor: prepared.seed?.fromPin ?? false,
    };
  }

  private pinCheckpoint(store: PinStore, stableID: string): PinCheckpoint | undefined {
    const pin = store.pins.get(stableID);
    if (!pin?.log_seq || !pin.log_entry_hash) return undefined;
    return { seq: pin.log_seq, entryHash: pin.log_entry_hash };
  }

  private sameCheckpoint(
    left: PinCheckpoint | undefined,
    right: PinCheckpoint | undefined,
  ): boolean {
    if (!left || !right) return left === right;
    return left.seq === right.seq && left.entryHash === right.entryHash;
  }

  /**
   * Record a verified head as the checkpoint for (registry, stable ID). Only
   * ever advances; a rollback or fork is refused, and the message is then
   * stale. A head carried from the anchor kept on the pin clears the pin's copy.
   */
  private persistIdentityCheckpoint(store: PinStore, write: {
    registryURL?: string;
    stableID?: string;
    head?: VerifiedLogHead;
    carriesPinAnchor: boolean;
  }): boolean | "refused" {
    const { registryURL, stableID, head } = write;
    if (!registryURL || !stableID || !head || !isValidDidLogSequence(head.seq) || !head.entryHash.trim()) return false;
    let advanced: boolean;
    try {
      advanced = store.advanceReceivedIdentityCheckpoint(registryURL, stableID, head);
    } catch {
      return "refused";
    }
    const cleared = write.carriesPinAnchor ? store.clearPinLogAnchor(stableID) : false;
    return advanced || cleared;
  }

  private checkTOFUPinWithMeta(
    store: PinStore,
    status: VerificationStatus | undefined,
    rawAddress: string,
    trustAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    rotationAnnouncement: RotationAnnouncement | undefined,
    replacementAnnouncement: ReplacementAnnouncement | undefined,
    meta: AgentMeta,
    registry: Pick<RegistryEvidence, "confirmedCurrentKey" | "movedRegistry">,
  ): TrustResult {
    const registryConfirmedCurrentKey = registry.confirmedCurrentKey;
    if (
      !status
      || (status !== "verified" && status !== "verified_custodial")
      || !fromDID
      || !trustAddress
      || !meta.resolved
    ) {
      return { status, stored: false };
    }

    if (meta.identityScope === "local") {
      return { status, stored: releaseTeamNamePin(store, rawAddress, trustAddress, this.now()) };
    }

    if (meta.custody === "custodial" && status === "verified") {
      status = "verified_custodial";
    }

    if (fromStableID && !fromStableID.startsWith("did:aw:")) {
      fromStableID = undefined;
    }

    let pinKey = fromDID;
    if (fromStableID) {
      pinKey = fromStableID;
      const existingDID = store.addresses.get(trustAddress);
      if (existingDID === fromDID) {
        const rekey = store.bindStableIdentity(fromDID, fromStableID);
        if (rekey.status === "conflict") {
          // A stable id is one key and a pin carries one address, so an
          // identity already pinned at another address cannot also move onto
          // that key here. Keep both pins and stay on the did:key for this
          // address, so the check below is made against the key the reverse
          // index actually holds. Failing the message instead would report a
          // legitimate sender as untrusted for being reachable twice.
          pinKey = fromDID;
        }
      }
    }

    // The address belongs to this sender when the registry confirmed the
    // stable identity's current key, or the authority for the address named
    // the signing key and the stable identity the sender claims.
    const namedByAuthority = !!meta.did && meta.did === fromDID
      && (!fromStableID || meta.stableID === fromStableID);
    const pinResult = store.checkPin(trustAddress, pinKey, meta.identityScope);
    switch (pinResult) {
      case "new":
        // A pin is written only for a sender the registry confirmed.
        if (!registryConfirmedCurrentKey && !namedByAuthority) {
          // The authority knows the address; with no current key reported for
          // a stable identity the signing key could not be checked, and
          // otherwise the address is not this sender's.
          return {
            status: !meta.did && fromStableID ? "verification_stale" : "identity_mismatch",
            stored: false,
          };
        }
        store.recordConfirmedIdentity(pinKey, trustAddress, fromStableID, fromDID);
        return { status, stored: true };
      case "ok": {
        // A pin does not outlast the authority's own answer: the address now
        // belongs to another key.
        if (!fromStableID && meta.did && meta.did !== fromDID) {
          return { status: "identity_mismatch", stored: false };
        }
        if (fromStableID) {
          const pin = store.pins.get(pinKey);
          if (pin?.did_key && pin.did_key !== fromDID) {
            // Same stable identity, different did:key: this is key rotation,
            // which the DID log DOES prove (did:aw -> did:key), so a verified
            // registry chain is sufficient here. It says nothing about address
            // ownership — that is enforced in the mismatch branch below.
            // Across a registry move the new registry's chain has no checkpoint
            // behind it: the pin's key binding decides, and a key other than
            // the pinned one is a mismatch (docs/trust-model.md).
            if (registryConfirmedCurrentKey && !registry.movedRegistry) {
              store.recordVerifiedIdentity(pinKey, trustAddress, fromStableID, fromDID);
              return { status, stored: true };
            }
            if (
              !this.verifyRotationAnnouncement(rotationAnnouncement, fromDID, pin.did_key)
              && !this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, pin.did_key, meta)
            ) {
              return { status: "identity_mismatch", stored: false };
            }
          }
        }
        // The steady state: an already-pinned sender presenting the key it is
        // pinned to. Nothing here is a continuity claim, so it commits only when
        // the store actually changed - otherwise every accepted message forces a
        // commit and the resident processes sharing this file spend their time
        // losing CAS races instead of delivering wakes (aweb-abdk). A store left
        // undurable by an earlier failure is still persisted: that is decided by
        // the caller, which commits on `stored || hasUndurableChanges()`.
        return { status, stored: store.recordVerifiedIdentity(pinKey, trustAddress, fromStableID, fromDID) };
      }
      case "mismatch": {
        const pinnedKey = store.addresses.get(trustAddress) || "";
        // A verified DID log proves did:aw -> did:key. It proves NOTHING about
        // which address that identity may claim, so it is not authority to take
        // over an address pinned to a different stable identity: an attacker who
        // legitimately owns did:aw:attacker can have a wholly valid log. Only the
        // address authority can authorize the transfer, via a replacement
        // announcement signed by the namespace controller named in the address's
        // _awid DNS TXT record. Absent that proof the pin stands and the mismatch
        // is reported (default-aajc.8).
        if (fromStableID && pinnedKey === fromStableID) {
          const pin = store.pins.get(pinnedKey);
          if (pin?.did_key === fromDID) {
            store.recordVerifiedIdentity(pinnedKey, trustAddress, fromStableID);
            return { status, stored: true };
          }
          if (
            pin?.did_key
            && (
              this.verifyRotationAnnouncement(rotationAnnouncement, fromDID, pin.did_key)
              || this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, pin.did_key, meta)
            )
          ) {
            store.recordVerifiedIdentity(pinnedKey, trustAddress, fromStableID, fromDID);
            return { status, stored: true };
          }
        }

        if (
          this.verifyRotationAnnouncement(rotationAnnouncement, fromDID, pinnedKey)
          || this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, pinnedKey, meta)
        ) {
          store.replaceVerifiedIdentity(pinnedKey, pinKey, trustAddress, fromStableID, fromDID);
          return { status, stored: true };
        }
        return { status: "identity_mismatch", stored: false };
      }
      case "skipped":
        return { status, stored: false };
    }
  }

  private verifyRotationAnnouncement(
    announcement: RotationAnnouncement | undefined,
    messageDID: string,
    pinnedDID: string,
  ): boolean {
    if (
      !announcement
      || !announcement.old_did
      || !announcement.new_did
      || !announcement.old_key_signature
      || !announcement.timestamp
    ) {
      return false;
    }
    if (!isTimestampFresh(announcement.timestamp)) return false;
    if (announcement.new_did !== messageDID) return false;
    if (announcement.old_did !== pinnedDID) return false;

    try {
      const oldPub = extractPublicKey(announcement.old_did);
      return verifyBytes({signature: b64Decode(announcement.old_key_signature), message: new TextEncoder().encode(canonicalRotationJSON(announcement.old_did, announcement.new_did, announcement.timestamp)), publicKey: oldPub});
    } catch {
      return false;
    }
  }

  private verifyReplacementAnnouncement(
    address: string,
    announcement: ReplacementAnnouncement | undefined,
    messageDID: string,
    pinnedDID: string,
    meta: AgentMeta,
  ): boolean {
    if (
      !announcement
      || !announcement.address
      || !announcement.old_did
      || !announcement.new_did
      || !announcement.controller_did
      || !announcement.timestamp
      || !announcement.controller_signature
    ) {
      return false;
    }
    if (!isTimestampFresh(announcement.timestamp)) return false;
    if (announcement.address !== address || announcement.new_did !== messageDID || announcement.old_did !== pinnedDID) {
      return false;
    }
    if (!meta.controllerDid || meta.controllerDid !== announcement.controller_did) {
      return false;
    }

    try {
      const controllerPub = extractPublicKey(announcement.controller_did);
      return verifyBytes({signature: b64Decode(announcement.controller_signature), message: new TextEncoder().encode(
          canonicalReplacementJSON(
            announcement.address,
            announcement.controller_did,
            announcement.old_did,
            announcement.new_did,
            announcement.timestamp,
          ),
        ), publicKey: controllerPub});
    } catch {
      return false;
    }
  }

  private canonicalTrustAddress(address: string): string {
    const trimmed = address.trim();
    if (!trimmed) return "";
    if (trimmed.includes("/") || trimmed.includes("~")) {
      return trimmed;
    }
    return this.teamID ? `${this.teamID}/${trimmed}` : trimmed;
  }

  private verifyLocalSenderAgainstResolvedMetadata(
    store: PinStore,
    rawAddress: string,
    trustAddress: string,
    fromDID: string,
    fromStableID: string | undefined,
    resolved: AgentMeta,
  ): TrustResult {
    if (!resolved.resolved) return this.unresolvedMetadataResult(resolved);
    if (resolved.identityScope !== "local") {
      return { status: "identity_mismatch", stored: false };
    }
    return this.verifyResolvedLocalSender(store, rawAddress, trustAddress, fromDID, fromStableID, resolved, "verified");
  }

  /**
   * A sender the roster calls local: the key it names signed the message, and
   * the message claims no stable ID, which a local identity does not have.
   */
  private verifyResolvedLocalSender(
    store: PinStore,
    rawAddress: string,
    trustAddress: string,
    fromDID: string,
    fromStableID: string | undefined,
    fresh: AgentMeta,
    acceptedStatus: VerificationStatus,
  ): TrustResult {
    if (!fresh.did) {
      return { status: "verification_stale", stored: false };
    }
    if (fresh.did !== fromDID || fromStableID) {
      return { status: "identity_mismatch", stored: false };
    }
    // The previous holder of a team-scoped member name keeps its pin under a
    // retired key (the delivering server never deletes a pin); a real
    // domain/name address is not released here.
    return { status: acceptedStatus, stored: releaseTeamNamePin(store, rawAddress, trustAddress, this.now()) };
  }

  private async resolveAgentMeta(
    address: string, forceRefresh = false, presentationRoster?: PresentationRoster,
  ): Promise<AgentMeta> {
    const rawAddress = address.trim();
    const trustAddress = this.canonicalTrustAddress(rawAddress);
    if (!trustAddress) {
      return { identityScope: "global", custody: "self", resolved: false };
    }
    const cached = this.metaCache.get(trustAddress);
    if (!forceRefresh && !presentationRoster && cached && this.now() <= cached.expiresAt) return cached.meta;

    try {
      const identity = await this.resolveIdentity(rawAddress, forceRefresh, presentationRoster);
      const meta: AgentMeta = {
        did: identity.did,
        stableID: identity.stableID,
        identityScope: identity.identityScope,
        custody: identity.custody || "self",
        controllerDid: identity.controllerDid,
        resolved: true,
      };
      if (!presentationRoster) {
        this.metaCache.set(trustAddress, { meta, expiresAt: this.now() + AGENT_META_CACHE_TTL_MS });
      }
      return meta;
    } catch (error) {
      const statusCode = (error as { statusCode?: unknown } | undefined)?.statusCode;
      const meta: AgentMeta = {
        identityScope: "global",
        custody: "self",
        resolved: false,
        resolutionError: error instanceof IncompleteTeamRosterError
          ? "incomplete"
          : statusCode === 404 ? "not_found" : "unavailable",
      };
      if (!presentationRoster) {
        this.metaCache.set(trustAddress, {
          meta,
          expiresAt: this.now() + this.jitteredTTL(
            AGENT_META_FAILURE_CACHE_MIN_MS,
            AGENT_META_FAILURE_CACHE_JITTER_MS,
          ),
        });
      }
      return meta;
    }
  }

  private jitteredTTL(minimum: number, jitter: number): number {
    const random = Math.max(0, Math.min(0.999999999, this.random()));
    return minimum + Math.floor(random * jitter);
  }

  private teamRosterAliasReference(address: string): string | undefined {
    const client = this.client as APIClient & { hasTeamCertificateAuth?: (teamID: string) => boolean };
    return teamRosterAliasReference(
      address,
      this.teamID,
      typeof client.hasTeamCertificateAuth === "function",
    );
  }

  private async resolveIdentity(
    address: string, forceRefresh = false, presentationRoster?: PresentationRoster,
  ): Promise<ResolvedIdentity> {
    const trimmed = address.trim();
    if (!trimmed) {
      throw new Error("missing address");
    }
    const localAlias = this.teamRosterAliasReference(trimmed);
    if (localAlias === undefined) {
      if (trimmed.includes("/")) {
        return this.registry.resolveIdentity(trimmed);
      }
      throw new Error(`unsupported local address ${trimmed}`);
    }
    const qualifiedTeamPrefix = `${this.teamID.toLowerCase()}/`;
    if (!(this.client.hasTeamRosterAuth?.(this.teamID) ?? this.client.hasTeamCertificateAuth(this.teamID))) {
      throw new Error("team roster resolution requires authenticated team access");
    }

    // One member by key (aweb-aegq.4.9). Only a server without the lookup
    // routes is read through the roster, as before.
    const member = await this.lookupMember(localAlias);
    if (member === null) {
      throw Object.assign(new Error(`local alias ${localAlias} is not a current member of the authenticated team`), {
        statusCode: 404,
      });
    }
    if (member !== undefined) return this.localIdentity(member, localAlias);

    const roster = presentationRoster
      ? await presentationRoster(localAlias)
      : await this.resolveAuthenticatedTeamRoster(forceRefresh);
    const response = roster.byAlias.get(localAlias);
    if (!response) {
      if (roster.incomplete) throw new IncompleteTeamRosterError();
      // A forced refresh was selected for a cached local key or absent alias.
      // Its projected domain address must not fall through to global authority
      // when the authenticated roster says that local member is gone.
      if (!forceRefresh && trimmed.includes("/") && !trimmed.toLowerCase().startsWith(qualifiedTeamPrefix)) {
        return this.registry.resolveIdentity(trimmed);
      }
      throw Object.assign(new Error(`local alias ${localAlias} is absent from the authenticated team roster`), {
        statusCode: 404,
      });
    }
    return this.localIdentity(response, localAlias);
  }

  /**
   * The member by alias, read fresh by key: the member, null for a definitive
   * absence (member_not_found, or a certificate out of standing, which the
   * roster omits too), or undefined when the server lacks the routes.
   */
  private async lookupMember(alias: string): Promise<LocalAgentResolution | null | undefined> {
    if (this.memberLookupUnsupported || typeof this.client.memberByAlias !== "function") return undefined;
    let member: MemberLookupResponse;
    try {
      member = await this.client.memberByAlias<MemberLookupResponse>(alias);
    } catch (error) {
      const refusal = lookupRefusal(error);
      if (refusal === "member_not_found") return null;
      if (refusal === MEMBER_LOOKUP_UNSUPPORTED) {
        this.memberLookupUnsupported = true;
        return undefined;
      }
      throw error;
    }
    if ((member.team_id || "").trim() !== this.teamID) {
      throw new Error("member lookup answered for another team");
    }
    if (member.standing === "inactive") return null;
    if (member.standing !== "active") {
      throw new Error(`member ${alias} standing is ${JSON.stringify(member.standing)}: retry`);
    }
    return member;
  }

  private localIdentity(response: LocalAgentResolution, localAlias: string): ResolvedIdentity {
    const did = (response.did_key || "").trim();
    if (did) {
      extractPublicKey(did);
    }
    return {
      did,
      stableID: response.did_aw,
      address: response.address || `${this.teamID}/${localAlias}`,
      custody: "self",
      identityScope: normalizeIdentityScope(response.identity_scope, response.lifetime, "local"),
    };
  }

  private async resolveAuthenticatedTeamRoster(forceRefresh = false): Promise<TeamRosterSnapshot> {
    const cached = this.teamRosterCache;
    if (cached && this.now() <= cached.expiresAt) {
      if ("error" in cached) throw cached.error;
      if (!forceRefresh) return cached.roster;
    }
    if (this.teamRosterRequest) return this.teamRosterRequest;

    const read = forceRefresh && typeof this.client.getFresh === "function"
      ? this.client.getFresh<LocalAgentsResponse>("/v1/agents")
      : this.client.get<LocalAgentsResponse>("/v1/agents");
    const request = read.then((roster) => {
      if ((roster.team_id || "").trim() !== this.teamID) {
        throw new Error("team roster response does not match the authenticated team");
      }
      const byAlias = new Map<string, LocalAgentResolution>();
      for (const agent of roster.agents ?? []) {
        const alias = (agent.alias || "").trim();
        if (!byAlias.has(alias)) byAlias.set(alias, agent);
      }
      return { byAlias, incomplete: isIncompleteRoster(roster), receivedAt: this.now() };
    });
    this.teamRosterRequest = request;
    try {
      const roster = await request;
      this.teamRosterCache = {
        roster,
        expiresAt: this.now() + TEAM_ROSTER_CACHE_TTL_MS,
      };
      return roster;
    } catch (error) {
      // A shared failure needs a short quiet interval too. Starting it when the
      // request settles ensures a full client timeout cannot consume the backoff.
      this.teamRosterCache = {
        error,
        expiresAt: this.now() + this.jitteredTTL(
          TEAM_ROSTER_FAILURE_BACKOFF_MIN_MS,
          TEAM_ROSTER_FAILURE_BACKOFF_JITTER_MS,
        ),
      };
      throw error;
    } finally {
      if (this.teamRosterRequest === request) this.teamRosterRequest = undefined;
    }
  }
}

function teamRosterAliasReference(value: string, teamID: string, includeProjectedAddress: boolean): string | undefined {
  const trimmed = value.trim();
  const configuredTeamID = teamID.trim();
  if (!trimmed || !configuredTeamID || trimmed.includes("~") || trimmed.startsWith("did:")) return undefined;
  if (!trimmed.includes("/")) return trimmed;
  const separator = trimmed.indexOf("/");
  if (separator <= 0 || trimmed.indexOf("/", separator + 1) !== -1) return undefined;
  const qualifier = trimmed.slice(0, separator).trim().toLowerCase();
  const alias = trimmed.slice(separator + 1).trim();
  if (!alias) return undefined;
  const namespace = configuredTeamID.split(":", 2)[1]?.trim().toLowerCase();
  if (qualifier !== configuredTeamID.toLowerCase() && (!includeProjectedAddress || qualifier !== namespace)) return undefined;
  return alias;
}

function isTimestampFresh(value: string): boolean {
  const time = Date.parse(value);
  if (Number.isNaN(time)) return false;
  return Math.abs(Date.now() - time) <= ANNOUNCEMENT_MAX_AGE_MS;
}

export function canonicalRotationJSON(oldDID: string, newDID: string, timestamp: string): string {
  return canonicalStringObject([
    ["new_did", newDID],
    ["old_did", oldDID],
    ["timestamp", timestamp],
  ]);
}

export function canonicalReplacementJSON(
  address: string,
  controllerDID: string,
  oldDID: string,
  newDID: string,
  timestamp: string,
): string {
  return canonicalStringObject([
    ["address", address],
    ["controller_did", controllerDID],
    ["new_did", newDID],
    ["old_did", oldDID],
    ["timestamp", timestamp],
  ]);
}

function b64Decode(value: string): Uint8Array {
  // Rotation and replacement announcements are remote signed data. Throw on
  // malformed raw base64 before ed.verify so rejection does not depend on how
  // the verifier treats an empty signature.
  return decodeRawStdBase64(value);
}
/**
 * Frees a team-scoped member name the roster gives to a local identity: the
 * previous holder's pin moves to a retired key that keeps its record and
 * anti-rollback anchor, since the delivering server never deletes a pin
 * (Antares 2e8881d7). A real domain/name address is not a team name: its pin
 * is never touched here. Returns whether the store changed.
 */
// A legacy-format signature (verified_legacy: the signed envelope has no
// conversation claim) names the envelope's format, not a trust result. Its
// sender runs the same checks as a current-format sender, and the message
// keeps verified_legacy only when they pass; a failed check gives the same
// outcome as for a current-format message.
function statusToCheck(status: VerificationStatus | undefined): VerificationStatus | undefined {
  return status === "verified_legacy" ? "verified" : status;
}

export function checkedAsVerified<T extends { status: VerificationStatus | undefined }>(
  status: VerificationStatus | undefined,
  check: (status: VerificationStatus | undefined) => T,
): T {
  const result = check(statusToCheck(status));
  return status === "verified_legacy" && result.status === "verified"
    ? { ...result, status: "verified_legacy" }
    : result;
}

export function releaseTeamNamePin(store: PinStore, rawAddress: string, trustAddress: string, now: number): boolean {
  if (!isTeamScopedName(rawAddress)) return false;
  const retiredAt = new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z");
  let moved = false;
  for (const key of new Set([trustAddress, rawAddress.trim()])) {
    if (key) moved = store.retireAddress(key, `retired:${key}@${retiredAt}`) || moved;
  }
  return moved;
}

/** A member name: bare, or qualified by its team (team:domain/name); never a domain/name address. */
export function isTeamScopedName(reference: string): boolean {
  const value = reference.trim();
  if (!value) return false;
  if (!value.includes("/") && !value.includes("~")) return true;
  const slash = value.indexOf("/");
  const team = value.slice(0, slash);
  const name = value.slice(slash + 1).trim();
  const colon = team.indexOf(":");
  return colon > 0 && colon === team.lastIndexOf(":") && colon < team.length - 1 && name !== "" && !name.includes("/");
}
