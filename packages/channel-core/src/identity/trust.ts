import { verifyBytes } from "./signature_wire.js";
import { isTrustedVerificationStatus } from "./signing.js";
import { KeptAnswers } from "./kept_answers.js";
import { readReceivedIdChain, type ReceivedIdChain } from "./received_id_chain.js";
import type { APIClient } from "../api/client.js";
import type { VerificationStatus } from "./signing.js";
import { extractPublicKey } from "./did.js";
import {
  RegistryResolver,
  isValidDidLogSequence,
  teamNamespace,
  type EarlyReceivedKeyRead,
  type IdentityHome,
  type StableIdentityVerification,
  type ReadEnrollment,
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

/** What was asked about a sender's permanent ID, before the trust critical section. */
interface IdentityAnswer {
  /** The ID's home when it was asked; "several" when states at more than one registry leave it open. */
  home?: IdentityHome | "several";
  /** Without a home: the anchor an earlier client kept on the pin, which seeded the check. */
  anchor?: PinCheckpoint;
  result: StableIdentityVerification;
  /** Every key in the history of the registry that was asked; read only for an entry that has no state and another key. */
  history?: string[];
}

/** What that answer says of the message, on the newest state of the store. */
interface JudgedIdentity {
  status: "verified" | "identity_mismatch" | "verification_stale";
  /** The state to record: what the home itself answered, whatever becomes of the message. */
  record?: IdentityHome;
  /** There was no home, and record makes one: only for a message that comes out verified. */
  makesHome?: boolean;
  moved?: boolean;
}

/** How a sender comes: under an address, or by a member row, which may name the member's key. */
type SenderWay = { address: string } | { rowKey: string | undefined };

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
  answer?: IdentityAnswer;
  rowKey?: string;
}

interface ResolvedTrustMetadata {
  trustAddress: string;
  meta: AgentMeta;
  stableIdentityCheck?: IdentityAnswer;
  receivedSender?: ReceivedSenderCheck;
  receivedLocalSender?: { did: string; status: VerificationStatus };
  /** The address that only the row gives was not confirmed. */
  withoutAddress?: boolean;
  /** What the name that the message signs makes of a sender who is verified otherwise. */
  nameStatus?: "identity_mismatch" | "verification_stale";
}

interface ResolveTrustContext {
  pinStore: PinStore;
  fromDID: string | undefined;
  verificationAddress: string;
  senderAddress?: string;
  senderMembership?: SenderMembership;
  senderTeamID?: string;
  projectedSenderDID?: string;
  /** The name or address the message signs for its sender, empty when it signs none. */
  signedName?: string;
  /** The service's own name for the sender, in the message's row. */
  senderName?: string;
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

export interface KeyProof { registryURL: string; enrollment?: ReadEnrollment }

export interface TrustResult {
  status: VerificationStatus | undefined;
  stored: boolean;
  /** The reader's state of the sender is not the one that was asked about: ask again. */
  moved?: boolean;
  /** No registry confirmed the address that the row gives: it is not to be shown. */
  withoutAddress?: boolean;
  /** Of a verified sender with a permanent ID, the registry whose answer proved the key, and what that answer says of the enrollment. */
  keyFrom?: KeyProof;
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
  private readonly metaCache = new KeptAnswers().map<AgentMetaCacheEntry>();
  private readonly preparedMetadata = new WeakSet<ResolvedTrustMetadata>();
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

  /** keyFrom is what proved the sender's key (TrustResult): it says whether the ID is enrolled. */
  verifyResponsibility(message: ReceivedIdChain, authenticated: boolean, keyFrom?: KeyProof) {
    return readReceivedIdChain(message, authenticated, {
      evidence: (chain, subject, domain) => this.registry.idStatus.evidence(chain, subject, domain),
      enrollmentFor: async (id) => keyFrom ? this.registry.enrollmentAt(keyFrom.registryURL, id, message.from_did || "", keyFrom.enrollment) : { state: "unknown", domain: null },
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
    if (claimsNoPermanentID(fromStableID)) return undefined;
    if (context && !fromStableID && (this.teamID || context.senderMembership)) {
      const resolved: ResolvedTrustMetadata = {
        trustAddress: this.canonicalTrustAddress(trimmedAddress), meta: this.unavailableAgentMeta(),
        receivedLocalSender: await this.checkSenderWithoutID(status, trimmedAddress, context),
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
    const rosterAlias = this.teamRosterAliasReference(trimmedAddress, !!fromStableID);
    const trustAddress = this.canonicalTrustAddress(trimmedAddress);
    const presentationRoster = rosterAlias !== undefined && isTrustedVerificationStatus(status)
      ? context?.presentationRoster
      : undefined;
    // Of a sender with a permanent ID, the address says only whose it is.
    const withID = !!fromStableID;
    let meta: AgentMeta;
    if (presentationRoster) {
      // The presentation owns roster freshness. Keep the ordinary registry
      // fallback for a projected address missing from a complete roster.
      meta = await this.resolveAgentMeta(trimmedAddress, withID,
        (alias) => presentationRoster(alias, context?.fromDID));
    } else {
      meta = await this.resolveAgentMeta(trimmedAddress, withID);
    }
    // Whose the address is may not be told now: the ID's home still says the key.
    const addressUnread = withID && !meta.resolved && meta.resolutionError === "unavailable";
    const stableIdentityCheck = context && (addressUnread || (meta.resolved && meta.identityScope !== "local"))
      ? await this.prepareStableIdentityRegistry(
        context.pinStore,
        status,
        context.verificationAddress,
        context.fromDID,
        fromStableID,
        addressUnread,
      )
      : undefined;
    const signedName = context && signsOnlyAName(context.signedName) ? signedLabel(context.signedName!) : undefined;
    let nameStatus: ResolvedTrustMetadata["nameStatus"], receivedSender: ReceivedSenderCheck | undefined;
    if (signedName && withID) {
      // Only the row gives the address. Its registry was asked, and where it does not say
      // that it is this ID's, the address counts for nothing: a sender without one.
      const { registryURL, claimedAddress } = stableIdentityCheck?.result ?? {};
      if (!registryURL || claimedAddress) receivedSender = await this.prepareReceivedSender(status, fromStableID!, context!);
      else nameStatus = this.signedNameStatus(signedName, trimmedAddress, fromStableID!, context!.senderMembership);
    }
    const resolved: ResolvedTrustMetadata = receivedSender ? { trustAddress, meta: this.unavailableAgentMeta(), receivedSender, withoutAddress: true }
      : { trustAddress, meta, stableIdentityCheck, nameStatus };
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
    const result = checkedAsVerified(verificationStatus, (status) => this.normalizeTrustDecision(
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
    const { registryURL, enrollment } = (resolved?.receivedSender?.answer ?? resolved?.stableIdentityCheck)?.result ?? {};
    return {
      ...result,
      ...(registryURL && isTrustedVerificationStatus(result.status) ? { keyFrom: { registryURL, ...(enrollment ? { enrollment } : {}) } } : {}),
      ...(resolved?.withoutAddress ? { withoutAddress: true } : {}),
    };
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
    if (acceptedInput && claimsNoPermanentID(fromStableID)) return { status: "identity_mismatch", stored: false };
    if (resolved?.receivedLocalSender) {
      const local = resolved.receivedLocalSender;
      if (!acceptedInput || recipientBindingMismatch) return { status, stored: false };
      if (local.did !== fromDID || fromStableID) return { status: "verification_stale", stored: false };
      // A sender with no permanent ID is their key, so there is nothing to pin:
      // another key is another sender. What a pin does for the others, the
      // member row does here, at every read: it names the member's current key.
      return { status: local.status, stored: false };
    }
    if (resolved?.receivedSender) {
      const received = resolved.receivedSender;
      if (!acceptedInput || recipientBindingMismatch || !fromDID) return { status, stored: false };
      if (received.fromDID !== fromDID || received.stableID !== fromStableID) {
        return { status: "verification_stale", stored: false };
      }
      if (!received.answer) return { status: received.status, stored: false };
      const judged = this.judgeIdentity(store, received.stableID, fromDID, received.answer, { rowKey: received.rowKey });
      if (judged.moved) return { status: judged.status, stored: false, moved: true };
      const recorded = judged.record && this.recordState(store, received.stableID, judged.record);
      return { status: recorded === "refused" && judged.status === "verified" ? "verification_stale" : judged.status, stored: recorded === true };
    }
    if (!status || !rawAddress.trim()) return { status, stored: false };

    const acceptedSignature = isTrustedVerificationStatus(status);
    if (!acceptedSignature || recipientBindingMismatch || !fromDID) return { status, stored: false };

    const trustAddress = this.canonicalTrustAddress(rawAddress);
    const meta = resolved?.meta || this.unavailableAgentMeta();
    if (!meta.resolved) {
      // A key alone that was pinned earlier stands while its address cannot be asked.
      if (meta.resolutionError === "unavailable" && !fromStableID && store.addresses.get(trustAddress) === fromDID) {
        return { status, stored: false };
      }
      // The registry no longer has a pinned sender's address, and the message
      // is signed by the pinned key: not a forgery, not current either
      // (docs/trust-model.md; Antares 2e8881d7).
      if (meta.resolutionError === "not_found" && this.pinnedToKey(store, trustAddress, fromDID, fromStableID)) {
        return { status: "verification_stale", stored: false };
      }
      // Of a sender with a permanent ID, its home was asked for the key, below.
      if (meta.resolutionError !== "unavailable" || !resolved?.stableIdentityCheck) return this.unresolvedMetadataResult(meta);
    }

    // The message claims a permanent ID, which a local member does not have.
    if (meta.identityScope === "local") return { status: "identity_mismatch", stored: false };

    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) {
      return this.checkTOFUPinWithMeta(store, status, rawAddress.trim(), trustAddress, fromDID, fromStableID,
        rotationAnnouncement, replacementAnnouncement, meta, { confirmedCurrentKey: false });
    }
    if (!resolved?.stableIdentityCheck) return { status: "verification_stale", stored: false };
    const judged = this.judgeIdentity(store, fromStableID!, fromDID, resolved.stableIdentityCheck, { address: trustAddress });
    if (judged.moved) return { status: judged.status, stored: false, moved: true };
    // An address that is pinned to another identity is not this one's until its
    // namespace says so; while that cannot be asked, the message waits (judgeIdentity).
    const holder = store.addresses.get(trustAddress);
    const another = meta.resolved && holder !== undefined && holder !== fromStableID && holder !== fromDID
      && !this.verifyReplacementAnnouncement(trustAddress, replacementAnnouncement, fromDID, holder, meta);
    const verdict = another ? "identity_mismatch"
      : judged.status === "verified" && resolved.nameStatus ? resolved.nameStatus
      // The address is another's, though its ID's key could not be read.
      : judged.status === "verification_stale" && meta.resolved && meta.stableID !== fromStableID
        && !resolved.stableIdentityCheck.result.claimedAddress ? "identity_mismatch"
      : judged.status;
    // The state first: where it cannot be recorded, no pin is written either.
    // What the home answers is recorded whatever becomes of the message; only
    // one that comes out verified gives an ID its home.
    const recorded = judged.record && (verdict === "verified" || !judged.makesHome)
      ? this.recordState(store, fromStableID!, judged.record) : false;
    if (verdict !== "verified") return { status: verdict, stored: recorded === true };
    if (recorded === "refused") return { status: "verification_stale", stored: false };
    // Nothing is written on the word of a silent home.
    if (!judged.record) return { status, stored: false };
    const pinResult = this.checkTOFUPinWithMeta(store, status, rawAddress.trim(), trustAddress, fromDID, fromStableID,
      rotationAnnouncement, replacementAnnouncement, meta.resolved ? meta : { ...meta, stableID: fromStableID, resolved: true }, { confirmedCurrentKey: true });
    return recorded ? { ...pinResult, stored: true } : pinResult;
  }

  /**
   * A sender whose message claims no permanent ID (docs/identity-messaging-contract.md,
   * "Received cross-team local senders"): verified only by an active member row that
   * names the key that signed. What the message signs of its sender, a name and a
   * team, is compared with the row and never looked up. Where the service holds no
   * row, the reader's own team is asked for the one member of the row's name: that
   * can contradict the sender and never verify them, for it says nothing of the
   * standing of their certificate.
   */
  private async checkSenderWithoutID(status: VerificationStatus | undefined, rawAddress: string, context: ResolveTrustContext)
    : Promise<{ did: string; status: VerificationStatus }> {
    const fromDID = context.fromDID || "";
    const result = { did: fromDID, status: status || "unverified" };
    if (!isTrustedVerificationStatus(result.status)) return result;
    const member = context.senderMembership;
    const signedTeam = context.senderTeamID || "";
    const label = signedLabel(context.signedName ?? context.verificationAddress);
    const teams = [member?.team_id, signedTeam].filter((team): team is string => !!team);
    const contradicted = !!member?.member_did_aw || member?.state === "inactive"
      // Mail signed before a replace-key does not verify (aweb-aegm.11).
      || (!!member?.member_did_key && member.member_did_key !== fromDID)
      || (!!context.projectedSenderDID && context.projectedSenderDID !== fromDID)
      || new Set(teams).size > 1
      || (!!label.did && label.did !== fromDID)
      || (!!label.name && !!member?.member_alias && label.name !== member.member_alias)
      || (!!label.team && teams.some((team) => label.team !== team && label.team !== teamNamespace(team)));
    if (contradicted) return { ...result, status: "identity_mismatch" };
    if (member?.state === "active" && teamNamespace(member.team_id) && member.member_did_key && member.member_alias && context.projectedSenderDID) {
      try { extractPublicKey(fromDID); } catch { return { ...result, status: "identity_mismatch" }; }
      return result;
    }
    const ofOwnTeam = signedTeam ? signedTeam === this.teamID
      : !label.team || label.team === this.teamID || label.team === teamNamespace(this.teamID);
    const name = context.senderName ?? rawAddress;
    const stranger = !member?.team_id && ofOwnTeam && await this.contradictedByTeam(name, fromDID);
    return { ...result, status: stranger ? "identity_mismatch" : "verification_stale" };
  }

  /** Whether the reader's own team has no member of this name, or one with another key. */
  private async contradictedByTeam(name: string, did: string): Promise<boolean> {
    if (!name || !(this.client.hasTeamRosterAuth?.(this.teamID) ?? this.client.hasTeamCertificateAuth?.(this.teamID))) return false;
    try {
      const member = await this.lookupMember(name);
      return member === null || (!!member?.did_key && member.did_key !== did);
    } catch {
      return false;
    }
  }

  /**
   * Whether a name that the message signs is the sender's, whose address was
   * confirmed: the name in that address, or theirs as an active member of a team.
   */
  private signedNameStatus({ did, name }: ReturnType<typeof signedLabel>, address: string, stableID: string, row: SenderMembership | undefined): "identity_mismatch" | "verification_stale" | undefined {
    if (did || !name || name.toLowerCase() === address.slice(address.lastIndexOf("/") + 1).toLowerCase()) return undefined;
    const alias = row?.state === "active" && row.member_did_aw === stableID ? row.member_alias : undefined;
    return alias === name ? undefined : alias ? "identity_mismatch" : "verification_stale";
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
    if (signsOnlyAName(context.signedName)) {
      const { did, name } = signedLabel(context.signedName!);
      if (!did && membership.member_alias && membership.member_alias !== name) {
        check.status = "identity_mismatch";
        return check;
      }
    }
    check.status = "verified";
    check.rowKey = membership.member_did_key || undefined;
    check.answer = await this.askIdentity(context.pinStore, stableID, context.fromDID, (home) =>
      this.registry.verifyReceivedIdentity(this.teamID, stableID, context.fromDID!, home, context.senderIdChain, context.earlyKeyRead));
    if (check.answer.result.error) console.error("aweb: received sender identity verification:", check.answer.result.error);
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

  /**
   * Whether the address is pinned to this sender: to the key, for one who claims
   * no stable identity; else to the claimed identity with this key. An entry of
   * the key alone says nothing of an identity claimed beside it.
   */
  private pinnedToKey(
    store: PinStore,
    trustAddress: string,
    fromDID: string,
    fromStableID: string | undefined,
  ): boolean {
    const pinKey = store.addresses.get(trustAddress);
    if (pinKey === undefined) return false;
    if (!fromStableID) return pinKey === fromDID;
    const pin = store.pins.get(pinKey);
    // An identity has one entry under its ID. At another address of its own, the
    // entry stays under the key and names the ID that was confirmed.
    return pinKey === fromStableID ? pin?.did_key === fromDID : pinKey === fromDID && pin?.stable_id === fromStableID;
  }

  private unresolvedMetadataResult(meta: AgentMeta): TrustResult {
    return {
      status: meta.resolutionError === "not_found" ? "identity_mismatch" : "verification_stale",
      stored: false,
    };
  }

  /**
   * The home of stableID: the registry of the one state that this reader has of
   * it. No other registry's word about the ID's key is taken, and none adds a
   * state. States at several registries leave it open. A state that cannot be
   * read throws.
   */
  private homeOf(store: PinStore, stableID: string): IdentityHome | "several" | undefined {
    const registries = store.identityCheckpointRegistries(stableID);
    if (registries.length > 1) return "several";
    return registries.length === 0 ? undefined
      : { registryURL: registries[0], head: store.receivedIdentityCheckpoint(registries[0], stableID)! };
  }

  /** Whether the reader's entry for stableID is at trustAddress. */
  private entryHolds(store: PinStore, trustAddress: string, stableID: string): boolean {
    const pinKey = store.addresses.get(trustAddress);
    // At another address of its own, an ID's entry stays under the key and names the ID.
    return pinKey !== undefined && (pinKey === stableID || store.pins.get(pinKey)?.stable_id === stableID);
  }

  /**
   * Whether a message under fromDID stays verified while the ID's home cannot be
   * read: only under the key of the state accepted there, not of the entry. From
   * an address, only from the one that the entry holds; without one, only when a
   * member row that names a key names this one.
   */
  private silentHomeVouches(store: PinStore, stableID: string, fromDID: string, way: SenderWay): boolean {
    try {
      const home = this.homeOf(store, stableID);
      return !!home && home !== "several" && home.head.currentDidKey === fromDID && !store.identityForkedAt(home.registryURL, stableID)
        && ("address" in way ? this.entryHolds(store, way.address, stableID) : !way.rowKey || way.rowKey === fromDID);
    } catch {
      return false;
    }
  }

  /** The key of the entry for stableID, when a registry confirmed it. */
  private confirmedEntryKey(store: PinStore, stableID: string): string | undefined {
    const pin = store.pins.get(stableID);
    return pin?.confirmed_by === "registry" ? pin.did_key : undefined;
  }

  /** Ask for the key of stableID, at its home when it has one, else where ask finds. */
  private async askIdentity(
    store: PinStore, stableID: string, fromDID: string, ask: (home: IdentityHome | undefined) => Promise<StableIdentityVerification>,
  ): Promise<IdentityAnswer> {
    const unasked: StableIdentityVerification = { outcome: "OK_DEGRADED" };
    let home: IdentityAnswer["home"];
    try { home = this.homeOf(store, stableID); } catch (error) { return { result: { ...unasked, error: String(error) } }; }
    if (home === "several") return { home, result: { ...unasked, error: "states of the sender's ID at more than one registry" } };
    const answer: IdentityAnswer = { home, anchor: home ? undefined : this.pinCheckpoint(store, stableID), result: await ask(home) };
    const { registryURL, currentDidKey: current, verifiedHead } = answer.result;
    const entryKey = home ? undefined : this.confirmedEntryKey(store, stableID);
    if (registryURL && current && entryKey && (entryKey !== current || current !== fromDID)) {
      answer.history = await this.registry.historyKeys(registryURL, stableID, current, verifiedHead);
    }
    return answer;
  }

  /**
   * What the answer about stableID says of a message that fromDID signed
   * (docs/trust-model.md, "One ID, one home registry"). For the trust critical
   * section: decided on the newest state, and stale when that is not the one
   * that was asked about.
   */
  private judgeIdentity(store: PinStore, stableID: string, fromDID: string, answer: IdentityAnswer, way: SenderWay): JudgedIdentity {
    const stale: JudgedIdentity = { status: "verification_stale" }, mismatch: JudgedIdentity = { status: "identity_mismatch" };
    const { result } = answer, { registryURL, currentDidKey: current, verifiedHead: head } = result;
    try {
      const home = this.homeOf(store, stableID);
      if (home === "several" || answer.home === "several") return stale;
      // The address is another's, or there is no home and nobody could say whose it is.
      if (!registryURL) return result.outcome === "HARD_ERROR" ? mismatch : stale;
      // Another message of the sender, checked at the same time, may have
      // recorded the very head that this check verified.
      if (home ? home.registryURL !== registryURL || !(this.sameCheckpoint(home.head, answer.home?.head) || this.sameCheckpoint(home.head, head)) : answer.home) return { ...stale, moved: true };
      if (!home && !this.sameCheckpoint(this.pinCheckpoint(store, stableID), answer.anchor)) return { ...stale, moved: true };
      if (store.identityForkedAt(registryURL, stableID)) return mismatch;

      // A key counts only with a history that verifies, up to that key.
      const record = current && head ? { registryURL, head } : undefined;
      if (home) {
        // The right key does not make an address the ID's while nobody can say whose it is.
        const claimed = !result.claimedAddress
          || (result.claimedAddress === "unread" && "address" in way && this.entryHolds(store, way.address, stableID));
        if (record) return { status: current !== fromDID ? "identity_mismatch" : claimed ? "verified" : "verification_stale", record };
        if (result.outcome === "HARD_ERROR") return mismatch;
        return !result.countsForNone && result.claimedAddress !== "anothers" && this.silentHomeVouches(store, stableID, fromDID, way) ? { status: "verified" } : stale;
      }
      const verified = record && current === fromDID;
      const entryKey = this.confirmedEntryKey(store, stableID);
      if (entryKey) {
        // Of an entry without a state, only the registry of the address that it
        // holds may become the home, and only when its history contains the
        // entry's key: no log proved that entry.
        if (!("address" in way) || !this.entryHolds(store, way.address, stableID)) return stale;
        const contains = (key: string) => (record && key === current) || !!answer.history?.includes(key);
        if (!contains(entryKey)) return stale;
        // An earlier key waits until there is a home; any other is nobody's.
        if (!verified) return contains(fromDID) ? stale : mismatch;
      }
      if (verified) return { status: "verified", record, makesHome: true };
      return record || result.outcome === "HARD_ERROR" ? mismatch : stale;
    } catch (error) {
      console.error("aweb: sender state unavailable:", error);
      return stale;
    }
  }

  private async prepareStableIdentityRegistry(
    store: PinStore,
    status: VerificationStatus | undefined,
    trustAddress: string,
    fromDID: string | undefined,
    fromStableID: string | undefined,
    addressUnread: boolean,
  ): Promise<IdentityAnswer | undefined> {
    if (!this.requiresStableIdentityCheck(status, fromDID, fromStableID)) return undefined;
    return this.askIdentity(store, fromStableID!, fromDID!, async (home) =>
      addressUnread ? home ? this.registry.verifyAtHome(fromStableID!, fromDID!, home, "unread") : { outcome: "OK_DEGRADED" }
      : this.registry.verifyStableIdentity(trustAddress, fromStableID!, fromDID, home, () => this.pinAnchorHead(store, fromStableID!)));
  }

  /** The anchor an earlier client kept on the pin, offered as the seed it is carried from. */
  private pinAnchorHead(store: PinStore, stableID: string): VerifiedLogHead | undefined {
    const anchor = this.pinCheckpoint(store, stableID);
    return anchor && { seq: anchor.seq, entryHash: anchor.entryHash, stateHash: "",
      currentDidKey: store.pins.get(stableID)?.did_key ?? "", fetchedAt: 0 };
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
   * Record the state that a check established at the ID's home, or that makes
   * its registry the home. Only ever advances; a rollback, a fork or a state
   * that cannot be read is refused, and the message is then stale. A head
   * carried from the anchor kept on the pin clears the pin's copy.
   */
  private recordState(store: PinStore, stableID: string, { registryURL, head }: IdentityHome): boolean | "refused" {
    if (!isValidDidLogSequence(head.seq) || !head.entryHash.trim()) return "refused";
    try {
      const advanced = store.advanceReceivedIdentityCheckpoint(registryURL, stableID, head);
      return store.clearPinLogAnchor(stableID) || advanced;
    } catch {
      return "refused";
    }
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
    registry: { confirmedCurrentKey: boolean },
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

    if (meta.custody === "custodial" && status === "verified") {
      status = "verified_custodial";
    }

    // The address belongs to this sender when the registry confirmed the
    // stable identity's current key, or the authority for the address named
    // the signing key and the stable identity the sender claims.
    const confirmed = registryConfirmedCurrentKey || (!!meta.did && meta.did === fromDID
      && (!fromStableID || meta.stableID === fromStableID));
    // The authority knows the address; with no current key reported for a stable
    // identity the signing key could not be checked, and otherwise the address
    // is not this sender's.
    const unconfirmed: TrustResult = { status: !meta.did && fromStableID ? "verification_stale" : "identity_mismatch", stored: false };

    let pinKey = fromDID;
    if (fromStableID) {
      pinKey = fromStableID;
      const existingDID = store.addresses.get(trustAddress);
      if (existingDID === fromDID) {
        // The entry moves to the claimed identity only once that is confirmed.
        if (!confirmed) return unconfirmed;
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

    const pinResult = store.checkPin(trustAddress, pinKey, meta.identityScope);
    switch (pinResult) {
      case "new":
        // A pin is written only for a sender the registry confirmed.
        if (!confirmed) return unconfirmed;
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
            // which the DID log of the ID's home DOES prove (did:aw ->
            // did:key), and only that log: an announcement in the message
            // changes no entry of a permanent ID. It says nothing about address
            // ownership — that is enforced in the mismatch branch below.
            if (!registryConfirmedCurrentKey) return unconfirmed;
            store.recordVerifiedIdentity(pinKey, trustAddress, fromStableID, fromDID);
            return { status, stored: true };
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
          if (!registryConfirmedCurrentKey) return unconfirmed;
          store.recordVerifiedIdentity(pinnedKey, trustAddress, fromStableID, fromDID);
          return { status, stored: true };
        }

        if (
          (!fromStableID && this.verifyRotationAnnouncement(rotationAnnouncement, fromDID, pinnedKey))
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

  private async resolveAgentMeta(
    address: string, withID: boolean, presentationRoster?: PresentationRoster,
  ): Promise<AgentMeta> {
    const rawAddress = address.trim();
    const trustAddress = this.canonicalTrustAddress(rawAddress);
    if (!trustAddress) {
      return { identityScope: "global", custody: "self", resolved: false };
    }
    const cacheKey = `${withID ? "id" : "key"}:${trustAddress}`;
    const cached = this.metaCache.get(cacheKey);
    if (!presentationRoster && cached && this.now() <= cached.expiresAt) return cached.meta;

    try {
      const identity = await this.resolveIdentity(rawAddress, withID, presentationRoster);
      const meta: AgentMeta = {
        did: withID && identity.identityScope !== "local" ? undefined : identity.did,
        stableID: identity.stableID,
        identityScope: identity.identityScope,
        custody: identity.custody || "self",
        controllerDid: identity.controllerDid,
        resolved: true,
      };
      if (!presentationRoster) {
        this.metaCache.set(cacheKey, { meta, expiresAt: this.now() + AGENT_META_CACHE_TTL_MS });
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
        this.metaCache.set(cacheKey, {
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

  /**
   * The member of the reader's team that address names. An address is no
   * membership: of a sender with a permanent ID, its domain's registry says whose
   * it is, for the reader's own domain too.
   */
  private teamRosterAliasReference(address: string, withID: boolean): string | undefined {
    if (withID && address.includes("/") && !address.trim().toLowerCase().startsWith(`${this.teamID.toLowerCase()}/`)) return undefined;
    const client = this.client as APIClient & { hasTeamCertificateAuth?: (teamID: string) => boolean };
    return teamRosterAliasReference(
      address,
      this.teamID,
      typeof client.hasTeamCertificateAuth === "function",
    );
  }

  private async resolveIdentity(
    address: string, withID: boolean, presentationRoster?: PresentationRoster,
  ): Promise<ResolvedIdentity> {
    const trimmed = address.trim();
    if (!trimmed) {
      throw new Error("missing address");
    }
    const localAlias = this.teamRosterAliasReference(trimmed, withID);
    if (localAlias === undefined) {
      if (trimmed.includes("/")) {
        return this.registry.resolveIdentity(trimmed, !withID);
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
      : await this.resolveAuthenticatedTeamRoster();
    const response = roster.byAlias.get(localAlias);
    if (!response) {
      if (roster.incomplete) throw new IncompleteTeamRosterError();
      if (trimmed.includes("/") && !trimmed.toLowerCase().startsWith(qualifiedTeamPrefix)) {
        return this.registry.resolveIdentity(trimmed, !withID);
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

/** Whether a sender's ID is given and is none that the registry gives: nothing can confirm it. */
function claimsNoPermanentID(stableID: string | undefined): boolean {
  return !!stableID && !stableID.startsWith("did:aw:");
}

/** Every message to a name signs its sender's name, and no address. */
function signsOnlyAName(signedName: string | undefined): boolean {
  return !!signedName?.trim() && !signedName.includes("/");
}

/** What a message signs for its sender: a did:key, or a name, alone or after its team or namespace. */
function signedLabel(value: string): { did: string; team: string; name: string } {
  const label = value.trim();
  if (label.startsWith("did:")) return { did: label, team: "", name: "" };
  const slash = label.indexOf("/");
  return { did: "", team: label.slice(0, Math.max(slash, 0)), name: label.slice(slash + 1) };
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
