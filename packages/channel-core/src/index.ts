export { APIClient, APIError, signIdentityGrantHeaders, signRequestHeaders, type APIClientAuth, type MemberStandingSource } from "./api/client.js";
export { nameRequests } from "./api/user_agent.js";
export { startPresenceHeartbeat, PRESENCE_HEARTBEAT_INTERVAL_MS } from "./presence.js";
export { ReceiveStreamReceipt, type ReceiveReceiptOptions } from "./receive.js";
export { streamAgentEvents, parseAgentEvent, formatEventStreamState, localClockTime, streamErrorCause, type AgentEvent, type AgentEventType, type EventStreamOptions, type EventStreamState } from "./api/events.js";
export { ackMessage, fetchInbox, type InboxMessage } from "./api/mail.js";
export { fetchHistory, markRead, type ChatMessage } from "./api/chat.js";
export { fetchRoomMessage, ackRoomNotice, type RoomMessage } from "./api/room.js";
export {
  DELIVERY_MODE_ENV,
  resolveConfig,
  selectDeliveryMode,
  type AgentConfig,
  type DeliveryMode,
  type DeliveryModeSelection,
} from "./config.js";
export { PinStore, type IdentityScope, type Pin, type PinResult, type PinStoreWriter } from "./identity/pinstore.js";
export { RegistryResolver, DEFAULT_AWID_REGISTRY_URL, type ResolveTxt, type StableIdentityVerification } from "./identity/registry.js";
export { SenderTrustManager, canonicalReplacementJSON, canonicalRotationJSON, normalizeIdentityScope, type TrustResult, type RotationAnnouncement, type ReplacementAnnouncement } from "./identity/trust.js";
export { computeDIDKey, extractPublicKey } from "./identity/did.js";
export { CHANNEL_CORE_SECURITY_CONTRACT } from "./contract.js";
export { loadSigningKey } from "./identity/keys.js";
export {
  createTerminalAwakeningHandler,
  normalizeTerminalReadiness,
  quotedAbsolutePath,
  TerminalInactiveError,
  type TerminalAwakeningHandlerOptions,
  type TerminalInspection,
  type TerminalReadinessState,
  type TerminalSession,
} from "./terminal.js";
export { taughtCommand, type TaughtCommand } from "./message_presentation.js";
export { certificateIdentityScope, loadTeamCertificate, encodeTeamCertificateHeader, type CertificateIdentityScope, type LegacyCertificateLifetime, type TeamCertificate } from "./identity/certificate.js";
export { verifyMessage, verifySignedPayload, type VerificationStatus } from "./identity/signing.js";
export {
  decodeIdChain,
  decodeIdChainHeader,
  encodeIdChainHeader,
  idCertificateId,
  idCertificateSigningBytes,
  parseSignedIdCertificate,
  type IdCertificate,
  type IdChain,
  type IdDecodeRefusal,
  type IdDecodeResult,
  type IdKind,
  type SignedIdCertificate,
} from "./identity/id_certificates.js";
export {
  idRequestDisposition,
  idStatusCacheMode,
  idStatusRequest,
  verifyIdChain,
  type IdDisposition,
  type IdNamespaceAuthority,
  type IdRequestDisposition,
  type IdStatusCacheMode,
  type IdStatusEvidence,
  type IdStatusPlan,
  type IdStatusRequest,
  type IdSubject,
  type IdVerification,
  type IdVerificationReason,
} from "./identity/id_verification.js";
export {
  createLocalAWDecryptProvider,
  createLocalAWPinStoreWriter,
  createLocalAWStandingSource,
  PinStoreCASConflictError,
  type LocalAWDecryptOptions,
  type LocalAWPinStoreOptions,
  type LocalDecryptProvider,
} from "./local_aw.js";
export {
  DEFAULT_DELIVERY_STORE_PATH,
  DEFAULT_PIN_STORE_PATH,
  createChannelClient,
  createChannelCredentialReload,
  consumeAgentEvents,
  DeliveryStore,
  UndeliveredLog,
  createRegistryResolver,
  dispatchAgentEvent,
  eventStreamRefusedAwakening,
  formatAwakeningForAgent,
  isTrustedVerificationStatus,
  loadPinStore,
  loadSessionPinStore,
  MAIL_THREAD_TEACHING,
  mailThreadTeaching,
  resolveRegistryFallbackURL,
  startChannelLoop,
  trustWarningLine,
  type ChannelAwakening,
  type ChannelAwakeningKind,
  type ChannelDeliveryIntent,
  type ChannelCredentialReloadOptions,
  type ChannelLoopOptions,
  type ChannelTraceEntry,
  type MailEventNotice,
  type RegistryIdentityConfig,
  type SelfIdentity,
} from "./channel.js";

export { IdStatusClient } from "./identity/id_status.js";
export { readReceivedIdChain, type ReceivedIdChain } from "./identity/received_id_chain.js";
export { hearing, type Hearing } from "./hearing.js";
export { mailEventLine, parseStdioLine, stdioAwakening, streamStateLine, type MailEventLine, type StdioLine, type StreamStateLine } from "./stdio_wire.js";
export { AW_CLI, channelInstructions, externalDeliveryInstructions, type ChannelCLI } from "./channel_instructions.js";
export { handleClaudeStreamState, notifyClaudeAwakening, type ClaudeNotifier } from "./claude_channel.js";
export {
  runStandingRelay,
  selectStandingSeat,
  STANDING_CLI,
  standingChannelInstructions,
  standingExternalDeliveryInstructions,
  type StandingRelayOptions,
  type StandingSeat,
} from "./standing_relay.js";
