import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";

import type { ChatMessage } from "./api/chat.js";
import type { MemberStandingSource } from "./api/client.js";
import type { InboxMessage } from "./api/mail.js";
import type { PinStoreWriter } from "./identity/pinstore.js";

import type { DecryptedMessageProof } from "./identity/encrypted.js";

const execFileAsync = promisify(execFile);
// More than the client itself waits for a service that has just started.
const LOCAL_AW_TIMEOUT_MS = 60_000;

export interface DecryptedMailContent extends DecryptedMessageProof {
  message_id: string;
  subject: string;
  body: string;
}

export interface DecryptedChatContent extends DecryptedMessageProof {
  message_id: string;
  body: string;
}

export interface LocalDecryptProvider {
  mailMessage?(messageID: string): Promise<DecryptedMailContent | null>;
  chatMessage?(sessionID: string, messageID: string): Promise<DecryptedChatContent | null>;
}

export interface LocalAWDecryptOptions {
  workdir: string;
  awCommand?: string;
  identityHome?: string;
  teamID?: string;
}

export interface LocalAWPinStoreOptions {
  workdir?: string;
  awCommand?: string;
}

export class PinStoreCASConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PinStoreCASConflictError";
  }
}

export function createLocalAWPinStoreWriter(options: LocalAWPinStoreOptions = {}): PinStoreWriter {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  return {
    async compareAndSet(path: string, expectedYAML: string, desiredYAML: string): Promise<void> {
      await execFileWithInput(
        awCommand,
        ["id", "pin-store", "compare-and-set", "--path", path],
        `${JSON.stringify({ expected_yaml: expectedYAML, desired_yaml: desiredYAML })}\n`,
        options.workdir || process.cwd(),
      );
    },
  };
}

export function createLocalAWDecryptProvider(options: LocalAWDecryptOptions): LocalDecryptProvider {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  const identityArgs = options.identityHome?.trim() ? ["--identity-home", options.identityHome.trim()] : [];
  const teamArgs = options.teamID?.trim() ? ["--team", options.teamID.trim()] : [];
  const execOptions = { cwd: options.workdir, timeout: LOCAL_AW_TIMEOUT_MS, maxBuffer: 1024 * 1024 };
  return {
    async mailMessage(messageID: string): Promise<DecryptedMailContent | null> {
      const id = messageID.trim();
      if (!id) return null;
      const { stdout } = await execFileAsync(
        awCommand,
        [...identityArgs, ...teamArgs, "mail", "show", "--message-id", id, "--json"],
        execOptions,
      );
      const payload = parseJSONOutput<{ messages?: InboxMessage[] }>(stdout);
      const message = (payload.messages || []).find((msg) => msg.message_id === id);
      return message ? { ...decryptionProof(message), subject: message.subject, body: message.body } : null;
    },
    async chatMessage(sessionID: string, messageID: string): Promise<DecryptedChatContent | null> {
      const session = sessionID.trim();
      const id = messageID.trim();
      if (!session || !id) return null;
      const { stdout } = await execFileAsync(
        awCommand,
        [...identityArgs, ...teamArgs, "chat", "history", "--session-id", session, "--message-id", id, "--limit", "1", "--json"],
        execOptions,
      );
      const payload = parseJSONOutput<{ session_id?: string; messages?: ChatMessage[] }>(stdout);
      const message = (payload.messages || []).find((msg) => msg.message_id === id);
      return message ? { ...decryptionProof(message), conversation_id: payload.session_id, body: message.body } : null;
    },
  };
}

/**
 * The member standing statements as aweb acquires, checks and keeps them
 * (`aweb channel standing`), reused until a minute before the first expires.
 */
export function createLocalAWStandingSource(options: LocalAWDecryptOptions): MemberStandingSource {
  const awCommand = options.awCommand || process.env.AW_BIN || "aw";
  const identityArgs = options.identityHome?.trim() ? ["--identity-home", options.identityHome.trim()] : [];
  const teamArgs = options.teamID?.trim() ? ["--team", options.teamID.trim()] : [];
  let kept: object[] = [];
  let usableUntil = 0;
  let reading: Promise<object[]> | undefined;
  const read = async (renew: boolean): Promise<object[]> => {
    const { stdout } = await execFileAsync(
      awCommand,
      [...identityArgs, ...teamArgs, "channel", "standing", ...(renew ? ["--renew"] : [])],
      { cwd: options.workdir, timeout: LOCAL_AW_TIMEOUT_MS, maxBuffer: 1024 * 1024 },
    );
    const { statements } = parseJSONOutput<{ statements?: { expires_at?: string }[] }>(stdout);
    const expiry = Math.min(...(statements ?? []).map((statement) => Date.parse(statement.expires_at ?? "")));
    if (!statements?.length || !Number.isFinite(expiry)) throw new Error("aweb gave no member standing statement");
    usableUntil = expiry - 60_000;
    return kept = statements;
  };
  return {
    statements(renew) {
      if (!renew && Date.now() < usableUntil) return Promise.resolve(kept);
      return reading ??= read(renew).finally(() => { reading = undefined; });
    },
  };
}

function execFileWithInput(command: string, args: string[], input: string, cwd: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (error) reject(error);
      else resolve();
    };
    const appendBounded = (current: string, chunk: Buffer): string => {
      const next = current + chunk.toString("utf-8");
      return next.length > 1024 * 1024 ? next.slice(-(1024 * 1024)) : next;
    };
    child.stdout.on("data", (chunk: Buffer) => { stdout = appendBounded(stdout, chunk); });
    child.stderr.on("data", (chunk: Buffer) => { stderr = appendBounded(stderr, chunk); });
    child.on("error", (error) => finish(new Error(`cannot execute aw pin-store writer: ${error.message}`)));
    child.on("close", (code, signal) => {
      if (code === 0) {
        finish();
        return;
      }
      const detail = stderr.trim() || stdout.trim() || `exit ${code ?? signal ?? "unknown"}`;
      if (detail.includes("trust pin store changed since it was read; refusing stale mutation")) {
        finish(new PinStoreCASConflictError(`aw refused pin-store mutation: ${detail}`));
        return;
      }
      finish(new Error(`aw refused pin-store mutation: ${detail}`));
    });
    child.stdin.on("error", (error) => finish(new Error(`cannot send pin-store mutation to aw: ${error.message}`)));
    child.stdin.end(input, "utf-8");
    timer = setTimeout(() => {
      child.kill();
      finish(new Error("aw pin-store mutation timed out"));
    }, 15_000);
  });
}

function parseJSONOutput<T>(stdout: string): T {
  const trimmed = stdout.trim();
  if (!trimmed) throw new Error("aw returned empty JSON output");
  const start = trimmed.indexOf("{");
  if (start < 0) throw new Error("aw JSON output did not contain an object");
  return JSON.parse(trimmed.slice(start)) as T;
}

// Keep the proof fields emitted by released aw 1.36.26/1.36.27, and the row's
// status, which says whether it was opened (wasOpened). Deliberately exclude
// signed_payload and unsigned trust announcements.
function decryptionProof(message: InboxMessage | ChatMessage): DecryptedMessageProof {
  return {
    message_id: message.message_id, conversation_id: message.conversation_id,
    from_did: message.from_did, from_stable_id: message.from_stable_id,
    from_address: message.from_address, to_did: message.to_did,
    to_stable_id: message.to_stable_id, encrypted_envelope: message.encrypted_envelope,
    verification_status: message.verification_status,
  };
}
