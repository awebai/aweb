import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  formatAwakeningForAgent,
  type ChannelAwakening,
} from "@awebai/channel-core";

type SendMessageOptions = Parameters<ExtensionAPI["sendMessage"]>[1];

export type WakeLogEvent =
  | "diagnostics_installed"
  | "process_exit"
  | "process_warning"
  | "uncaught_exception"
  | "wake_enqueued"
  | "wake_held"
  | "wake_delivering"
  | "wake_delivered"
  | "wake_delivery_failed";

type WakeLogger = (event: WakeLogEvent, fields?: Record<string, unknown>) => void;

let diagnosticsInstalled = false;

function errorFields(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    return {
      name: error.name,
      message: error.message,
      stack: error.stack,
    };
  }
  return { message: String(error) };
}

function awakeningFields(awakening: ChannelAwakening): Record<string, unknown> {
  return {
    kind: awakening.kind,
    delivery_intent: awakening.deliveryIntent,
    message_id: awakening.meta.message_id,
    conversation_id: awakening.meta.conversation_id,
    session_id: awakening.meta.session_id,
    sender_waiting: awakening.meta.sender_waiting,
    sender_leaving: awakening.meta.sender_leaving,
  };
}

export function createWakeLogger(prefix = "aweb-pi-extension"): WakeLogger {
  const enabled = /^(1|true|yes)$/i.test((process.env.AWEB_CHANNEL_DEBUG || "").trim());
  return (event, fields = {}) => {
    if (!enabled) return;
    const line = {
      ts: new Date().toISOString(),
      component: prefix,
      event,
      ...fields,
    };
    console.error(JSON.stringify(line));
  };
}

export function installWakeDiagnostics(log: WakeLogger): void {
  if (diagnosticsInstalled) return;
  diagnosticsInstalled = true;
  log("diagnostics_installed");

  process.on("exit", (code) => {
    log("process_exit", { code });
  });
  process.on("warning", (warning) => {
    log("process_warning", errorFields(warning));
  });
  process.on("uncaughtExceptionMonitor", (error) => {
    log("uncaught_exception", errorFields(error));
  });
}

// What to hand Pi now, or undefined to hold the awakening in the extension
// until Pi is idle.
export function deliveryOptionsForAwakening(
  awakening: ChannelAwakening,
  busy: boolean,
): SendMessageOptions | undefined {
  if (awakening.deliveryIntent === "ambient") {
    return { deliverAs: "nextTurn" };
  }
  if (awakening.deliveryIntent === "steer") {
    return busy
      ? { deliverAs: "steer" }
      : { deliverAs: "steer", triggerTurn: true };
  }
  // A wake (mail, a chat nobody waits on) must not interrupt a run and must
  // survive it. Pi's followUp queue does not survive: an interrupt clears it,
  // and an extension's message, unlike the human's own, is not put back. So a
  // wake that arrives while Pi is busy is held here and handed over once Pi is
  // idle, when Pi stores it in the session at once.
  return busy ? undefined : { triggerTurn: true };
}

export interface WakeDispatcherOptions {
  /**
   * Whether Pi is busy: a run, a retry, a compaction or a queued continuation.
   * Pi's own ctx.isIdle() is the source; turn_start/turn_end are not, because
   * they bracket one model response and a run is idle between two of them.
   */
  isBusy?: () => boolean;
  /** Called once the awakening's message is in the Pi session. */
  onPresented?: (awakening: ChannelAwakening) => void;
  /** How often held wakes are retried when no Pi event announces idle. */
  heldRetryMs?: number;
}

export interface WakeDispatcher {
  /** Resolves when the awakening is accepted: handed to Pi, or held for idle. */
  enqueue(awakening: ChannelAwakening): Promise<void>;
  /** Pi may have become idle (agent_settled, session_compact): hand over held wakes. */
  flushHeld(): void;
  /** A run started (agent_start). */
  runStarted(): void;
  /** A message entered the session (message_end). */
  messageEntered(message: unknown): void;
  /** Stops the dispatcher and returns the wakes it still held, undelivered. */
  close(reason?: Error): ChannelAwakening[];
}

interface PendingWake {
  awakening: ChannelAwakening;
  resolve: () => void;
  reject: (error: unknown) => void;
}

// A run requested with triggerTurn can start a moment later (Pi defers it
// while it notifies agent_settled). Until agent_start, count Pi as busy so a
// second wake does not land in the starting run as a steer.
const RUN_START_GRACE_MS = 5000;

export function createWakeDispatcher(
  pi: ExtensionAPI,
  log: WakeLogger,
  options: WakeDispatcherOptions = {},
): WakeDispatcher {
  const queue: PendingWake[] = [];
  const held: ChannelAwakening[] = [];
  // Wakes handed to Pi as the start of a run, until message_end shows them.
  const handed = new Map<string, ChannelAwakening>();
  const heldRetryMs = options.heldRetryMs ?? 1000;
  let draining = false;
  let flushing = false;
  let runRequestedAt: number | undefined;
  let heldTimer: ReturnType<typeof setInterval> | undefined;
  let closed: Error | undefined;
  let inFlight: PendingWake | undefined;

  const busy = (): boolean => {
    if (runRequestedAt !== undefined) {
      if (Date.now() - runRequestedAt < RUN_START_GRACE_MS) return true;
      runRequestedAt = undefined;
    }
    try {
      return options.isBusy ? options.isBusy() : false;
    } catch {
      // A context Pi no longer serves: the session is going away.
      return true;
    }
  };

  const presented = (awakening: ChannelAwakening) => {
    log("wake_delivered", awakeningFields(awakening));
    try {
      options.onPresented?.(awakening);
    } catch (error) {
      log("wake_delivery_failed", { ...awakeningFields(awakening), ...errorFields(error) });
    }
  };

  const submit = async (awakening: ChannelAwakening, sendOptions: SendMessageOptions) => {
    const fields = { ...awakeningFields(awakening), options: sendOptions };
    log("wake_delivering", fields);
    // Pi's public extension type declares sendMessage as void; await a
    // thenable anyway, so a runtime that reports failure is heard.
    const result = (pi.sendMessage as unknown as (
      message: Parameters<ExtensionAPI["sendMessage"]>[0],
      options: SendMessageOptions,
    ) => unknown)(
      {
        customType: "aweb-channel",
        content: formatAwakeningForAgent(awakening),
        display: true,
        details: awakening.meta,
      },
      sendOptions,
    );
    if (isThenable(result)) await result;
    if (awakening.deliveryIntent !== "wake") return;
    if (sendOptions?.triggerTurn) {
      // The message is the prompt of a new run; Pi reports it with message_end.
      runRequestedAt = Date.now();
      const id = awakening.meta.message_id;
      if (id) handed.set(id, awakening);
    } else {
      // An idle Pi stores a message sent without triggerTurn at once.
      presented(awakening);
    }
  };

  const stopHeldTimer = () => {
    if (heldTimer) clearInterval(heldTimer);
    heldTimer = undefined;
  };

  const flushHeld = () => {
    if (closed || flushing || held.length === 0 || busy()) return;
    flushing = true;
    const batch = held.splice(0);
    stopHeldTimer();
    void (async () => {
      try {
        // All but the last are stored; the last starts the one run that reads
        // them all, in the order they arrived.
        for (const [index, awakening] of batch.entries()) {
          if (closed) {
            held.push(...batch.slice(index));
            return;
          }
          const last = index === batch.length - 1;
          try {
            await submit(awakening, { triggerTurn: last });
          } catch (error) {
            log("wake_delivery_failed", { ...awakeningFields(awakening), ...errorFields(error) });
          }
        }
      } finally {
        flushing = false;
      }
    })();
  };

  const hold = (awakening: ChannelAwakening) => {
    held.push(awakening);
    log("wake_held", { ...awakeningFields(awakening), held: held.length });
    if (!heldTimer && heldRetryMs > 0) {
      heldTimer = setInterval(flushHeld, heldRetryMs);
      heldTimer.unref?.();
    }
  };

  const drain = () => {
    if (draining || queue.length === 0) return;
    draining = true;
    setImmediate(async () => {
      try {
        while (queue.length > 0) {
          const pending = queue.shift()!;
          inFlight = pending;
          const next = pending.awakening;
          try {
            const sendOptions = deliveryOptionsForAwakening(next, busy());
            // A wake never overtakes one that is still held.
            if (sendOptions === undefined || (next.deliveryIntent === "wake" && (held.length > 0 || flushing))) {
              hold(next);
              pending.resolve();
              continue;
            }
            await submit(next, sendOptions);
            if (closed) pending.reject(closed);
            else pending.resolve();
          } catch (error) {
            log("wake_delivery_failed", { ...awakeningFields(next), ...errorFields(error) });
            pending.reject(error);
          } finally {
            if (inFlight === pending) inFlight = undefined;
          }
        }
      } finally {
        draining = false;
        if (queue.length > 0) drain();
        else flushHeld();
      }
    });
  };

  return {
    enqueue(awakening) {
      if (closed) return Promise.reject(closed);
      const delivered = new Promise<void>((resolve, reject) => {
        queue.push({ awakening, resolve, reject });
      });
      log("wake_enqueued", { ...awakeningFields(awakening), queue_length: queue.length });
      drain();
      return delivered;
    },
    flushHeld,
    runStarted() {
      runRequestedAt = undefined;
    },
    messageEntered(message) {
      const custom = message as { role?: unknown; customType?: unknown; details?: { message_id?: unknown } } | undefined;
      if (custom?.role !== "custom" || custom.customType !== "aweb-channel") return;
      const id = custom.details?.message_id;
      if (typeof id !== "string") return;
      const awakening = handed.get(id);
      if (!awakening) return;
      handed.delete(id);
      presented(awakening);
    },
    close(reason = new Error("Pi wake dispatcher closed")) {
      closed = reason;
      stopHeldTimer();
      handed.clear();
      inFlight?.reject(reason);
      for (const pending of queue.splice(0)) pending.reject(reason);
      return held.splice(0);
    },
  };
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return typeof value === "object" && value !== null && "then" in value
    && typeof (value as { then?: unknown }).then === "function";
}
