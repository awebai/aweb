import assert from "node:assert/strict";
import test from "node:test";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  dispatchAgentEvent,
  eventStreamRefusedAwakening,
  PinStore,
  type AgentEvent,
  type ChannelAwakening,
  type SenderTrustManager,
} from "@awebai/channel-core";
import {
  createWakeDispatcher,
  deliveryOptionsForAwakening,
  type WakeLogEvent,
} from "../src/wake.ts";
import { acknowledgePresentedMail, createPiAwakeningHandler, handlePiStreamState } from "../src/index.ts";

test("transport reconnect and disconnect are diagnostics, not Pi model input", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const logs: string[] = [];
  const statuses: string[] = [];
  const pi = fakePi((message, options) => {
    calls.push([message, options]);
  });
  const ctx = {
    hasUI: true,
    ui: {
      theme: { fg: (_kind: string, text: string) => text },
      setStatus: (_key: string, value: string) => statuses.push(value),
    },
  };

  handlePiStreamState({ state: "disconnected", cause: "network unavailable", retryInMs: 1000 }, ctx, (message) => logs.push(message));
  handlePiStreamState({ state: "reconnected" }, ctx, (message) => logs.push(message));
  handlePiStreamState({ state: "disconnected", cause: "connection closed", retryInMs: 2000 }, ctx, (message) => logs.push(message));

  assert.equal(calls.length, 0);
  assert.equal(logs.length, 3);
  assert.equal(statuses.length, 3);

  const dispatcher = createWakeDispatcher(pi, () => {});
  await createPiAwakeningHandler(dispatcher)(awakening());
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0].customType, "aweb-channel");
});

test("the stream state handler shows a refused stream in the status and logs it once on entry and once on exit", () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const logs: string[] = [];
  const statuses: string[] = [];
  fakePi((message, options) => {
    calls.push([message, options]);
  });
  const ctx = {
    hasUI: true,
    ui: {
      theme: { fg: (_kind: string, text: string) => text },
      setStatus: (_key: string, value: string) => statuses.push(value),
    },
  };
  const nextAttemptAt = new Date(2026, 2, 1, 9, 5).getTime();

  handlePiStreamState({ state: "refused", cause: "401", retryInMs: 60_000, nextAttemptAt }, ctx, (message) => logs.push(message));
  handlePiStreamState({ state: "reconnected", endedRefusal: "401" }, ctx, (message) => logs.push(message));

  assert.equal(calls.length, 0);
  assert.deepEqual(logs, [
    "aweb: event stream refused: 401, next try 09:05",
    "aweb: event stream accepted again (was refused: 401)",
  ]);
  assert.deepEqual(statuses, ["✕ aweb events refused (401); next try 09:05", "✓ aweb connected"]);
});

test("the start of a refusal episode is the one stream state presented to Pi, as a notice from the channel itself", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const logs: string[] = [];
  const pi = fakePi((message, options) => {
    calls.push([message, options]);
  });
  const ctx = { hasUI: false };
  const nextAttemptAt = new Date(2026, 2, 1, 9, 5).getTime();
  const refused = { state: "refused" as const, cause: "401", retryInMs: 60_000, nextAttemptAt, startsEpisode: true as const };

  // The stream state handler is the operator surface: it logs and presents nothing.
  handlePiStreamState(refused, ctx, (message) => logs.push(message));
  handlePiStreamState({ state: "reconnected", endedRefusal: "401" }, ctx, (message) => logs.push(message));
  assert.equal(logs.length, 2);
  assert.equal(calls.length, 0);

  // The channel loop presents the notice through the extension's awakening path.
  const dispatcher = createWakeDispatcher(pi, () => {});
  await createPiAwakeningHandler(dispatcher)(eventStreamRefusedAwakening(refused));
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0].customType, "aweb-channel");
  assert.equal(calls[0][0].content, [
    "aweb channel notice, from the aweb channel itself and not from another agent.",
    "",
    "The aweb server refused this channel's event stream (401). Mail and chat will not arrive until the stream is accepted again. The next attempt is at 09:05.",
  ].join("\n"));
  assert.deepEqual(calls[0][1], { triggerTurn: true });
});

function awakening(overrides: Partial<ChannelAwakening> = {}): ChannelAwakening {
  return {
    kind: "chat",
    content: "hello",
    deliveryIntent: "wake",
    meta: {
      type: "chat",
      from: "alice",
      message_id: "msg-1",
      conversation_id: "conv-1",
      session_id: "sess-1",
      sender_leaving: "true",
      trust_status: "verified",
      verified: "true",
    },
    ...overrides,
  };
}

function fakePi(sendMessage: ExtensionAPI["sendMessage"]): ExtensionAPI {
  return {
    sendMessage,
  } as ExtensionAPI;
}

function waitForDrain(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

test("idle chat wake triggers a new Pi turn", () => {
  assert.deepEqual(deliveryOptionsForAwakening(awakening(), false), {
    triggerTurn: true,
  });
});

test("a wake that arrives while Pi is busy is held, not queued in Pi", () => {
  assert.equal(deliveryOptionsForAwakening(awakening(), true), undefined);
});

test("active-turn waiting chat steers without nested triggerTurn", () => {
  assert.deepEqual(deliveryOptionsForAwakening(awakening({
    deliveryIntent: "steer",
    meta: {
      ...awakening().meta,
      sender_waiting: "true",
    },
  }), true), {
    deliverAs: "steer",
  });
});

test("idle waiting chat steers and triggers a turn", () => {
  assert.deepEqual(deliveryOptionsForAwakening(awakening({
    deliveryIntent: "steer",
    meta: {
      ...awakening().meta,
      sender_waiting: "true",
    },
  }), false), {
    deliverAs: "steer",
    triggerTurn: true,
  });
});

test("ambient events are next-turn only", () => {
  assert.deepEqual(deliveryOptionsForAwakening(awakening({ deliveryIntent: "ambient" }), false), {
    deliverAs: "nextTurn",
  });
  assert.deepEqual(deliveryOptionsForAwakening(awakening({ deliveryIntent: "ambient" }), true), {
    deliverAs: "nextTurn",
  });
});

function mailAwakening(id: string): ChannelAwakening {
  return awakening({ kind: "mail", meta: { ...awakening().meta, type: "mail", message_id: id } });
}

// A fake Pi that is busy until told otherwise and reports message_end for the
// message that starts a run, as Pi does.
function busyPi() {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const presented: string[] = [];
  const state = { busy: true };
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
    if (options?.triggerTurn) state.busy = true;
  }), () => {}, {
    isBusy: () => state.busy,
    onPresented: (event) => presented.push(event.meta.message_id),
    heldRetryMs: 0,
  });
  const ids = () => calls.map(([message]) => (message.details as { message_id: string }).message_id);
  return { calls, presented, state, dispatcher, ids };
}

test("a wake during a run is accepted at once and reaches Pi only when Pi is idle", async () => {
  const { calls, state, dispatcher } = busyPi();

  await dispatcher.enqueue(awakening());
  assert.equal(calls.length, 0);

  // Between two model responses of one run Pi is still busy.
  dispatcher.flushHeld();
  await waitForDrain();
  assert.equal(calls.length, 0);

  state.busy = false;
  dispatcher.flushHeld();
  await waitForDrain();
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0][1], { triggerTurn: true });
  dispatcher.close();
});

test("a wake held through an interrupted run is delivered afterwards", async () => {
  const { calls, state, dispatcher, ids } = busyPi();

  await dispatcher.enqueue(mailAwakening("mail-before-esc"));
  // The human interrupts: Pi clears its own queues. Nothing of ours is in them.
  assert.equal(calls.length, 0);
  state.busy = false;
  dispatcher.flushHeld();
  await waitForDrain();

  assert.deepEqual(ids(), ["mail-before-esc"]);
  dispatcher.close();
});

test("held wakes are stored in order and the last one starts a single run", async () => {
  const { calls, presented, state, dispatcher, ids } = busyPi();

  for (const id of ["m1", "m2", "m3"]) await dispatcher.enqueue(mailAwakening(id));
  state.busy = false;
  dispatcher.flushHeld();
  await waitForDrain();

  assert.deepEqual(ids(), ["m1", "m2", "m3"]);
  assert.deepEqual(calls.map(([, options]) => options), [
    { triggerTurn: false },
    { triggerTurn: false },
    { triggerTurn: true },
  ]);
  // Stored messages are in the session; the run's prompt is not, until Pi says so.
  assert.deepEqual(presented, ["m1", "m2"]);
  dispatcher.messageEntered({ role: "custom", customType: "aweb-channel", details: { message_id: "m3" } });
  assert.deepEqual(presented, ["m1", "m2", "m3"]);
  dispatcher.close();
});

test("a wake that follows one starting a run waits for that run", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  // Pi defers a run requested while it notifies agent_settled: still idle here.
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
  }), () => {}, { isBusy: () => false, heldRetryMs: 0 });

  await dispatcher.enqueue(mailAwakening("first"));
  await dispatcher.enqueue(mailAwakening("second"));
  await waitForDrain();
  assert.equal(calls.length, 1);

  dispatcher.runStarted();
  dispatcher.flushHeld();
  await waitForDrain();
  assert.equal(calls.length, 2);
  dispatcher.close();
});

test("a waiting chat still steers a busy Pi while mail is held", async () => {
  const { calls, dispatcher } = busyPi();

  await dispatcher.enqueue(mailAwakening("held-mail"));
  await dispatcher.enqueue(awakening({ deliveryIntent: "steer" }));

  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0][1], { deliverAs: "steer" });
  assert.deepEqual(dispatcher.close().map((event) => event.meta.message_id), ["held-mail"]);
});

test("held wakes are retried without a Pi event", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const state = { busy: true };
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
  }), () => {}, { isBusy: () => state.busy, heldRetryMs: 5 });

  await dispatcher.enqueue(awakening());
  state.busy = false;
  await new Promise((resolve) => setTimeout(resolve, 40));

  assert.equal(calls.length, 1);
  dispatcher.close();
});

test("mail is marked read only once its message is in the Pi session", async () => {
  const posts: string[] = [];
  const client = {
    get: async () => ({
      messages: [{
        message_id: "mail-mid-run",
        from_agent_id: "agent-alice",
        from_alias: "alice",
        from_address: "acme.com/alice",
        to_alias: "eve",
        subject: "hello",
        body: "deliver when idle",
        priority: "normal",
        created_at: "2026-07-23T00:00:00Z",
      }],
    }),
    post: async (path: string) => { posts.push(path); },
  };
  const sends: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const state = { busy: true };
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    sends.push([message, options]);
  }), () => {}, {
    isBusy: () => state.busy,
    onPresented: (event) => { void acknowledgePresentedMail(client as never, event); },
    heldRetryMs: 0,
  });
  const trust = {
    normalizeResolvedTrust: async () => ({ status: "verified", stored: false }),
  } as unknown as SenderTrustManager;

  // The channel's lane is free as soon as the dispatcher holds the mail.
  await dispatchAgentEvent(
    {
      client: client as never,
      pinStore: new PinStore(),
      trust,
      self: { alias: "eve", address: "acme.com/eve", did: "did:key:eve", stableID: "" },
      onAwakening: (event) => dispatcher.enqueue(event),
      mailAcknowledgment: "manual",
    },
    new Set(),
    { type: "mail_message", message_id: "mail-mid-run" } satisfies AgentEvent,
  );
  assert.equal(sends.length, 0);
  assert.deepEqual(posts, []);

  state.busy = false;
  dispatcher.flushHeld();
  await waitForDrain();
  assert.equal(sends.length, 1);
  assert.deepEqual(posts, []);

  dispatcher.messageEntered({ role: "custom", customType: "aweb-channel", details: sends[0][0].details });
  await waitForDrain();
  assert.deepEqual(posts, ["/v1/messages/mail-mid-run/ack"]);
  dispatcher.close();
});

test("a chat entering the session marks nothing read", async () => {
  const posts: string[] = [];
  await acknowledgePresentedMail({ post: async (path: string) => { posts.push(path); } } as never, awakening());
  assert.deepEqual(posts, []);
});

test("closing returns the wakes still held so the next session can deliver them", async () => {
  const { calls, dispatcher } = busyPi();

  await dispatcher.enqueue(mailAwakening("held-at-close"));
  const left = dispatcher.close(new Error("session replaced"));

  assert.deepEqual(left.map((event) => event.meta.message_id), ["held-at-close"]);
  assert.equal(calls.length, 0);
});

test("dispatcher rejects a queued wake when the session shuts down", async () => {
  const dispatcher = createWakeDispatcher(fakePi(() => {
    assert.fail("pending wake must not inject after shutdown");
  }), () => {});
  const delivered = dispatcher.enqueue(awakening());

  dispatcher.close(new Error("session shutdown"));

  await assert.rejects(delivered, /session shutdown/);
});

test("in-flight shutdown rejection prevents source acknowledgment after late send settlement", async () => {
  let settleSend: (() => void) | undefined;
  let markStarted: (() => void) | undefined;
  const started = new Promise<void>((resolve) => { markStarted = resolve; });
  const dispatcher = createWakeDispatcher(fakePi(() => {
    markStarted?.();
    return new Promise<void>((resolve) => { settleSend = resolve; });
  }), () => {});
  const posts: string[] = [];
  const client = {
    get: async () => ({
      messages: [{
        message_id: "mail-in-flight-shutdown",
        from_agent_id: "agent-alice",
        from_alias: "alice",
        from_address: "acme.com/alice",
        to_alias: "eve",
        subject: "hello",
        body: "do not ack after shutdown",
        priority: "normal",
        created_at: "2026-07-23T00:00:00Z",
      }],
    }),
    post: async (path: string) => { posts.push(path); },
  };
  const trust = {
    normalizeResolvedTrust: async () => ({ status: "verified", stored: false }),
  } as unknown as SenderTrustManager;
  const dispatch = dispatchAgentEvent(
    {
      client: client as never,
      pinStore: new PinStore(),
      trust,
      self: { alias: "eve", address: "acme.com/eve", did: "did:key:eve", stableID: "" },
      onAwakening: (event) => dispatcher.enqueue(event),
    },
    new Set(),
    { type: "mail_message", message_id: "mail-in-flight-shutdown" } satisfies AgentEvent,
  );
  await started;

  dispatcher.close(new Error("session shutdown"));
  await assert.rejects(dispatch, /session shutdown/);
  assert.deepEqual(posts, []);

  settleSend?.();
  await waitForDrain();
  assert.deepEqual(posts, []);
});

test("dispatcher serializes delivery and rejects on sendMessage failures", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const logs: Array<{ event: WakeLogEvent; fields?: Record<string, unknown> }> = [];
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
    throw new Error("pi rejected custom message");
  }), (event, fields) => logs.push({ event, fields }));

  const delivered = dispatcher.enqueue(awakening());
  await assert.rejects(delivered, /pi rejected custom message/);

  assert.equal(calls.length, 1);
  assert.equal(calls[0][0].customType, "aweb-channel");
  assert.deepEqual(calls[0][1], { triggerTurn: true });
  assert.equal(logs.some((entry) => entry.event === "wake_delivery_failed"), true);
  assert.equal(logs.some((entry) => entry.fields?.message === "pi rejected custom message"), true);
});

test("dispatcher awaits async sendMessage rejection without relying on global unhandledRejection", async () => {
  const logs: Array<{ event: WakeLogEvent; fields?: Record<string, unknown> }> = [];
  const dispatcher = createWakeDispatcher(fakePi((async () => {
    throw new Error("async pi rejection");
  }) as ExtensionAPI["sendMessage"]), (event, fields) => logs.push({ event, fields }));

  await assert.rejects(dispatcher.enqueue(awakening()), /async pi rejection/);

  assert.equal(logs.some((entry) => entry.event === "wake_delivery_failed"), true);
  assert.equal(logs.some((entry) => entry.fields?.message === "async pi rejection"), true);
  assert.equal(logs.some((entry) => entry.event === "wake_delivered"), false);
});
