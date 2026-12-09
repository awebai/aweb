import assert from "node:assert/strict";
import test from "node:test";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  eventStreamRefusedAwakening,
  type ChannelAwakening,
} from "@awebai/channel-core";
import {
  createWakeDispatcher,
  createWakeLogger,
  deliveryOptionsForAwakening,
  type WakeLogEvent,
} from "../src/wake.ts";
import { createPiAwakeningHandler } from "../src/index.ts";

const CLIENT = "'/opt/aweb/bin/aweb'";

test("a refusal notice from the channel is presented to Pi as the channel's own notice", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const pi = fakePi((message, options) => {
    calls.push([message, options]);
  });
  const nextAttemptAt = new Date(2026, 2, 1, 9, 5).getTime();
  const refused = { state: "refused" as const, cause: "401", retryInMs: 60_000, nextAttemptAt, startsEpisode: true as const };

  // channel stdio writes this awakening; the extension presents it like any other.
  const dispatcher = createWakeDispatcher(pi, () => {}, CLIENT);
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

test("active-turn chat wake queues as follow-up without nested triggerTurn", () => {
  assert.deepEqual(deliveryOptionsForAwakening(awakening(), true), {
    deliverAs: "followUp",
  });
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

test("active-turn wake submits a follow-up and resolves after Pi accepts it", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
  }), () => {}, CLIENT);

  dispatcher.setTurnActive(true);
  let settled = false;
  const delivered = dispatcher.enqueue(awakening()).then(() => { settled = true; });
  await waitForDrain();

  try {
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0].customType, "aweb-channel");
    assert.deepEqual(calls[0][1], { deliverAs: "followUp" });
    assert.equal(settled, true);
  } finally {
    dispatcher.setTurnActive(false);
    await delivered;
  }
});

test("dispatcher rejects a queued wake when the session shuts down", async () => {
  const dispatcher = createWakeDispatcher(fakePi(() => {
    assert.fail("pending wake must not inject after shutdown");
  }), () => {}, CLIENT);
  dispatcher.setTurnActive(true);
  const delivered = dispatcher.enqueue(awakening());

  dispatcher.close(new Error("session shutdown"));

  await assert.rejects(delivered, /session shutdown/);
});

test("dispatcher serializes delivery and rejects on sendMessage failures", async () => {
  const calls: Array<Parameters<ExtensionAPI["sendMessage"]>> = [];
  const logs: Array<{ event: WakeLogEvent; fields?: Record<string, unknown> }> = [];
  const dispatcher = createWakeDispatcher(fakePi((message, options) => {
    calls.push([message, options]);
    throw new Error("pi rejected custom message");
  }), (event, fields) => logs.push({ event, fields }), CLIENT);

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
  }) as ExtensionAPI["sendMessage"]), (event, fields) => logs.push({ event, fields }), CLIENT);

  await assert.rejects(dispatcher.enqueue(awakening()), /async pi rejection/);

  assert.equal(logs.some((entry) => entry.event === "wake_delivery_failed"), true);
  assert.equal(logs.some((entry) => entry.fields?.message === "async pi rejection"), true);
  assert.equal(logs.some((entry) => entry.event === "wake_delivered"), false);
});

test("debug diagnostics name the standing edition", () => {
  const previous = process.env.AWEB_CHANNEL_DEBUG;
  const original = console.error;
  const lines: string[] = [];
  process.env.AWEB_CHANNEL_DEBUG = "1";
  console.error = (line: string) => { lines.push(line); };
  try {
    createWakeLogger()("probe");
  } finally {
    console.error = original;
    if (previous === undefined) delete process.env.AWEB_CHANNEL_DEBUG;
    else process.env.AWEB_CHANNEL_DEBUG = previous;
  }
  assert.equal(JSON.parse(lines[0]).component, "aweb-pi-standing");
});
