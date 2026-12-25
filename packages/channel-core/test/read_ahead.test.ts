import { afterEach, expect, test, vi } from "vitest";
import { consumeAgentEvents, PinStore, type AgentEvent } from "../src/index.js";

// Messages of one lane are read side by side and take effect one after another.

afterEach(() => vi.useRealTimers());

/** Mails 0..n-1 in one lane; ask is the time that a mail's sender takes to be asked about, and onAwakening what its delivery does. */
function lane(n: number, given: {
  ask?: (id: string, times: number) => Promise<unknown>;
  judge?: (id: string, resolved: unknown) => { status: string; stored: boolean; moved?: boolean };
  onAwakening?: (id: string) => Promise<void>;
  signal?: AbortSignal;
}) {
  const shown: string[] = [], asked: string[] = [], fetched: string[] = [];
  const client = {
    get: async (path: string) => {
      const id = new URL(path, "https://aweb.example").searchParams.get("message_id")!;
      fetched.push(id);
      return { messages: [{ message_id: id, conversation_id: "c", from_agent_id: "a", from_alias: "ann", from_address: `other.example/${id}`, to_alias: "bob",
        subject: "s", body: id, priority: "normal", created_at: "2026-12-24T00:00:00Z" }] };
    },
    post: async () => ({}),
  };
  const trust = {
    resolveTrustMetadata: async (...args: unknown[]) => {
      const id = (args[5] as { verificationAddress: string }).verificationAddress.split("/")[1];
      asked.push(id);
      return given.ask?.(id, asked.filter((other) => other === id).length);
    },
    normalizeResolvedTrust: async (...args: unknown[]) => given.judge?.(String(args[9]).split("/")[1], args.at(-1)) ?? { status: "unverified", stored: false },
  };
  async function* events(): AsyncGenerator<AgentEvent> { for (let i = 0; i < n; i++) yield { type: "mail_message", message_id: `m${i}` } as AgentEvent; }
  const done = consumeAgentEvents({ client, trust, pinStore: new PinStore(), pinStoreWriter: { compareAndSet: async () => {} }, signal: given.signal,
    self: { alias: "bob", address: "home.example/bob", did: "did:key:zBob", stableID: "did:aw:bob" },
    onAwakening: async ({ meta }: { meta: Record<string, string> }) => { shown.push(meta.message_id); await given.onAwakening?.(meta.message_id); } } as never, new Set(), events());
  return { shown, asked, fetched, done };
}

test("the first one's sender is asked about longest, and it is still shown first", async () => {
  const { shown, asked, done } = lane(4, { ask: (id) => new Promise((resolve) => setTimeout(resolve, id === "m0" ? 60 : 1)) });
  await done;
  expect(asked).toEqual(["m0", "m1", "m2", "m3"]);
  expect(shown).toEqual(["m0", "m1", "m2", "m3"]);
});

test("a state that an earlier message moved is asked about again, not called stale", async () => {
  const { shown, asked, done } = lane(2, {
    ask: async (id, times) => ({ times }),
    judge: (id, resolved) => id === "m1" && (resolved as { times: number }).times === 1 ? { status: "verification_stale", stored: false, moved: true } : { status: "verified", stored: false },
  });
  await done;
  expect(shown).toEqual(["m0", "m1"]);
  expect(asked.filter((id) => id === "m1")).toHaveLength(2);
});

test("no more than sixteen of a lane are read before their turn", async () => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const { fetched, shown, done } = lane(40, { onAwakening: async (id) => { if (id === "m0") await held; } });
  await vi.waitFor(() => expect(shown).toEqual(["m0"]));
  await new Promise((resolve) => setTimeout(resolve, 30));
  expect(fetched).toHaveLength(16);
  release();
  await done;
  expect(shown).toHaveLength(40);
});

test("what was read is not used when its turn comes long after", async () => {
  vi.useFakeTimers();
  const { fetched, shown, done } = lane(2, { onAwakening: async (id) => { if (id === "m0") await new Promise((resolve) => setTimeout(resolve, 31_000)); } });
  await vi.advanceTimersByTimeAsync(32_000);
  await done;
  expect(shown).toEqual(["m0", "m1"]);
  expect(fetched).toEqual(["m0", "m1", "m1"]);
});

test("nothing that was read ahead is shown after the end", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const end = new AbortController();
  const { fetched, shown, done } = lane(3, { signal: end.signal, onAwakening: async () => { end.abort(); } });
  await done;
  expect(fetched).toHaveLength(3);
  expect(shown).toEqual(["m0"]);
});
