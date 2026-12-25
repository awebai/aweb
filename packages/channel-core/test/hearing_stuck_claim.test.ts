import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { DEAF_AFTER_MS, hearing } from "../src/hearing.js";
const ENV = { AWEB_STANDING_KERNEL: "/k/oats.mjs", AWEB_STANDING_NODE: "/n/node", OATS_INSTANCE_HOME: "/h/dev-1" };
beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());
/** A home, and a kernel whose call number N fails: before it writes, or after (a time-out). */
function world(fails: Record<number, "before" | "after">) {
  let home: string | null = null, n = 0;
  const ears = hearing(ENV, { run: async (_node, args) => {
    const how = fails[++n];
    if (how !== "before") home = args.find((word) => word.startsWith("--message="))?.slice(10) ?? null;
    return how === undefined;
  } });
  return { ears, says: () => home };
}
test("a clear that fails once is made again while the stream stays open", async () => {
  const { ears, says } = world({ 2: "before" });
  ears.state({ state: "disconnected", cause: "x" });
  await vi.advanceTimersByTimeAsync(DEAF_AFTER_MS);
  ears.state({ state: "reconnected" });
  await vi.advanceTimersByTimeAsync(60 * 60_000);
  expect(says()).toBeNull();
});
test("a claim whose call timed out after it was written goes when the stream is open", async () => {
  const { ears, says } = world({ 2: "after" });
  ears.state({ state: "connected" });
  await vi.advanceTimersByTimeAsync(1);
  ears.state({ state: "disconnected", cause: "x" });
  await vi.advanceTimersByTimeAsync(DEAF_AFTER_MS);
  ears.state({ state: "reconnected" });
  await vi.advanceTimersByTimeAsync(60 * 60_000);
  expect(says()).toBeNull();
});
