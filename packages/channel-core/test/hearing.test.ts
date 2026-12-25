import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { DEAF_AFTER_MS, deafMessage, hearing } from "../src/hearing.js";

// An agent that cannot hear its mail says so in its home, once, and takes it back when it can.

const ENV = { AWEB_STANDING_KERNEL: "/k/oats.mjs", AWEB_STANDING_NODE: "/n/node", OATS_INSTANCE_HOME: "/h/dev-1" };
beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

function world(answers: boolean[] = [], env: Record<string, string | undefined> = ENV) {
  const calls: string[][] = [];
  const ears = hearing(env, { run: async (node, args) => { calls.push([node, ...args]); return answers.shift() ?? true; } });
  return { ears, calls, said: () => calls.map((call) => call.find((word) => word.startsWith("--message="))?.slice(10) ?? call[4]) };
}
const pass = (ms = 0) => vi.advanceTimersByTimeAsync(ms);

test("a stream that opens soon, or is away for a moment, is not said; a claim that an earlier listener left goes", async () => {
  const { ears, said } = world();
  await pass(DEAF_AFTER_MS - 1);
  ears.state({ state: "connected" });
  await pass(DEAF_AFTER_MS);
  ears.state({ state: "disconnected", cause: "a restart" });
  await pass(DEAF_AFTER_MS - 1);
  ears.state({ state: "reconnected" });
  await pass(DEAF_AFTER_MS);
  expect(said()).toEqual(["clear"]);
});

test("one that stays away is said once, with the reason as it is now, until it is open", async () => {
  const { ears, calls, said } = world();
  ears.state({ state: "disconnected", cause: "unable to verify the first certificate" });
  await pass(DEAF_AFTER_MS);
  expect(calls).toEqual([["/n/node", "/k/oats.mjs", "instance", "waiting", "set", "--reason", "attention", "--message=It cannot hear its mail: unable to verify the first certificate",
    "--producer", "aweb.messaging", "--home", "/h/dev-1", "--json"]]);
  ears.state({ state: "disconnected", cause: "unable to verify the first certificate" });
  await pass();
  ears.state({ state: "disconnected", cause: "connection refused" });
  await pass();
  ears.state({ state: "reconnected" });
  await pass();
  expect(said().slice(1)).toEqual(["It cannot hear its mail: connection refused", "clear"]);
});

test("a refusal and the listener's own end are said at once, and a call that failed is made again at the next change", async () => {
  const { ears, said } = world([false]);
  ears.state({ state: "refused", cause: "403", detail: "this agent was removed from the team" });
  await pass();
  await ears.ended("trust store unreadable");
  expect(said()).toEqual(["It cannot hear its mail: this agent was removed from the team", "It cannot hear its mail: trust store unreadable"]);
});

test("what became true while a call failed is said at once", async () => {
  const said: string[] = [];
  let fail = (_: boolean) => {};
  const ears = hearing(ENV, { run: (_node, args) => { said.push(args[3]); return said.length === 1 ? new Promise((done) => { fail = done; }) : Promise.resolve(true); } });
  ears.state({ state: "refused", cause: "403" });
  ears.state({ state: "reconnected" });
  fail(false);
  await pass();
  expect(said).toEqual(["set", "clear"]);
});

test("a stopped agent, and a process in no agent's home, say nothing", async () => {
  const stopped = world();
  stopped.ears.stop();
  await pass(DEAF_AFTER_MS);
  expect(stopped.calls).toEqual([]);
  for (const missing of Object.keys(ENV)) {
    const { ears, calls } = world([], { ...ENV, [missing]: undefined });
    await ears.ended("x");
    await pass(DEAF_AFTER_MS);
    expect(calls).toEqual([]);
  }
});

test("any reason makes one line of at most 200 characters", () => {
  for (const reason of ["", "a\u001b[2Jb\nc\u202e", "é".repeat(500), "x\u0000"]) {
    expect([...deafMessage(reason)].length).toBeLessThanOrEqual(200);
    expect(deafMessage(reason)).toMatch(/^It cannot hear its mail: [^\p{C}\p{Zl}\p{Zp}]+$/u);
  }
});
