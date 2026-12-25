import "../scripts/test-file-tmpdir.mjs";
// An agent that cannot hear its mail says so in its home (oats.aweb.messaging lib/hearing.mjs): the
// claim, when it is made and taken back, and what `status` prints of it.
import test from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { DEAF_AFTER_MS, deafMessage, hearing, kernelEnv } from "../oats-package/capabilities/aweb-messaging/lib/hearing.mjs";
import { validWaitingMessage } from "../lib/instance-events.mjs";
import { waitingLine } from "../lib/status-words.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

const ENV = { ...kernelEnv({ OATS_CLI_BIN: "/k/oats.mjs", OATS_NODE_BIN: "/n/node" }), OATS_INSTANCE_HOME: "/h/dev-1" };
const settled = () => new Promise((next) => setImmediate(next));

function world({ answers = [] } = {}) {
  const calls = [], timers = new Set();
  const ears = hearing(ENV, {
    run: async (node, args) => { calls.push([node, ...args]); return answers.length ? answers.shift() : true; },
    setTimer: (fire, ms) => { const timer = { fire, ms }; timers.add(timer); return timer; },
    clearTimer: (timer) => timers.delete(timer),
  });
  const pass = async () => { for (const timer of [...timers]) { assert.equal(timer.ms, DEAF_AFTER_MS); timers.delete(timer); timer.fire(); } await settled(); };
  return { ears, calls, pass, said: () => calls.map((call) => call[5] === "set" || call[4] === "set" ? call.find((word) => word.startsWith("--message=")).slice(10) : "clear") };
}

test("a stream that comes back soon is not said, and one that stays away is, with the reason, until it is open", async () => {
  const { ears, calls, pass, said } = world();
  ears.lost(""); ears.lost("a restart"); ears.heard(); await pass();
  assert.deepEqual(calls, []);
  ears.lost("unable to verify the first certificate"); await settled();
  assert.deepEqual(calls, []);
  await pass();
  assert.deepEqual(calls, [["/n/node", "/k/oats.mjs", "instance", "waiting", "set", "--reason", "attention", "--message=It cannot hear its mail: unable to verify the first certificate",
    "--producer", "aweb.messaging", "--home", "/h/dev-1", "--json"]]);
  ears.lost("unable to verify the first certificate"); await settled();
  assert.equal(calls.length, 1, "said once");
  ears.lost("connection refused"); await settled(); ears.heard(); await settled();
  assert.deepEqual(said().slice(1), ["It cannot hear its mail: connection refused", "clear"]);
});

test("a refusal is said at once, and a call that failed is made again at the next change", async () => {
  const { ears, said, pass } = world({ answers: [false] });
  ears.refused("this agent was removed from the team"); await settled();
  ears.lost(""); await settled(); await pass();
  assert.deepEqual(said(), Array(2).fill("It cannot hear its mail: this agent was removed from the team"));
});

test("with no kernel or home nothing is said", async () => {
  for (const missing of Object.keys(ENV)) {
    const ears = hearing({ ...ENV, [missing]: undefined }, { run: () => assert.fail(missing) });
    ears.refused("x"); await settled();
  }
});

test("any reason makes a message that the claim takes", () => {
  for (const reason of ["", undefined, "a\u001b[2Jb\nc‮", "é".repeat(500), "x\u0000"]) assert.ok(validWaitingMessage(deafMessage(reason)), JSON.stringify(reason));
});

test("through the real kernel, status names the agent that cannot hear, and no longer once it can", async (t) => {
  const fx = v2Deployment(); t.after(() => fx.cleanup());
  const { home } = await fx.spawn("dev", { name: "deaf" });
  const env = { ...kernelEnv({ OATS_CLI_BIN: resolve(new URL("../bin/oats.mjs", import.meta.url).pathname), OATS_NODE_BIN: process.execPath }), OATS_INSTANCE_HOME: home };
  const claims = () => JSON.parse(fx.cli(["instance", "waiting", "clear", "--producer", "nobody", "--home", home, "--json"]).stdout);
  assert.ok(claims());
  const { liveWaiting } = await import("../lib/instance-events.mjs");
  const until = async (is) => { for (let n = 0; n < 200 && !is(liveWaiting(home)); n++) await new Promise((next) => setTimeout(next, 50)); return liveWaiting(home); };
  const ears = hearing(env);
  ears.refused("the certificate is not trusted");
  const claim = await until(Boolean);
  assert.equal(waitingLine({ running: true, waitingOnYou: { ...claim, since: undefined } }), "! needs input (attention): It cannot hear its mail: the certificate is not trusted");
  ears.heard();
  assert.equal(await until((now) => !now), null);
});
