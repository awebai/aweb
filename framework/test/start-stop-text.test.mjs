import "../scripts/test-file-tmpdir.mjs";
// What `status`, `start` and `stop` say of an agent that never ran, runs, was stopped and runs again
// (aweb-aeld.144): a stopped agent is not idle, and a start says that its conversation is a new one.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { waitUntil } from "./helpers/host-fixture.mjs";
import { v2Deployment, writeFixtureExecutable } from "./helpers/v2-deployment.mjs";

const HAS_TMUX = !spawnSync("tmux", ["-V"], { stdio: "ignore" }).error;

test("status, start and stop in words, over an agent's life", { skip: !HAS_TMUX && "tmux is not installed" }, async (t) => {
  const fx = v2Deployment({ t });
  const executable = join(fx.base, "harness-stand-in"), local = join(fx.dep, "oats-local.yaml");
  writeFixtureExecutable(fx.base, executable, "#!/bin/sh\nexec sleep 600\n");
  writeFileSync(local, `${readFileSync(local, "utf8")}\nlaunch-configs:\n  stand-in:\n    harness: pi\n    executable: ${JSON.stringify(executable)}\n`);
  const run = (...argv) => { const r = fx.cli(argv); assert.equal(r.status, 0, `${argv.join(" ")}: ${r.stdout}${r.stderr}`); return r.stdout; };
  const word = () => run("status").split("\n").find((line) => line.includes("• w1"))?.replace(/^ *• w1 +/, "").split("  ")[0];
  run("spawn", "dev", "--name", "w1", "--no-launch", "--launch-config", "stand-in");
  assert.equal(word(), "not started yet");
  assert.equal(run("start", "w1").split("\n")[0], "w1: started", "its first conversation needs no word");
  // The start returns with the pane; its first process comes a moment later.
  await waitUntil(() => word() === "RUNNING", "the started agent to run");
  assert.match(run("stop", "w1"), /^ {2}w1 has stopped\.\nstopped; .* start it again with `oats start`, in a new conversation$/m, "it had no conversation to continue");
  assert.equal(word(), "stopped");
  assert.equal(run("start", "w1").split("\n")[0], "w1: started, in a new conversation");
});
