import "../scripts/test-file-tmpdir.mjs";
// A poisoned `node` first on PATH (release-maintainer 40c641b2 term 4): the kernel starts its hooks and
// its dispatched package commands with its own interpreter, so the poisoned one never runs. The
// operation's case is in operation.test.mjs, beside its fixture.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

const probe = (log) => `import { appendFileSync } from "node:fs";
appendFileSync(${JSON.stringify(log)}, JSON.stringify({ event: process.argv[2], node: process.execPath }) + "\\n");
if (process.argv[2] !== "command") console.log("{}");
`;

function world(t) {
  const host = realpathSync(mkdtempSync(join(tmpdir(), "oats-poison-")));
  t.after(() => rmSync(host, { recursive: true, force: true }));
  const log = join(host, "probe.jsonl"), poisoned = join(host, "poisoned.log");
  mkdirSync(join(host, "bin"));
  writeFileSync(join(host, "bin", "node"), `#!/bin/sh\necho "$@" >> ${JSON.stringify(poisoned)}\nexit 97\n`);
  chmodSync(join(host, "bin", "node"), 0o755);
  const fx = v2Deployment({
    t,
    souls: { dev: { soul: { work: "directory", capabilities: { "test.interp": { from: "here" }, "test.rcpt": { from: "here" } } } } },
    capabilities: { "test.interp": {
      manifest: { command: "interp", commands: { probe: "probe.mjs command" }, hooks: { spawn: { command: "probe.mjs spawn", required: true }, retire: "probe.mjs retire" } },
      files: { "probe.mjs": probe(log) },
    },
    // A spawn hook that publishes its receipt runs in a process group of its own (runHookGroup).
    "test.rcpt": {
      manifest: { spawnReceipt: true, hooks: { spawn: { command: "probe.mjs receipt-spawn", required: true }, retire: "probe.mjs retire" } },
      files: { "probe.mjs": probe(log) },
    } },
  });
  const env = { PATH: `${join(host, "bin")}:${process.env.PATH}` };
  const events = () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : []);
  return { fx, env, events, poisoned };
}

test("with a poisoned node first on PATH, a required spawn hook, one that publishes its receipt, a retire hook and a package command each run the kernel's interpreter", (t) => {
  const w = world(t);
  let r = w.fx.cli(["spawn", "dev", "--name", "dev-p", "--no-launch", "--json"], { env: w.env });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const home = r.json().result.home;
  r = w.fx.cli(["interp", "probe"], { env: w.env, cwd: home });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  r = w.fx.cli(["retire", "dev-p", "--json"], { env: w.env });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(existsSync(w.poisoned), false, existsSync(w.poisoned) ? readFileSync(w.poisoned, "utf8") : "");
  assert.deepEqual(w.events().map((e) => e.event).sort(), ["command", "receipt-spawn", "retire", "retire", "spawn"]);
  for (const e of w.events()) assert.equal(realpathSync(e.node), realpathSync(process.execPath), `${e.event} ran ${e.node}`);
});
