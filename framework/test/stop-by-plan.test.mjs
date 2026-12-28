import "../scripts/test-file-tmpdir.mjs";
/** `oats stop <instance>` with a plan: `--plan` shows what would be stopped and stops nothing, and
 *  `--plan-revision` with `--idempotency-key` stops only what that plan showed. The plan, the receipt and
 *  their refusals are those of `oats instance stop` (test/stop-claim.test.mjs). */
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { CLI, v2Deployment } from "./helpers/v2-deployment.mjs";

const TMUX = { skip: !!spawnSync("tmux", ["-V"], { stdio: "ignore" }).error && "tmux is not installed" };

test("a stop by name shows its plan and stops nothing, and then stops only what that plan showed", TMUX, async (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory" }, agents: "# Dev\n" } } });
  const program = join(fx.base, "waits"), config = join(fx.base, "lc.json"), names = [];
  writeFileSync(program, "#!/bin/sh\necho $$ > pid\nexec sleep 900\n");
  chmodSync(program, 0o755);
  writeFileSync(config, JSON.stringify({ harness: "claude", executable: program, yolo: true }));
  const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  const run = (...args) => { const r = cli(...args, "--json"); return { exit: r.status, ...JSON.parse(r.stdout) }; };
  const ok = (...args) => { const answer = run(...args); assert.deepEqual([answer.exit, answer.ok], [0, true], JSON.stringify(answer)); return answer.result; };
  t.after(() => { for (const name of names) cli("stop", name, "--no-recursive"); });
  ok("launch-config", "set", "waits", "--file", config, "--dir", fx.dep);
  const agent = async (name, ...more) => {
    names.push(name);
    const pid = join(ok("spawn", "dev", "--name", name, "--launch-config", "waits", ...more).home, "pid");
    for (const end = Date.now() + 60_000; !(existsSync(pid) && readFileSync(pid, "utf8").trim());) { assert.ok(Date.now() < end, `${name} does not run`); await sleep(50); }
    return () => { try { process.kill(Number(readFileSync(pid, "utf8")), 0); return true; } catch { return false; } };
  };
  const lead = await agent("lead"), child = await agent("child", "--parent", "lead");
  const of = (rows) => rows.map((row) => row.instance);

  // The plan names the agents that this one started, and it is the plan of `instance stop`.
  const whole = ok("stop", "lead", "--plan");
  assert.deepEqual([whole.action, of(whole.targets), whole.recursive], ["stop", ["child", "lead"], true]);
  assert.equal(whole.planRevision, ok("instance", "stop", "lead", "--plan").planRevision);
  const alone = ok("stop", "lead", "--plan", "--no-recursive");
  assert.deepEqual([of(alone.targets), of(alone.skipped)], [["lead"], ["child"]]);
  assert.notEqual(alone.planRevision, whole.planRevision);
  // In words it gives the command that carries out this plan, and no other one.
  const said = cli("stop", "lead", "--plan", "--no-recursive");
  assert.equal(said.status, 0, said.stderr);
  assert.ok(said.stdout.endsWith(`apply with: oats stop lead --no-recursive --plan-revision ${alone.planRevision} --idempotency-key <key>\n`), said.stdout);

  // The two flags go together, a plan is not applied by the command that shows it, and one flag never stops.
  for (const args of [["--plan-revision", whole.planRevision], ["--idempotency-key", "key-1"], ["--plan", "--plan-revision", whole.planRevision, "--idempotency-key", "key-1"], ["--plan-revision", "--idempotency-key", "key-1"]]) {
    const wrong = run("stop", "lead", ...args);
    assert.deepEqual([wrong.exit, wrong.error?.code], [1, "E_BAD_ARGS"], `${args.join(" ")}: ${JSON.stringify(wrong)}`);
  }

  // What started since is not stopped unseen: the refusal carries the plan as it is now.
  const later = await agent("later", "--parent", "lead");
  const stale = run("stop", "lead", "--plan-revision", whole.planRevision, "--idempotency-key", "key-1");
  assert.deepEqual([stale.exit, stale.error.code, of(stale.error.details.plan.targets).sort()], [1, "E_PLAN_STALE", ["child", "later", "lead"]]);
  assert.deepEqual([lead(), child(), later()], [true, true, true], "nothing was stopped");

  const receipt = ok("stop", "lead", "--no-recursive", "--plan-revision", alone.planRevision, "--idempotency-key", "key-2");
  assert.deepEqual([receipt.ok, of(receipt.results), receipt.idempotencyKey, receipt.replayed], [true, ["lead"], "key-2", false]);
  assert.deepEqual([lead(), child(), later()], [false, true, true]);
  assert.equal(ok("stop", "lead", "--no-recursive", "--plan-revision", alone.planRevision, "--idempotency-key", "key-2").replayed, true, "the same key answers its receipt again");

  // Without a plan it stops as it did.
  assert.deepEqual(of(ok("stop", "lead").results).sort(), ["child", "later", "lead"]);
  assert.deepEqual([child(), later()], [false, false]);
});
