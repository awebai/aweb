import "../scripts/test-file-tmpdir.mjs";
// A stranger running aweb never meets "oats" (aweb-adyx.11.19, item 3, from
// the customer walk): under aweb's launcher a failure is prefixed with the
// command they typed. The oats CLI keeps its own name.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { CLI, v2Deployment } from "./helpers/v2-deployment.mjs";

const LAUNCHER = fileURLToPath(new URL("../aweb-framework", import.meta.url));

test("status in an organisation with no agent says so, and the command that starts one", (t) => {
  const fx = v2Deployment({ t });
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.example\nteams:\n  admin: {}\n");
  const run = (entry) => spawnSync(process.execPath, [entry, "status"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });

  // The first-run analysis, T4c: no agents is an answer, not a failure.
  const aweb = run(LAUNCHER);
  assert.equal(aweb.status, 0, aweb.stdout + aweb.stderr);
  assert.equal(aweb.stdout, "You have no agents yet.\nTo start your first one, run:\n\n  aweb spawn aweb-agent\n", aweb.stdout);
  // The fixture's own directory is named for oats; what aweb says is not.
  assert.doesNotMatch((aweb.stdout + aweb.stderr).replaceAll(dir, "DIR"), /\boats\b/i, aweb.stdout + aweb.stderr);

  // A command that needs an agent says the same, under the command that was run.
  const stop = spawnSync(process.execPath, [LAUNCHER, "stop", "x"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
  assert.notEqual(stop.status, 0, stop.stdout);
  assert.match(stop.stderr, /^aweb: You have no agents yet\. To start your first one, run:\n\n {2}aweb spawn aweb-agent$/m, stop.stderr);
  const oats = spawnSync(process.execPath, [CLI, "stop", "x"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
  assert.match(oats.stderr, /^oats: /m, oats.stderr);
});
