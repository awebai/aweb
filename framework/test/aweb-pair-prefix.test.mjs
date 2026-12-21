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

test("status in an organisation with no agent names the command that was run", (t) => {
  const fx = v2Deployment({ t });
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.example\nteams:\n  admin: {}\n");
  const run = (entry) => spawnSync(process.execPath, [entry, "status"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });

  const aweb = run(LAUNCHER);
  assert.notEqual(aweb.status, 0, aweb.stdout);
  assert.match(aweb.stderr, /^aweb: no agent has been started in .* yet: aweb spawn starts one$/m, aweb.stderr);
  // The fixture's own directory is named for oats; what aweb says is not.
  assert.doesNotMatch((aweb.stdout + aweb.stderr).replaceAll(dir, "DIR"), /\boats\b/i, aweb.stdout + aweb.stderr);

  const oats = run(CLI);
  assert.match(oats.stderr, /^oats: /m, oats.stderr);
});
