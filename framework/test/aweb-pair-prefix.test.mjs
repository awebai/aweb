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
  // The file aweb org create writes offers no agent: the step says what to add first
  // (aweb-expert-reviewer's return of PR 581).
  const add = "No team in aweb-org.yaml offers an agent yet. Add a team that offers one under teams:, such as\n\n  main: { souls: [aweb-agent] }\n\nthen run:\n\n  aweb spawn aweb-agent --team main";
  assert.equal(aweb.stdout, `You have no agents yet.\n${add}\n`, aweb.stdout);
  // The fixture's own directory is named for oats; what aweb says is not.
  assert.doesNotMatch((aweb.stdout + aweb.stderr).replaceAll(dir, "DIR"), /\boats\b/i, aweb.stdout + aweb.stderr);

  // A command that needs an agent says there is none, under the command that was run, and points to status.
  const stop = spawnSync(process.execPath, [LAUNCHER, "stop", "x"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
  assert.notEqual(stop.status, 0, stop.stdout);
  assert.equal(stop.stderr.includes("aweb: You have no agents yet. To see how to start the first one, run:\n\n  aweb status\n"), true, stop.stderr);
  const oats = spawnSync(process.execPath, [CLI, "stop", "x"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
  assert.match(oats.stderr, /^oats: /m, oats.stderr);

  // A team that offers a soul of its own: the step starts that one, in that team.
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.example\nteams:\n  admin: {}\n  product: { souls: [aweb-agent] }\n");
  const offered = run(LAUNCHER);
  assert.equal(offered.status, 0, offered.stdout + offered.stderr);
  assert.equal(offered.stdout, "You have no agents yet.\nTo start your first one, run:\n\n  aweb spawn aweb-agent --team product\n", offered.stdout);

  // A team that is there but offers nothing is the one to add a soul to: a second main would make the
  // file unreadable (aweb-expert-reviewer's third return of PR 581, item 2). A soul value no spawn can
  // name is not offered (item 1).
  const toMain = "You have no agents yet.\nNo team in aweb-org.yaml offers an agent yet. Add one to the souls of the team main there, such as aweb-agent, and keep its other settings; then run:\n\n  aweb spawn aweb-agent --team main\n";
  for (const main of ["main: { souls: [] }", 'main: { souls: ["helper with spaces; touch pwned"] }']) {
    writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nteams:\n  admin: {}\n  ${main}\n`);
    const empty = run(LAUNCHER);
    assert.equal(empty.status, 0, empty.stdout + empty.stderr);
    assert.equal(empty.stdout, toMain, `${main}: ${empty.stdout}${empty.stderr}`);
  }
});
