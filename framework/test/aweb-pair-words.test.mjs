import "../scripts/test-file-tmpdir.mjs";
// A person who runs aweb is never told to type oats for a command aweb hands over (aweb-aelk H1).
// aweb hands the framework nine verbs (cli/go/aweb/cmd/aweb/spawn.go, frameworkVerbs and
// frameworkSubcommands). A message that names one of them names it by clientCommand(), so under
// aweb's launcher it reads `aweb <verb>`, and under the standalone CLI `oats <verb>`.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { CLI, v2Deployment } from "./helpers/v2-deployment.mjs";

const FRAMEWORK = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = join(FRAMEWORK, "aweb-framework");
// The forms aweb hands over: each verb, and only the subcommands aweb lets through.
const HANDED = /\boats (?:(?:spawn|status|stop|start|retire)\b|session (?:input|inspect)\b|schedule (?:list|show|test)\b|trigger (?:list|show|status|test)\b|automations refresh\b)/;

function sources(dir) {
  return readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((e) => e.isFile() && e.name.endsWith(".mjs") && !e.parentPath.includes("node_modules"))
    .map((e) => join(e.parentPath, e.name));
}

test("no framework code line outside a comment names a command aweb hands over as oats", () => {
  const files = [join(FRAMEWORK, "bin", "oats.mjs"), ...sources(join(FRAMEWORK, "lib")), ...sources(join(FRAMEWORK, "capabilities"))];
  const found = [];
  for (const file of files) {
    readFileSync(file, "utf8").split("\n").forEach((line, i) => {
      if (/^\s*(\/\/|\*|\/\*)/.test(line)) return;
      if (HANDED.test(line)) found.push(`${relative(FRAMEWORK, file)}:${i + 1}`);
    });
  }
  assert.deepEqual(found, []);
});

test("a refusal of a handed command names the command that was run", (t) => {
  const fx = v2Deployment({ t });
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.example\nteams:\n  admin: {}\n");
  const run = (entry, args) => spawnSync(process.execPath, [entry, ...args], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
  const cases = [
    [["retire", "x", "--delete-branch"], "CMD retire no longer deletes branches"],
    [["spawn", "aweb-agent", "--no-such-flag"], "CMD spawn: unknown flag --no-such-flag"],
    [["spawn", "aweb-agent", "--max-age", "5"], "not accepted by `CMD spawn` without --expect-decision"],
    [["schedule", "show"], "CMD schedule show <id>"],
    [["stop", "x", "--no-such-flag"], "CMD stop: unknown flag --no-such-flag"],
  ];
  for (const [args, said] of cases) {
    const aweb = run(LAUNCHER, args);
    assert.notEqual(aweb.status, 0, `${args.join(" ")}: ${aweb.stdout}`);
    assert.ok(aweb.stderr.includes(said.replace("CMD", "aweb")), `${args.join(" ")} under aweb: ${aweb.stderr}`);
    assert.doesNotMatch(aweb.stderr.replaceAll(dir, "DIR"), /\boats\b/, `${args.join(" ")} under aweb: ${aweb.stderr}`);
    // The standalone CLI keeps its own name.
    const oats = run(CLI, args);
    assert.ok(oats.stderr.includes(said.replace("CMD", "oats")), `${args.join(" ")} under oats: ${oats.stderr}`);
  }
});
