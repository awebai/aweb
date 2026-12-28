import "../scripts/test-file-tmpdir.mjs";
// A person who runs aweb is never told to type oats for a command aweb hands over (aweb-aelk H1).
// aweb hands the framework eleven verbs (cli/go/aweb/cmd/aweb/spawn.go, frameworkVerbs and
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
const HANDED = /\boats (?:(?:spawn|status|stop|start|restart|retire)\b|session (?:input|inspect)\b|schedule (?:list|show|test)\b|trigger (?:list|show|status|test)\b|automations refresh\b|program (?:add|list|remove)\b)/;

function sources(dir) {
  return readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((e) => e.isFile() && e.name.endsWith(".mjs") && !e.parentPath.includes("node_modules"))
    .map((e) => join(e.parentPath, e.name));
}

test("no framework code line outside a comment names a command aweb hands over as oats", () => {
  // Routing to a server is the oats CLI's, and a host runs its own oats: lib/servers.mjs, and a line
  // that names --server or the host, keeps oats.
  const files = [join(FRAMEWORK, "bin", "oats.mjs"), ...sources(join(FRAMEWORK, "lib")), ...sources(join(FRAMEWORK, "capabilities"))]
    .filter((file) => file !== join(FRAMEWORK, "lib", "servers.mjs"));
  const found = [];
  for (const file of files) {
    readFileSync(file, "utf8").split("\n").forEach((line, i) => {
      if (/^\s*(\/\/|\*|\/\*)/.test(line) || /--server|host's|on the host|there with/.test(line)) return;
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
    [["trigger", "test", "nightly", "--bogus"], "usage: CMD trigger test <id>"],
    [["retire", "seat", "--bogus"], "usage: CMD retire <instance>"],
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
  // A usage line under aweb leaves out the flags aweb refuses before it hands a command over; the
  // oats CLI keeps them.
  for (const [args, flag] of [[["trigger", "test", "nightly", "--bogus"], "--run-source"], [["retire", "seat", "--bogus"], "--server"]]) {
    assert.ok(!run(LAUNCHER, args).stderr.includes(flag), `${args.join(" ")} under aweb names ${flag}`);
    assert.ok(run(CLI, args).stderr.includes(flag), `${args.join(" ")} under oats lost ${flag}`);
  }
});

test("help for the reads aweb hands over lists only what aweb takes; the oats CLI keeps its own", (t) => {
  const fx = v2Deployment({ t });
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.example\nteams:\n  admin: {}\n");
  const usage = (entry, args) => {
    const r = spawnSync(process.execPath, [entry, ...args, "--help", "--json"], { cwd: dir, env: fx.env, encoding: "utf8", timeout: 20_000 });
    return JSON.parse(r.stdout).result.usage.join("\n");
  };
  const handed = { schedule: ["list", "show", "test"], trigger: ["list", "show", "status", "test"], automations: ["refresh"] };
  for (const [verb, subs] of Object.entries(handed)) {
    for (const sub of subs) {
      const aweb = usage(LAUNCHER, [verb, sub]);
      for (const each of subs) assert.match(aweb, new RegExp(`^  aweb ${verb} ${each}\\b`, "m"), `${verb} ${sub} under aweb: ${aweb}`);
      assert.doesNotMatch(aweb, /\boats\b|--run-source|--server|\b(add|update|poll|enable|disable|remove|reconcile|tick|host)\b/, `${verb} ${sub} under aweb: ${aweb}`);
      assert.match(usage(CLI, [verb, sub]), new RegExp(`^  oats ${verb} `, "m"), `${verb} ${sub} under oats`);
    }
  }
});

test("the owner refusal names the command to run as that user, under oats and then under aweb", async () => {
  const { refuseHomeOfAnotherUser } = await import("../lib/home-owner.mjs");
  const said = (verb) => {
    try { refuseHomeOfAnotherUser(verb, "seat", "/h/seat", { euid: 501, stat: () => ({ uid: 502 }) }); } catch (e) { return e.message; }
    assert.fail(`${verb} was not refused`);
  };
  const oats = { start: "oats session start", resume: "oats session start --resume", stop: "oats instance stop", retire: "oats retire" };
  for (const [verb, command] of Object.entries(oats)) assert.ok(said(verb).includes(`sudo -H -u '#502' ${command} …`), said(verb));
  // This process now runs as aweb's launcher does; no later test in this file reads the module state.
  const { enterFrameworkPair } = await import("../lib/framework-pair.mjs");
  enterFrameworkPair();
  const aweb = { start: "aweb start", resume: "aweb start --resume", stop: "aweb stop", retire: "aweb retire" };
  for (const [verb, command] of Object.entries(aweb)) {
    assert.ok(said(verb).includes(`sudo -H -u '#502' ${command} …`), said(verb));
    assert.doesNotMatch(said(verb), /\boats\b/);
  }
  assert.doesNotMatch(said("upgrade"), /\boats\b|aweb upgrade|aweb instance/);
});
