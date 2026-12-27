import "../scripts/test-file-tmpdir.mjs";
// An organisation's directory: its aweb-org.yaml is the whole definition a start reads (lib/organisation.mjs).
// Real git remotes and the real CLI; the directory holds nothing but the file.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { CLI, git, v2Deployment, writeFixtureExecutable } from "./helpers/v2-deployment.mjs";
import { waitUntil } from "./helpers/host-fixture.mjs";
import { packageRepo } from "./helpers/package-repo.mjs";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as delay } from "node:timers/promises";
import { STANDING_PLUGIN } from "../lib/launch-prompt-fixtures.mjs";
import { admissionSettings, chooseTeam } from "../lib/seat-settings.mjs";
import { addSchedule, readState, tickWorkspace, withHostLock } from "../lib/schedule.mjs";
import { unsubmittedPaste } from "../lib/session-input-lock.mjs";
import { readStartExited } from "../lib/session-end.mjs";
import { keepHomeOut, keysAtStart, trackedKeys } from "../lib/keys-in-git.mjs";

const OATS_PACKAGE = fileURLToPath(new URL("../oats-package", import.meta.url));

test("organisation start admits from the founder home on this machine, and else asks an own-domain team's key holder", (t) => {
  // This fork's rule; upstream (1915daa8) asks the key holder also when the founder home is here.
  const state = mkdtempSync(join(tmpdir(), "admission-"));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  const founder = { founder_home: join(state, "founding") };
  assert.deepEqual(admissionSettings(founder, state), { team_founder_home: join(state, "founding") });
  assert.deepEqual(admissionSettings({ ...founder, hosted_team: true }, state), { team_founder_home: join(state, "founding") });
  assert.deepEqual(admissionSettings({}, state), { team_key_holder: true });
  assert.equal(existsSync(join(state, "invitations")), false);
});

// Upstream's test (1915daa8), as it stands there, out until this line takes its rule.
test("organisation start selects delegated admission for an own-domain team", { skip: "this line still admits from a founder home on its machine; it moves to the team's key holder in a step of its own (lib/seat-settings.mjs, admissionSettings)" }, (t) => {
  const state = mkdtempSync(join(tmpdir(), "admission-"));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  const founder = { founder_home: join(state, "founding") };
  assert.deepEqual(admissionSettings(founder, state), { team_key_holder: true });
  assert.deepEqual(admissionSettings({}, state), { team_key_holder: true });
  assert.equal(existsSync(join(state, "invitations")), false);
});

test("organisation start selects the invitation route for a hosted team", (t) => {
  const state = mkdtempSync(join(tmpdir(), "admission-"));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  const route = admissionSettings({ hosted_team: true }, state);
  assert.deepEqual(Object.keys(route), ["hosted_invitation_file"]);
  assert.ok(route.hosted_invitation_file.startsWith(join(state, "invitations") + "/"));
  assert.equal(existsSync(route.hosted_invitation_file), false);
});

/** A bare repository of souls and capabilities, with no oats file in it. Its souls take no messaging, which
 *  joins the team (the last test), unless `messaging`. */
function repository(base, name, { souls = [], capabilities = [], files = {}, messaging = false }) {
  const bare = join(base, "repos", `${name}.git`), seed = join(base, "seeds", name);
  mkdirSync(bare, { recursive: true }); mkdirSync(seed, { recursive: true });
  git(bare, "init", "-q", "--bare");
  git(seed, "init", "-q", "-b", "main");
  const write = (rel, text) => { mkdirSync(join(seed, rel, ".."), { recursive: true }); writeFileSync(join(seed, rel), text); };
  for (const soul of souls) {
    write(`souls/${soul}/soul.yaml`, `schemaVersion: 2\nname: ${soul}\ndescription: ${soul} in ${name}.\nwork: directory\n${messaging ? "" : "messaging: none\n"}`);
    write(`souls/${soul}/AGENTS.md`, `# ${soul}\n`);
  }
  for (const id of capabilities) write(`capabilities/${id}/oats.json`, JSON.stringify({ capability: id, version: "0.0.0", description: id, compatibility: { oats: ">=0.24.0" } }));
  for (const [rel, text] of Object.entries(files)) write(rel, text);
  write("README.md", name);
  git(seed, "add", "-A"); git(seed, "commit", "-qm", "souls"); git(seed, "push", "-q", bare, "HEAD:main");
  git(bare, "symbolic-ref", "HEAD", "refs/heads/main");
  return { ref: pathToFileURL(bare).href, key: `local/${bare}` };
}

/** A pair's package catalog: oats.framework, this checkout's own, at the commit of a repository that holds it. */
function pairCatalog(base) {
  const bare = join(base, "aweb.git"), seed = join(base, "aweb"), file = join(base, "catalog.json");
  git(base, "init", "-q", "--bare", bare);
  git(base, "init", "-q", "-b", "main", seed);
  cpSync(OATS_PACKAGE, join(seed, "framework", "oats-package"), { recursive: true, verbatimSymlinks: true });
  git(seed, "add", "-A"); git(seed, "commit", "-qm", "pair"); git(seed, "push", "-q", bare, "HEAD:main");
  const commit = git(seed, "rev-parse", "HEAD");
  writeFileSync(file, JSON.stringify({ packages: { "oats.framework": { url: pathToFileURL(bare).href, ref: "framework/v1.32.0", path: "framework/oats-package", pair: { version: `1.32.0+${commit.slice(0, 12)}`, commit } } } }));
  return { file, commit };
}

function organisation(t, text) {
  const fx = v2Deployment({ t });
  const pair = pairCatalog(fx.base);
  fx.env.OATS_PACKAGE_CATALOG = pair.file;
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  const write = (body) => writeFileSync(join(dir, "aweb-org.yaml"), body);
  const spawn = (soul, ...rest) => {
    const r = spawnSync(process.execPath, [CLI, "spawn", soul, ...rest, "--no-launch", "--harness", "claude", "--json"], { cwd: dir, env: fx.env, encoding: "utf8" });
    const answer = JSON.parse(r.stdout.trim().split("\n").pop());
    if (!answer.ok) return { error: answer.error };
    return { home: answer.result.home, meta: JSON.parse(readFileSync(join(answer.result.home, "instance.json"), "utf8")) };
  };
  if (text !== undefined) write(text);
  return { ...fx, fx, pair, dir, write, spawn };
}

test("a start in a directory holding only aweb-org.yaml makes the agent's home, in the team's own id", (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  admin: {}\n  product:\n    souls: [helper]\n`);
  const { home, meta, error } = org.spawn("helper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.equal(home.startsWith(join(org.dir, "agents", "helper", "instances")), true, home);
  assert.equal(meta.defaultTeam.team, "product:acme.example");
  assert.equal(meta.workspace.soul.repoKey, souls.key);
  assert.equal(existsSync(join(org.dir, "oats-local.yaml")), false);
});

test("a team starts only the souls it offers, and the file aweb org create writes offers none", (t) => {
  const org = organisation(t, "organization: acme.example\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n");
  assert.equal(org.spawn("helper", "--team", "main").error.code, "E_SOUL_UNKNOWN");
  const souls = repository(org.base, "souls", { souls: ["helper", "other"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  admin: {}\n  product: { souls: [helper] }\n`);
  // Before its first agent, status names the soul a team offers, in that team, not aweb-agent,
  // which no team here offers (aweb-expert-reviewer's return of PR 581).
  const status = spawnSync(process.execPath, [LAUNCHER, "status"], { cwd: org.dir, env: org.env, encoding: "utf8" });
  assert.equal(status.stdout, "You have no agents yet.\nTo start your first one, run:\n\n  aweb spawn helper --team product\n", status.stdout + status.stderr);
  const { error } = org.spawn("helper", "--team", "admin");
  assert.equal(error.code, "E_TEAM_ADMIN");
  // The first-run analysis, J42.
  assert.equal(error.message, "Agents do not start in the admin team, which only manages the organization. To start this one in product, run:\n\n  aweb spawn helper --team product");
  assert.equal(org.spawn("other", "--team", "product").error.code, "E_TEAM_NOT_ELIGIBLE");
  assert.equal(org.spawn("helper", "--team", "product").error, undefined);
});

test("a team's own repository is that team's: no other team can offer its souls", (t) => {
  const org = organisation(t);
  const own = repository(org.base, "design", { souls: ["designer"] });
  org.write(`organization: acme.example\nteams:\n  design: { repositories: [${own.ref}], souls: [designer] }\n  product: { souls: [designer] }\n`);
  assert.equal(org.spawn("designer", "--team", "product").error.code, "E_TEAM_NOT_ELIGIBLE");
  org.write(`organization: acme.example\nteams:\n  design: { repositories: [${own.ref}], souls: [designer] }\n  product: { souls: [design/designer] }\n`);
  const { error } = org.spawn("designer", "--team", "product");
  assert.equal(error.code, "E_ORG_INVALID");
  assert.match(error.message, /design\/designer/);
  org.write(`organization: acme.example\nteams:\n  design: { repositories: [${own.ref}], souls: [design/designer] }\n  product: {}\n`);
  assert.equal(org.spawn("designer", "--team", "design").meta.defaultTeam.team, "design:acme.example");
});

test("two repositories whose souls could not be told apart are refused", (t) => {
  const org = organisation(t);
  const one = repository(join(org.base, "a"), "souls", { souls: ["helper"] }), two = repository(join(org.base, "b"), "souls", { souls: ["helper"] });
  org.write(`organization: acme.example\nrepositories: [${one.ref}]\nteams:\n  product: { souls: [helper] }\n  design: { repositories: [${two.ref}] }\n`);
  const { error } = org.spawn("helper", "--team", "product");
  assert.equal(error.code, "E_ORG_INVALID");
  assert.match(error.message, /same last name/);
});

test("packages are locked by the start that needs them, and default capabilities come from a repository or a package", (t) => {
  const pkg = packageRepo({ souls: { keeper: { soul: { messaging: "none" } } } }); t.after(pkg.cleanup);
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"], capabilities: ["notes"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\npackages: { acme.pkg: "${pkg.ref}@${pkg.commit1}" }\ndefaults: { capabilities: [notes, acme-tool] }\nteams:\n  product: { souls: [helper, acme.pkg/keeper] }\n`);
  const { meta, error } = org.spawn("helper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules).sort(), ["acme-tool", "notes"]);
  assert.equal(JSON.parse(readFileSync(join(org.dir, "oats-lock.json"), "utf8")).packages["acme.pkg"].commit, pkg.commit1);
  assert.equal(org.spawn("acme.pkg/keeper", "--team", "product").error, undefined);
});

test("the file's session reader reaches aweb.memory, which a soul with knowledge: none takes", (t) => {
  const org = organisation(t);
  const reader = join(org.base, "reader.mjs");
  writeFileSync(reader, 'console.log(["helper: 1 session before this one", ...process.argv.slice(2)].join(" | "));\n');
  const souls = repository(org.base, "souls", { souls: ["helper"], files: {
    "souls/reader/soul.yaml": "schemaVersion: 2\nname: reader\ndescription: reads first.\nwork: directory\nmessaging: none\nknowledge: none\ncapabilities:\n  aweb.memory: { from: package }\n", "souls/reader/AGENTS.md": "# reader\n" } });
  const text = `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper, reader] }\n`;
  org.write(`${text}memory: { reader: [${process.execPath}, ${reader}, the-log] }\n`);
  const { home, meta, error } = org.spawn("reader", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules), ["aweb.memory"]);
  assert.deepEqual(meta.providers["aweb.memory"], { reader: [process.execPath, reader, "the-log"] });
  assert.match(readFileSync(join(home, "TASK.md"), "utf8"), new RegExp(`Memory: what agents of your soul did before you[^]*helper: 1 session before this one \\| the-log \\| card \\| --agent \\| ${meta.instance}\\n`));
  const helper = org.spawn("helper", "--team", "product");
  assert.equal(helper.meta.providers?.["aweb.memory"], undefined, "a soul without the capability takes nothing of it");
  org.write(`${text}defaults: { capabilities: [aweb.memory] }\n`);
  const quiet = org.spawn("helper", "--team", "product");
  assert.equal(quiet.error, undefined, JSON.stringify(quiet.error));
  assert.deepEqual(Object.keys(quiet.meta.modules), ["aweb.memory"]);
  assert.doesNotMatch(readFileSync(join(quiet.home, "TASK.md"), "utf8"), /Memory:/);
});

test("a package of an organisation's directory is pinned to a commit: a tag is refused, and two fresh machines run the same content after it moves (aweb-adyx.56)", (t) => {
  const keeper = { keeper: { soul: { messaging: "none" } } };
  const pkg = packageRepo({ souls: keeper }); t.after(pkg.cleanup);
  const definition = (pin) => `organization: acme.example\nrepositories: []\npackages: { acme.pkg: "${pin}" }\nteams:\n  product: { souls: [acme.pkg/keeper] }\n`;
  const lockedCommit = (org) => JSON.parse(readFileSync(join(org.dir, "oats-lock.json"), "utf8")).packages["acme.pkg"].commit;

  // A tag, or a catalog version, can move: the definition that names one is refused before anything is locked.
  for (const pin of [`${pkg.ref}@v1.0.0`, "v1.0.0"]) {
    const org = organisation(t, definition(pin));
    const { error } = org.spawn("acme.pkg/keeper", "--team", "product");
    assert.equal(error?.code, "E_ORG_INVALID", `${pin}: ${JSON.stringify(error)}`);
    assert.match(error.message, /full commit/, pin);
    assert.equal(existsSync(join(org.dir, "oats-lock.json")), false, pin);
  }

  // Pinned to a commit, one fresh machine before the tag moves and one after lock the same commit.
  const pinned = definition(`${pkg.ref}@${pkg.commit1}`);
  const before = organisation(t, pinned);
  assert.equal(before.spawn("acme.pkg/keeper", "--team", "product").error, undefined);
  assert.equal(lockedCommit(before), pkg.commit1);
  const moved = pkg.release("1.0.0", keeper, { force: true });
  assert.notEqual(moved, pkg.commit1);
  const after = organisation(t, pinned);
  assert.equal(after.spawn("acme.pkg/keeper", "--team", "product").error, undefined);
  assert.equal(lockedCommit(after), pkg.commit1);
});

test("every start takes the messaging that comes with aweb, which the file neither names nor changes", (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"], messaging: true });
  const text = `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`;
  org.write(text);
  // Its seat joins the team through the pair's aweb, which this kernel does not run beside: no home is made.
  const { error } = org.spawn("helper", "--team", "product");
  assert.match(error.message, /start it with aweb spawn/);
  assert.equal(existsSync(join(org.dir, "agents", "helper", "instances", "helper-1")), false);
  assert.equal(JSON.parse(readFileSync(join(org.dir, "oats-lock.json"), "utf8")).packages["oats.framework"].commit, org.pair.commit);
  org.write(`${text}packages: { oats.framework: "git:github.com/awebai/aweb@${"0".repeat(40)}" }\n`);
  assert.match(org.spawn("helper", "--team", "product").error.message, /oats\.framework comes with aweb/);
});

test("the agent that comes with aweb starts in an organisation that has only the file aweb org create writes", (t) => {
  const org = organisation(t, "organization: acme.example\nrepositories: []\npackages: {}\nteams:\n  admin: {}\n  main: { souls: [aweb-agent] }\n");
  assert.equal(spawnSync(process.execPath, [CLI, "sync"], { cwd: org.dir, env: org.env }).status, 0);
  for (const team of [[], ["--team", "main"]]) {
    const r = spawnSync(process.execPath, [CLI, "spawn", "aweb-agent", ...team, "--preview", "--harness", "claude", "--json"], { cwd: org.dir, env: org.env, encoding: "utf8" });
    const { ok, result, error } = JSON.parse(r.stdout.trim().split("\n").pop());
    assert.equal(ok, true, JSON.stringify(error));
    assert.equal(result.home, join(org.dir, "agents", "aweb-agent", "instances", "aweb-agent-1"));
    assert.equal(result.work, "workspace");
    assert.equal(result.defaultTeam.label, "main");
    assert.deepEqual(result.modules.map((m) => m.capability ?? m.id ?? m.name), ["aweb.messaging", "aweb.threads", "aweb.threads-starter-roles"]);
  }
});

test("a start that names no team joins the one the person is in, and none when that is not plain", () => {
  const inIt = { person: {} }, out = { why: "you hold no certificate", code: "team_membership_missing" }, unread = { why: "the registry did not answer", code: "error" };
  const choose = (main, product) => chooseTeam([{ label: "main", member: main }, { label: "product", member: product }]);
  assert.deepEqual(choose(out, inIt), { label: "product", member: inIt });
  assert.throws(() => choose(inIt, inIt), { code: "E_BAD_ARGS", message: /main and product/ });
  assert.throws(() => choose(out, out), { code: "E_TEAM_MEMBERSHIP", message: /none of the teams/ });
  assert.throws(() => choose(unread, inIt), { code: "E_TEAM_MEMBERSHIP", message: /in main: the registry did not answer\. To start it in a team you are in, add --team product$/ });
  assert.throws(() => choose(unread, out), { code: "E_TEAM_MEMBERSHIP", message: /in main: the registry did not answer$/ });
});

test("a malformed file is refused with its line, and nothing is made", (t) => {
  const org = organisation(t, "organization: acme.example\npeople: [ana]\nteams:\n  admin: {}\n");
  const { error } = org.spawn("helper", "--team", "admin");
  assert.equal(error.code, "E_ORG_INVALID");
  assert.match(error.message, /aweb-org\.yaml:2: .*people/);
  assert.equal(existsSync(join(org.dir, "agents")), false);
});

test("a repository's own membership file never chooses an organisation's file", (t) => {
  const org = organisation(t);
  const other = repository(org.base, "other", { souls: ["intruder"] });
  org.write(`organization: acme.example\nrepositories: [${other.ref}]\nteams:\n  product: { souls: [intruder] }\n`);
  const named = repository(org.base, "named", { files: { "oats-membership.yaml": `schemaVersion: 2\nworkspace: ${pathToFileURL(org.dir).href}\n` } });
  const dir = join(org.base, "elsewhere");
  mkdirSync(dir);
  writeFileSync(join(dir, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${named.ref}\n`);
  mkdirSync(join(dir, "agents"));
  const r = spawnSync(process.execPath, [CLI, "spawn", "intruder", "--no-launch", "--harness", "claude", "--json"], { cwd: dir, env: org.env, encoding: "utf8" });
  const answer = JSON.parse(r.stdout.trim().split("\n").pop());
  assert.equal(answer.ok, false, r.stdout);
  assert.equal(existsSync(join(dir, "agents", "intruder")), false);
});

test("only aweb-org.yaml admits a repository without its backlink: an oats-workspace.yaml member still needs one", (t) => {
  const fx = v2Deployment({ t });
  fx.commit({ "oats-membership.yaml": null });
  assert.equal(fx.cli(["spawn", "dev", "--no-launch", "--harness", "claude", "--json"]).json().error.code, "E_SOUL_UNKNOWN");
  const claims = v2Deployment({ t, name: "claims", workspace: { organisation: "acme.example" } });
  assert.equal(claims.cli(["spawn", "dev", "--no-launch", "--harness", "claude", "--json"]).json().error.code, "E_WORKSPACE_SCHEMA");
});

test("an oats-local.yaml cannot say it is an organisation's, nor stand beside aweb-org.yaml", (t) => {
  const fx = v2Deployment({ t, local: { organisation: "/anywhere" } });
  assert.equal(fx.cli(["spawn", "dev", "--no-launch", "--harness", "claude", "--json"]).json().error.code, "E_WORKSPACE_SCHEMA");
  const org = organisation(t, "organization: acme.example\nteams:\n  admin: {}\n");
  writeFileSync(join(org.dir, "oats-local.yaml"), "schemaVersion: 2\nworkspace: git:example.com/acme/agents\n");
  const { error } = org.spawn("helper", "--team", "admin");
  assert.equal(error.code, "E_ORG_INVALID");
  assert.match(error.message, /oats-local\.yaml/);
});

test("a home an organisation's directory holds can be inspected", (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
  const { home } = org.spawn("helper", "--team", "product");
  for (const verb of ["inspect", "readiness"]) {
    const r = spawnSync(process.execPath, [CLI, verb, "--home", home, "--json"], { cwd: home, env: org.env, encoding: "utf8" });
    assert.equal(JSON.parse(r.stdout).ok, true, r.stdout);
  }
});

// aweb's commands beside a running OATS: they act on the agents of the organisation whose directory they run in, and
// leave every other agent on the machine alone.
const LAUNCHER = fileURLToPath(new URL("../aweb-framework", import.meta.url));

test("aweb Antigravity first reply uses the recorded machine launch configuration", { timeout: 60_000 }, async (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
  // This provider stand-in has no network or mail backend. A complete reply is
  // an outbox entry, conditioned on the recorded launch argv.
  const fixture = `#!${process.execPath}
const fs = require('node:fs');
const argv = process.argv.slice(2);
fs.appendFileSync('launches.jsonl', JSON.stringify({ pid: process.pid, executable: process.argv[1], argv }) + '\\n');
const permitted = argv.includes('--dangerously-skip-permissions');
const rule = '─'.repeat(40);
const draw = text => process.stdout.write('\\x1b[2J\\x1b[H' + text);
const input = text => draw([rule, '> ' + text, rule, '? for shortcuts'].join('\\n'));
const publish = (path, text) => {
  fs.writeFileSync(path + '.tmp', text);
  fs.renameSync(path + '.tmp', path);
};
const replies = fs.existsSync('outbox.json') ? JSON.parse(fs.readFileSync('outbox.json', 'utf8')) : [];
let draft = '', awaitingPermission = false;
input(draft);
process.stdin.setRawMode(true);
process.stdin.resume();
process.stdin.on('data', keys => {
  fs.appendFileSync('keys.txt', keys);
  if (awaitingPermission) return;
  for (const key of keys.toString()) {
    if (key !== '\\r') {
      draft += key;
      continue;
    }
    if (draft === 'Fixture mail is waiting.') {
      publish('received.txt', draft);
      if (!permitted) {
        awaitingPermission = true;
        draw('Requesting permission for: fixture mail reply\\nRun this command?');
        return;
      }
      replies.push({ replyTo: 'fixture-mail-1' });
      publish('outbox.json', JSON.stringify(replies));
    }
    draft = '';
  }
  input(draft);
});
`;
  const fallback = writeFixtureExecutable(org.base, join(org.base, "agy"), fixture);
  const approved = writeFixtureExecutable(org.base, join(org.base, "fixture-approved-agy"), fixture);
  const env = { ...org.env, PATH: `${org.base}:${org.env.PATH}` };
  function run(...args) {
    const r = spawnSync(process.execPath, [LAUNCHER, ...args, "--json"], { cwd: org.dir, env, encoding: "utf8", timeout: 20_000 });
    assert.ifError(r.error);
    return JSON.parse(r.stdout.trim().split("\n").at(-1));
  }
  function succeeded(...args) {
    const answer = run(...args);
    assert.equal(answer.ok, true, JSON.stringify(answer));
    return answer.result;
  }
  for (const verb of ["spawn", "start"]) {
    const help = spawnSync(process.execPath, [LAUNCHER, verb, "--help"], { cwd: org.dir, env, encoding: "utf8" });
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /--launch-config <name>/);
  }
  const spawnArgs = ["spawn", "helper", "--team", "product", "--harness", "antigravity"];
  const contents = (home, file) => readFileSync(join(home, file), "utf8");
  const records = (home, file) => contents(home, file).trim().split("\n").map(line => JSON.parse(line));
  const replies = home => JSON.parse(contents(home, "outbox.json"));
  async function waitFor(home, file) {
    const deadline = Date.now() + 5_000;
    while (!existsSync(join(home, file))) {
      assert.ok(Date.now() < deadline, `${file} did not appear`);
      await delay(25);
    }
  }
  const mail = join(org.base, "mail.txt");
  writeFileSync(mail, "Fixture mail is waiting.");
  const send = home => run("session", "input", "--home", home, "--text-file", mail);

  const interactive = succeeded(...spawnArgs, "--name", "interactive").home;
  assert.equal(records(interactive, "launches.jsonl")[0].executable, fallback);
  assert.equal(records(interactive, "launches.jsonl")[0].argv.includes("--dangerously-skip-permissions"), false);
  assert.equal(send(interactive).result?.home, interactive);
  await waitFor(interactive, "received.txt");
  assert.equal(contents(interactive, "received.txt"), "Fixture mail is waiting.");
  const before = contents(interactive, "keys.txt");
  const { error: refusal } = send(interactive);
  assert.equal(refusal.code, "E_SESSION_PROMPT_OPEN");
  assert.equal(refusal.details.screen, "dialog");
  assert.equal(contents(interactive, "keys.txt"), before);
  assert.equal(existsSync(join(interactive, "outbox.json")), false);
  t.diagnostic("unconfigured fixture received the mail, stayed at the permission dialog, and wrote zero replies");
  succeeded("stop", "interactive");

  const machine = join(env.OATS_HOME_DIR, "config", "launch-configs.yaml");
  mkdirSync(join(machine, ".."), { recursive: true });
  const policy = { harness: "antigravity", executable: approved, yolo: true };
  writeFileSync(machine, JSON.stringify({ "launch-configs": {
    "fixture-approval": { ...policy, default: true },
  } }));
  const unknown = run(...spawnArgs, "--name", "unknown", "--launch-config", "missing-fixture-config", "--preview");
  assert.equal(unknown.error.code, "E_LAUNCH_CONFIG_UNKNOWN");
  assert.match(unknown.error.message, /missing-fixture-config/);

  const configured = succeeded(...spawnArgs, "--name", "configured").home;
  assert.equal(send(configured).ok, true);
  await waitFor(configured, "outbox.json");
  assert.deepEqual(replies(configured), [{ replyTo: "fixture-mail-1" }]);
  const [initial] = records(configured, "launches.jsonl");
  assert.equal(initial.executable, approved);
  assert.ok(initial.argv.includes("--dangerously-skip-permissions"));

  // The ordinary restart and stop/start render the recorded launch, even if
  // the fixture's host default changes afterward.
  writeFileSync(machine, JSON.stringify({ "launch-configs": {} }));
  succeeded("session", "restart", "--home", configured);
  succeeded("stop", "configured");
  succeeded("start", "configured");
  succeeded("stop", "configured");
  const launches = records(configured, "launches.jsonl");
  assert.equal(launches.length, 3);
  assert.equal(new Set(launches.map(({ pid }) => pid)).size, 3);
  for (const { executable, argv } of launches) {
    assert.equal(executable, approved);
    assert.deepEqual(argv, initial.argv);
  }
  assert.deepEqual(replies(configured), [{ replyTo: "fixture-mail-1" }]);

  writeFileSync(machine, JSON.stringify({ "launch-configs": { "fixture-approval": policy } }));
  succeeded("start", "interactive", "--launch-config", "fixture-approval");
  succeeded("stop", "interactive");
  const selected = records(interactive, "launches.jsonl").at(-1);
  assert.equal(selected.executable, approved);
  assert.deepEqual(selected.argv, initial.argv);
  assert.equal(existsSync(join(interactive, "outbox.json")), false);

  succeeded("start", "configured", "--no-yolo");
  succeeded("session", "restart", "--home", configured);
  succeeded("stop", "configured");
  const reset = records(configured, "launches.jsonl").slice(3);
  assert.equal(reset.length, 2);
  for (const { executable, argv } of reset) {
    assert.equal(executable, approved);
    assert.equal(argv.includes("--dangerously-skip-permissions"), false);
  }
  assert.deepEqual(replies(configured), [{ replyTo: "fixture-mail-1" }]);

  writeFileSync(machine, JSON.stringify({ "launch-configs": { "fixture-approval": { ...policy, default: true } } }));
  succeeded("start", "interactive", "--launch-config", "none", "--no-yolo");
  succeeded("stop", "interactive");
  const bare = records(interactive, "launches.jsonl").at(-1);
  assert.equal(bare.executable, fallback);
  assert.equal(bare.argv.includes("--dangerously-skip-permissions"), false);
  assert.equal(existsSync(join(org.dir, "oats-local.yaml")), false);
  t.diagnostic("machine-configured fixture wrote one reply and retained its executable and policy through restart and stop/start");
  t.diagnostic("explicit reset restored interactive argv across restart; bare reset restored the PATH executable");
});

test("aweb spawns and stops a soul that declares Antigravity", { timeout: 60_000 }, async (t) => {
  const org = organisation(t);
  const trailingSpaceInstance = "trailing-space-workspace";
  const workspaceDirectory = "wrapped-workspace-".repeat(8);
  const pathWithInstance = join(org.dir, workspaceDirectory, "agents", "helper", "instances", trailingSpaceInstance);
  // The fixture has an 80-column pane and wraps the path at 77. Put the extra
  // space on its own row regardless of the runner's temporary directory.
  const wrapColumns = 77;
  const padding = (wrapColumns - pathWithInstance.length % wrapColumns) % wrapColumns;
  const dir = join(org.dir, workspaceDirectory + "x".repeat(padding));
  mkdirSync(dir);
  const souls = repository(org.base, "souls", {
    souls: ["helper"],
    files: {
      "souls/helper/soul.yaml": "schemaVersion: 2\nname: helper\ndescription: Test soul.\nwork: directory\nmessaging: none\nlaunch:\n  harness: antigravity\n  model: fixture-model\n",
    },
  });
  writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
  const agy = writeFixtureExecutable(org.base, join(org.base, "agy"), `#!${process.execPath}
const fs = require('node:fs');
fs.writeFileSync('agy-start.json', JSON.stringify({ pid: process.pid, argv: process.argv.slice(2) }));
const draw = (text) => process.stdout.write('\\x1b[2J\\x1b[H' + text);
const rule = '─'.repeat(40);
const modeFile = 'agy-fixture-mode';
const mode = () => fs.existsSync(modeFile) ? fs.readFileSync(modeFile, 'utf8') : 'accept';
const permission = 'Requesting permission for: fixture\\nRun this command?';
function drawInput(draft = '', banner = '') { draw([banner, rule, '> ' + draft, rule, '? for shortcuts'].join('\\n')); }
let trusted = false, blocked = false, draft = '';
const home = process.env.OATS_INSTANCE_HOME;
let shown = home;
if (process.env.OATS_INSTANCE === 'wrong-workspace') shown = home.replace('/instances/', '/instance s/');
if (process.env.OATS_INSTANCE === 'trailing-space-workspace') shown = home + ' ';
const columns = process.stdout.columns - 3;
const pathRows = [];
for (let offset = 0; offset < shown.length; offset += columns) pathRows.push(shown.slice(offset, offset + columns));
fs.writeFileSync('agy-trust-rows.json', JSON.stringify(pathRows));
draw(['Accessing workspace:', '', ...pathRows, '', 'Do you trust the contents of this project?',
  'Antigravity CLI requires permission to read, edit, and execute files here.',
  '> Yes, I trust this folder', '  No, exit', '  ↑/↓ Navigate · enter Confirm'].join('\\n'));
process.stdin.setRawMode(true);
process.stdin.resume();
process.stdin.on('data', (keys) => {
  fs.appendFileSync('agy-keys', keys);
  const currentMode = mode();
  for (const key of keys.toString()) {
    if (key === '\\r') {
      if (trusted) fs.appendFileSync('agy-submitted', JSON.stringify(draft) + '\\n');
      trusted = true;
      draft = '';
    } else if (currentMode !== 'drop' && currentMode !== 'overlay') {
      draft += key;
    }
  }
  if (trusted) {
    if (currentMode === 'overlay') draw('Fixture overlay');
    else drawInput(draft, currentMode === 'retain' && draft ? permission : '');
  }
});
process.on('SIGUSR2', () => {
  if (mode() === 'reset') {
    draft = '';
    drawInput();
    return;
  }
  blocked = !blocked;
  if (blocked) draw(permission);
  else drawInput();
});
`);
  const env = { ...org.env, PATH: `${org.base}:${org.env.PATH}` };
  function run(...args) {
    const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: dir, env, encoding: "utf8", timeout: 45_000 });
    assert.ifError(r.error);
    return r;
  }
  const help = run("spawn", "--help");
  const spawnArgs = ["spawn", "helper", "--team", "product", "--name", "agy-seat"];
  const started = run(...spawnArgs, "A private fixture task", "--json");
  assert.equal(started.status, 0, started.stdout + started.stderr);
  assert.match(help.stdout, /--harness[^\n]+antigravity/);
  const { result: { home } } = JSON.parse(started.stdout.trim().split("\n").at(-1));
  const meta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(meta.harness, "antigravity");
  assert.equal(meta.launch.executable, agy);
  assert.equal(meta.launchPrompts.status, "completed");
  const pathRows = JSON.parse(readFileSync(join(home, "agy-trust-rows.json"), "utf8"));
  assert.ok(pathRows.length > 1);
  assert.equal(pathRows.join(""), home);
  const { pid, argv } = JSON.parse(readFileSync(join(home, "agy-start.json"), "utf8"));
  assert.deepEqual(argv, ["--model", "fixture-model", "-i", "Read TASK.md in this directory first: it is your briefing and your task."]);
  assert.match(readFileSync(join(home, "TASK.md"), "utf8"), /A private fixture task/);
  assert.equal(readFileSync(join(home, "agy-keys"), "utf8"), "\r");

  async function waitForState(state) {
    const deadline = Date.now() + 10_000;
    for (;;) {
      const observed = run("session", "inspect", "--home", home, "--json");
      assert.equal(observed.status, 0, observed.stdout + observed.stderr);
      if (JSON.parse(observed.stdout).result.state === state) return;
      assert.ok(Date.now() < deadline, `the fixture's pane did not reach ${state}`);
      await delay(25);
    }
  }
  // The broker uses this same session-input verb. A provider dialog must receive no keys.
  process.kill(pid, "SIGUSR2");
  await waitForState("blocked");
  const mail = join(org.base, "wake.txt");
  const message = "Fixture mail is waiting.";
  writeFileSync(mail, message);
  const sendInput = () => run("session", "input", "--home", home, "--text-file", mail, "--json");
  const input = sendInput();
  assert.notEqual(input.status, 0);
  assert.equal(JSON.parse(input.stdout).error.code, "E_SESSION_PROMPT_OPEN");
  assert.equal(readFileSync(join(home, "agy-keys"), "utf8"), "\r");

  process.kill(pid, "SIGUSR2");
  await waitForState("idle");
  const mode = join(home, "agy-fixture-mode");
  writeFileSync(mode, "drop");
  const lost = sendInput();
  assert.notEqual(lost.status, 0, lost.stdout + lost.stderr);
  assert.equal(JSON.parse(lost.stdout).error.code, "E_SESSION_INPUT_FAILED");
  assert.equal(readFileSync(join(home, "agy-keys"), "utf8"), `\r${message}`);
  assert.equal(existsSync(join(home, "agy-submitted")), false);
  const note = await org.fx.inEnv(() => unsubmittedPaste(home).read());
  assert.deepEqual(note, { paneId: meta.launchPromptTarget.paneId, panePid: String(meta.launchPromptTarget.pid), stale: false });

  writeFileSync(mode, "accept");
  const allowed = sendInput();
  assert.equal(allowed.status, 0, allowed.stdout + allowed.stderr);
  assert.equal(JSON.parse(allowed.stdout).result.submitted, true);
  await waitForState("idle");
  assert.equal(readFileSync(join(home, "agy-keys"), "utf8"), `\r${message}${message}\r`);
  assert.equal(readFileSync(join(home, "agy-submitted"), "utf8"), `${JSON.stringify(message)}\n`);
  assert.equal(await org.fx.inEnv(() => unsubmittedPaste(home).read()), null);

  const scheduled = "Fixture scheduled wake.";
  await org.fx.inEnv(() => addSchedule(dir, { id: "fixture-wake", cron: "0,5 * * * *", tz: "UTC", kind: "wake", home, message: scheduled }));
  const tick = async (minute) => (await org.fx.inEnv(() => withHostLock(() => tickWorkspace(dir, {
    now: new Date(`2026-12-12T10:0${minute}:00Z`), reg: { maxConcurrent: 1 }, wsList: [dir],
  }))))[0];
  const keys = () => readFileSync(join(home, "agy-keys"), "utf8");
  const pendingWake = async () => (await org.fx.inEnv(() => readState(dir))).jobs["fixture-wake"].pendingWake;
  const resetInput = async () => {
    writeFileSync(mode, "reset");
    process.kill(pid, "SIGUSR2");
    await waitForState("idle");
    writeFileSync(mode, "accept");
  };
  const beforeWake = keys();
  writeFileSync(mode, "overlay");
  const unproved = await tick(0);
  assert.deepEqual([unproved.action, unproved.pending, unproved.held.screen, unproved.held.unsubmitted], ["skipped", true, "unrecognized", undefined]);
  assert.ok(await pendingWake());
  assert.equal(keys(), beforeWake + scheduled);
  await resetInput();
  assert.equal((await tick(1)).action, "delivered");
  await waitForState("idle");
  assert.equal(keys(), `${beforeWake}${scheduled}${scheduled}\r`);
  assert.equal(await pendingWake(), undefined);

  const beforeRetained = keys();
  writeFileSync(mode, "retain");
  const retained = await tick(5);
  assert.deepEqual([retained.action, retained.pending, retained.held.screen, retained.held.unsubmitted], ["skipped", false, "dialog", true]);
  assert.equal(await pendingWake(), undefined);
  assert.equal(keys(), beforeRetained + scheduled);
  await resetInput();
  assert.equal(await tick(6), undefined);
  assert.equal(keys(), beforeRetained + scheduled);

  const restarted = run("session", "restart", "--home", home, "--json");
  assert.equal(restarted.status, 0, restarted.stdout + restarted.stderr);
  const restartMeta = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(restartMeta.launchPrompts.status, "completed");
  assert.equal(restartMeta.launchPromptTarget.paneId, meta.launchPromptTarget.paneId);
  assert.notEqual(restartMeta.launchPromptTarget.pid, meta.launchPromptTarget.pid);
  assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
  const duringRestart = JSON.parse(readFileSync(join(home, "agy-start.json"), "utf8"));
  assert.deepEqual(duringRestart.argv, argv);

  const stopped = run("stop", "agy-seat", "--json");
  assert.equal(stopped.status, 0, stopped.stdout + stopped.stderr);
  assert.throws(() => process.kill(duringRestart.pid, 0), { code: "ESRCH" });

  const startedAgain = run("start", "agy-seat", "--json");
  assert.equal(startedAgain.status, 0, startedAgain.stdout + startedAgain.stderr);
  const again = JSON.parse(readFileSync(join(home, "agy-start.json"), "utf8"));
  assert.notEqual(again.pid, duringRestart.pid);
  assert.deepEqual(again.argv, argv);
  const stoppedAgain = run("stop", "agy-seat", "--json");
  assert.equal(stoppedAgain.status, 0, stoppedAgain.stdout + stoppedAgain.stderr);
  assert.throws(() => process.kill(again.pid, 0), { code: "ESRCH" });

  const machineConfig = join(env.OATS_HOME_DIR, "config", "launch-configs.yaml");
  mkdirSync(join(machineConfig, ".."), { recursive: true });
  writeFileSync(machineConfig, JSON.stringify({ "launch-configs": {
    "fixture-claude": { harness: "claude", executable: agy, args: ["--dangerously-load-development-channels", STANDING_PLUGIN] },
  } }));
  for (const [instance, args, advice] of [
    ["wrong-workspace", [], /Antigravity.*workspace-trust/s],
    [trailingSpaceInstance, [], /Antigravity.*workspace-trust/s],
    ["blocked-claude", ["--launch-config", "fixture-claude"], /Claude waits for an answer: it asks whether you trust the folder that the agent runs in\. Answer it here: tmux/],
  ]) {
    const blockedLaunch = run("spawn", "helper", "--team", "product", "--name", instance, ...args, "--json");
    assert.notEqual(blockedLaunch.status, 0, blockedLaunch.stdout + blockedLaunch.stderr);
    const { error } = JSON.parse(blockedLaunch.stdout.trim().split("\n").at(-1));
    assert.equal(error.code, "E_SPAWN_INCOMPLETE");
    assert.match(error.message, advice);
    assert.deepEqual(error.details.launchPrompts.answers, []);
    assert.equal(existsSync(join(error.details.home, "agy-keys")), false);
    if (instance === trailingSpaceInstance) {
      const rows = JSON.parse(readFileSync(join(error.details.home, "agy-trust-rows.json"), "utf8"));
      assert.equal(rows.join(""), error.details.home + " ");
      assert.equal(rows.at(-1), " ");
    }
  }

  const selected = run("spawn", "helper", "--team", "product", "--name", "selected", "--harness", "antigravity", "--no-launch", "--json");
  assert.equal(selected.status, 0, selected.stdout + selected.stderr);
  const unsupported = run("spawn", "helper", "--team", "product", "--name", "unsupported", "--harness", "no-such-harness", "--json");
  assert.notEqual(unsupported.status, 0);
  const { error } = JSON.parse(unsupported.stdout.trim().split("\n").at(-1));
  assert.equal(error.code, "E_UNSUPPORTED_HARNESS");
  assert.match(error.message, /unknown harness "no-such-harness"/);
  assert.equal(existsSync(join(dir, "agents", "helper", "instances", "unsupported")), false);
});

/** An OATS deployment with one agent, `theirs`, and an organisation's directory with none (`under` it, or beside it),
 *  and its commands as aweb runs them. */
async function beside(t, { under = false } = {}) {
  const org = organisation(t);
  const theirs = (await org.fx.spawn("dev", { name: "theirs" })).home;
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  const dir = under ? join(org.fx.dep, "acme") : org.dir;
  if (under) mkdirSync(dir);
  writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
  const before = readFileSync(join(theirs, "instance.json"), "utf8");
  return {
    fx: org.fx, dir, theirs,
    aweb(args, { cwd = dir, env = {} } = {}) {
      const r = spawnSync(process.execPath, [LAUNCHER, ...args, "--json"], { cwd, env: { ...org.env, ...env }, encoding: "utf8" });
      const out = r.stdout.trim();
      assert.notEqual(out, "", `${args.join(" ")}: ${r.stderr}`);
      return JSON.parse(args[0] === "status" ? out : out.split("\n").pop());
    },
    untouched() { assert.equal(readFileSync(join(theirs, "instance.json"), "utf8"), before); },
  };
}
const spawnHelper = (w, options) => w.aweb(["spawn", "helper", "--team", "product", "--no-launch"], options);
// An agent the organisation does not offer is named, with the ones it does and the command (the first-run
// analysis, J41).
test("an agent the organisation does not offer says which it does, and how to start one", async (t) => {
  const w = await beside(t);
  const { error } = w.aweb(["spawn", "nope", "--team", "product", "--no-launch", "--harness", "claude"]);
  assert.equal(error?.code, "E_SOUL_UNKNOWN", JSON.stringify(error));
  assert.equal(error.message, 'No agent called "nope" can be started in this organization. The ones you can start are: helper. To start one, run:\n\n  aweb spawn helper --team product');
  // A soul value no spawn can name is not offered, and no printed command carries it as shell words
  // (aweb-expert-reviewer's third return of PR 581, item 1).
  const file = join(w.dir, "aweb-org.yaml");
  writeFileSync(file, readFileSync(file, "utf8").replace("souls: [helper]", 'souls: ["helper with spaces; touch pwned", helper]'));
  const odd = w.aweb(["spawn", "nope", "--team", "product", "--no-launch", "--harness", "claude"]).error;
  assert.equal(odd?.code, "E_SOUL_UNKNOWN", JSON.stringify(odd));
  assert.equal(odd.message, 'No agent called "nope" can be started in this organization. The ones you can start are: helper. To start one, run:\n\n  aweb spawn helper --team product');
  w.untouched();
});
const VERBS = [["status"], ["stop", "theirs"], ["start", "theirs"], ["retire", "theirs", "--force"], ["retire", "theirs", "--plan"]];

test("an organisation's agents are its own directory's, not the nearest agents/ above it", async (t) => {
  const w = await beside(t, { under: true });
  // Before its first agent the organisation's roster is empty (the first-run analysis, T4c), and the
  // commands that need an agent refuse.
  const empty = w.aweb(["status"]);
  assert.deepEqual([empty.error, empty.agents], [undefined, []], JSON.stringify(empty));
  for (const args of VERBS.slice(1)) assert.equal(w.aweb(args).error?.code, "E_NO_DEPLOYMENT", args.join(" "));
  assert.equal(spawnHelper(w).error, undefined);
  for (const args of VERBS.slice(1)) assert.equal(w.aweb(args).error?.code, "E_SESSION_UNKNOWN", args.join(" "));
  // Nor the nearest below it, in an agent's own work.
  const below = join(w.dir, "agents", "helper", "instances", "helper-1", "work");
  mkdirSync(join(below, "agents"), { recursive: true });
  assert.equal(w.aweb(["stop", "helper-1"], { cwd: below }).ok, true);
  w.untouched();
});

test("status --watch says what status says, and again at each change, until who started it ends", { timeout: 60_000 }, async (t) => {
  let app;
  t.after(() => app?.kill("SIGKILL"));
  const w = await beside(t);
  // A shell that starts it and waits, as an app would: killed, it says nothing to its child.
  app = spawn("/bin/sh", ["-c", '"$@" & echo $!; wait', "sh", process.execPath, LAUNCHER, "status", "--watch", "--json"], { cwd: w.dir, env: w.fx.env, stdio: ["ignore", "pipe", "inherit"] });
  const lines = createInterface({ input: app.stdout })[Symbol.asyncIterator]();
  const next = async () => JSON.parse((await lines.next()).value);
  await next(); // the pid the shell prints
  // An organization with no agents yet is an answer, not a refusal.
  const empty = await next();
  assert.equal(empty.error, undefined, JSON.stringify(empty.error));
  assert.deepEqual(empty.agents, []);
  assert.equal(spawnHelper(w).error, undefined);
  const names = (answer) => answer.agents?.flatMap((agent) => agent.instances.map((row) => row.instance));
  // The spawn makes its home in steps, each of which it may see.
  let said;
  do said = await next(); while (!isDeepStrictEqual(said, w.aweb(["status"])));
  assert.deepEqual(names(said), ["helper-1"]);
  assert.equal(spawnSync(process.execPath, [LAUNCHER, "retire", "helper-1", "--force"], { cwd: w.dir, env: w.fx.env }).status, 0);
  do said = await next(); while (names(said)?.length !== 0);
  app.kill("SIGKILL");
  // Its end of the output closes only when the watcher itself has ended.
  assert.equal((await lines.next()).done, true);
  assert.equal(w.aweb(["status", "--watch", "--server", "x"]).error.code, "E_BAD_ARGS");
  assert.equal(w.aweb(["status", "--rows"]).error.code, "E_BAD_ARGS");
});

test("status --watch --rows says each agent's row and nothing else", { timeout: 60_000 }, async (t) => {
  const w = await beside(t);
  const app = spawn(process.execPath, [LAUNCHER, "status", "--watch", "--rows", "--json"], { cwd: w.dir, env: w.fx.env, stdio: ["ignore", "pipe", "inherit"] });
  t.after(() => app.kill("SIGKILL"));
  const lines = createInterface({ input: app.stdout })[Symbol.asyncIterator]();
  const next = async () => JSON.parse((await lines.next()).value);
  assert.deepEqual((await next()).agents, []);
  assert.equal(spawnHelper(w).error, undefined);
  const rows = (answer) => answer.agents.flatMap((agent) => agent.instances.map((row) => [agent.name, row.instance, row.running, row.liveState]));
  const status = rows(w.aweb(["status"]));
  assert.equal(status.length, 1);
  let said;
  do said = await next(); while (!isDeepStrictEqual(rows(said), status));
  assert.deepEqual(Object.keys(said), ["agents"]);
});

test("PI_AGENTS_ROOT and OATS_ROOT, which an OATS agent's shell carries, name no agent of aweb's", async (t) => {
  const w = await beside(t), env = { PI_AGENTS_ROOT: w.fx.root, OATS_ROOT: w.fx.root };
  const { result, error } = spawnHelper(w, { env });
  assert.equal(error, undefined, JSON.stringify(error));
  assert.equal(result.home.startsWith(join(w.dir, "agents")), true, result.home);
  assert.deepEqual(JSON.stringify(w.aweb(["status"], { env })).includes("theirs"), false);
  for (const args of VERBS.slice(1)) assert.equal(w.aweb(args, { env }).error?.code, "E_SESSION_UNKNOWN", args.join(" "));
  // Nor does naming its home, or being in its session.
  for (const args of VERBS.slice(1)) {
    for (const [more, session] of [[["--home", w.theirs], {}], [args.includes("--force") ? ["--self"] : [], { OATS_INSTANCE: "theirs", OATS_INSTANCE_HOME: w.theirs }]]) {
      assert.notEqual(w.aweb([...args, ...more], { env: { ...env, ...session } }).ok, true, [...args, ...more].join(" "));
    }
  }
  w.untouched();
});

test("where OATS runs, and where nothing does, every command refuses", async (t) => {
  const w = await beside(t);
  for (const cwd of [w.fx.dep, w.theirs, w.fx.base]) {
    for (const args of [...VERBS, ["spawn", "dev", "--no-launch", "--harness", "claude"]]) {
      const { error } = w.aweb(args, { cwd, env: { PI_AGENTS_ROOT: w.fx.root } });
      assert.equal(error?.code, "E_LOCAL_MISSING", `${args.join(" ")} in ${cwd}`);
      // The first-run analysis, J40.
      assert.equal(error.message, "This directory is not part of an organization. Go to your organization's directory, the one that holds aweb-org.yaml, and run the command again. If you have not made an organization yet, run:\n\n  aweb org create NAME");
    }
  }
  assert.equal(w.aweb(["stop", "theirs", "--server", "elsewhere"]).error.code, "E_BAD_ARGS");
  w.untouched();
});

test("an organisation's file in a Git worktree never reaches the agents of the primary checkout's OATS", async (t) => {
  const w = await beside(t);
  git(w.fx.dep, "init", "-q", "-b", "main"); git(w.fx.dep, "commit", "-q", "--allow-empty", "-m", "agents");
  git(w.fx.dep, "worktree", "add", "-q", join(w.fx.base, "linked"));
  const cwd = join(w.fx.base, "linked");
  renameSync(join(w.dir, "aweb-org.yaml"), join(cwd, "aweb-org.yaml"));
  mkdirSync(join(cwd, "agents"));
  for (const args of VERBS) assert.equal(w.aweb(args, { cwd }).error?.code, "E_NO_CANONICAL_ROOT", args.join(" "));
  assert.equal(spawnHelper(w, { cwd }).error?.code, "E_NO_CANONICAL_ROOT");
  w.untouched();
});

test("an agent OATS made in the directory, before it was an organisation's, is refused, as is one that started it", async (t) => {
  const w = await beside(t), here = { cwd: w.fx.dep };
  renameSync(join(w.dir, "aweb-org.yaml"), join(w.fx.dep, "aweb-org.yaml"));
  renameSync(join(w.fx.dep, "oats-local.yaml"), join(w.fx.base, "oats-local.yaml"));
  assert.equal(spawnHelper(w, here).error, undefined);
  const file = join(w.theirs, "instance.json"), record = JSON.parse(readFileSync(file, "utf8"));
  const started = JSON.stringify({ ...record, parentInstance: "helper-1" });
  for (const [text, name] of [[started, "theirs"], [started, "helper-1"], ["{", "theirs"]]) {
    writeFileSync(file, text);
    for (const args of [["stop", name], ["start", name], ["retire", name, "--force"], ["retire", name, "--plan"]]) {
      assert.equal(w.aweb(args, here).error?.code, "E_HOME_MISMATCH", args.join(" "));
    }
    assert.equal(readFileSync(file, "utf8"), text);
  }
});

test("session input and inspect reach an agent of an organisation by its home, from any directory, and no other agent", async (t) => {
  const w = await beside(t);
  assert.equal(spawnHelper(w).error, undefined);
  const ours = join(w.dir, "agents", "helper", "instances", "helper-1"), line = join(w.fx.base, "line.txt");
  writeFileSync(line, "A line.\n");
  // aweb's wake service runs these from its own directory: the organisation is the home's.
  for (const cwd of [w.dir, w.fx.base]) assert.equal(w.aweb(["session", "inspect", "--home", ours], { cwd }).ok, true, cwd);
  const SESSION = [["session", "inspect"], ["session", "input", "--text-file", line]];
  const missing = join(ours, "..", "missing");
  const { result: absent } = w.aweb(["session", "inspect", "--home", missing], { cwd: w.fx.base });
  assert.equal(absent?.present, false);
  assert.equal(absent.state, "stopped");
  // An agent of OATS, where OATS runs: also from the organisation's directory.
  for (const cwd of [w.dir, w.fx.dep]) {
    for (const args of SESSION) {
      const { error } = w.aweb([...args, "--home", w.theirs], { cwd });
      assert.equal(error?.code, "E_HOME_MISMATCH", `${args.join(" ")} in ${cwd}`);
      assert.match(error.message, /is not an agent of an organisation/);
    }
  }
  for (const args of SESSION) assert.equal(w.aweb([...args, "--home", ours, "--server", "elsewhere"]).error?.code, "E_BAD_ARGS", args.join(" "));
  w.untouched();
});

test("aweb session requires a managed organization home", async (t) => {
  const w = await beside(t);
  assert.equal(spawnHelper(w).error, undefined);
  const ours = join(w.dir, "agents", "helper", "instances", "helper-1");
  const line = join(w.fx.base, "line.txt");
  writeFileSync(line, "A line.\n");
  const record = readFileSync(join(ours, "instance.json"), "utf8");
  const unmanaged = [
    join(w.dir, "scratch", "helper", "instances", "helper-1"),
    join(w.dir, "agents", "helper", "output", "helper-1"),
  ];
  for (const home of unmanaged) {
    mkdirSync(home, { recursive: true });
    writeFileSync(join(home, "instance.json"), record);
  }
  const unrecorded = join(ours, "..", "unrecorded");
  mkdirSync(unrecorded);
  const linked = join(ours, "..", "linked");
  symlinkSync(unmanaged[0], linked);
  for (const home of [...unmanaged, unrecorded, linked]) {
    for (const args of [["session", "inspect"], ["session", "input", "--text-file", line]]) {
      const { error } = w.aweb([...args, "--home", home]);
      assert.equal(error?.code, "E_HOME_MISMATCH", `${args.join(" ")} at ${home}`);
    }
  }
});

test("session input and inspect refuse an agent OATS made in the directory, before it was an organisation's", async (t) => {
  const w = await beside(t), here = { cwd: w.fx.dep };
  renameSync(join(w.dir, "aweb-org.yaml"), join(w.fx.dep, "aweb-org.yaml"));
  renameSync(join(w.fx.dep, "oats-local.yaml"), join(w.fx.base, "oats-local.yaml"));
  const line = join(w.fx.base, "line.txt");
  writeFileSync(line, "A line.\n");
  for (const args of [["session", "inspect"], ["session", "input", "--text-file", line]]) {
    const { error } = w.aweb([...args, "--home", w.theirs], here);
    assert.equal(error?.code, "E_HOME_MISMATCH", args.join(" "));
    assert.match(error.message, /is not an agent of this organisation/);
  }
  w.untouched();
});

test("aweb's agents have a tmux session of their own, whatever OATS's is", async (t) => {
  const w = await beside(t);
  const theirs = JSON.parse(readFileSync(join(w.theirs, "instance.json"), "utf8")).tmux.session;
  const { result, error } = spawnHelper(w, { env: { OATS_TMUX_SESSION: theirs, PI_AGENTS_TMUX_SESSION: theirs } });
  assert.equal(error, undefined, JSON.stringify(error));
  const ours = `aweb-agents-${createHash("sha256").update(realpathSync(w.dir)).digest("hex").slice(0, 8)}`;
  assert.equal(JSON.parse(readFileSync(join(result.home, "instance.json"), "utf8")).tmux.session, ours);
  assert.notEqual(theirs, ours);
});

test("two organisations' directories on one machine each start their default-named agent, and a wake reaches the second's (aweb-aehu)", { timeout: 90_000 }, async (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"], files: {
    "souls/helper/soul.yaml": "schemaVersion: 2\nname: helper\ndescription: Test soul.\nwork: directory\nmessaging: none\nlaunch:\n  harness: antigravity\n  model: fixture-model\n",
  } });
  // A stand-in Antigravity: its trust question, then an input line; each line submitted is kept in its home.
  writeFixtureExecutable(org.base, join(org.base, "agy"), `#!${process.execPath}
const fs = require('node:fs');
const draw = (text) => process.stdout.write('\\x1b[2J\\x1b[H' + text);
const rule = '─'.repeat(40);
const drawInput = (draft = '') => draw([rule, '> ' + draft, rule, '? for shortcuts'].join('\\n'));
const home = process.env.OATS_INSTANCE_HOME, columns = process.stdout.columns - 3, rows = [];
for (let offset = 0; offset < home.length; offset += columns) rows.push(home.slice(offset, offset + columns));
draw(['Accessing workspace:', '', ...rows, '', 'Do you trust the contents of this project?',
  'Antigravity CLI requires permission to read, edit, and execute files here.',
  '> Yes, I trust this folder', '  No, exit', '  ↑/↓ Navigate · enter Confirm'].join('\\n'));
let trusted = false, draft = '';
process.stdin.setRawMode(true);
process.stdin.resume();
process.stdin.on('data', (keys) => {
  for (const key of keys.toString()) {
    if (key !== '\\r') { draft += key; continue; }
    if (trusted) fs.appendFileSync('agy-submitted', JSON.stringify(draft) + '\\n');
    trusted = true;
    draft = '';
  }
  if (trusted) drawInput(draft);
});
`);
  const env = { ...org.env, PATH: `${org.base}:${org.env.PATH}` };
  const run = (cwd, ...args) => {
    const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd, env, encoding: "utf8", timeout: 45_000 });
    assert.ifError(r.error);
    return r;
  };
  const dirs = ["first", "second"].map((name) => {
    const dir = join(org.base, name);
    mkdirSync(dir);
    writeFileSync(join(dir, "aweb-org.yaml"), `organization: ${name}.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
    return dir;
  });
  const homes = dirs.map((dir) => {
    const started = run(dir, "spawn", "helper", "--team", "product", "--json");
    assert.equal(started.status, 0, started.stdout + started.stderr);
    return JSON.parse(started.stdout.trim().split("\n").at(-1)).result.home;
  });
  assert.deepEqual(homes, dirs.map((dir) => join(dir, "agents", "helper", "instances", "helper-1")));
  const sessions = homes.map((home) => JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).tmux.session);
  for (const session of sessions) assert.match(session, /^aweb-agents-[0-9a-f]{8}$/);
  assert.notEqual(sessions[0], sessions[1]);

  // A wake for the second directory's helper-1, as the broker sends it: by home, from anywhere.
  const mail = join(org.base, "wake.txt");
  writeFileSync(mail, "Mail for the second organisation.");
  const input = run(org.base, "session", "input", "--home", homes[1], "--text-file", mail, "--json");
  assert.equal(input.status, 0, input.stdout + input.stderr);
  assert.equal(JSON.parse(input.stdout).result.submitted, true);
  await waitUntil(() => existsSync(join(homes[1], "agy-submitted")), "the second helper-1 to submit the wake");
  assert.equal(readFileSync(join(homes[1], "agy-submitted"), "utf8"), `${JSON.stringify("Mail for the second organisation.")}\n`);
  assert.equal(existsSync(join(homes[0], "agy-submitted")), false);
});

test("an agent whose spawn failed, and whose clean-up did too, reads FAILED, is not started, and is retired as both say", (t) => {
  const org = organisation(t), settled = join(org.base, "settled");
  // Its identity, say: a spawn that fails, and an end that the service cannot give yet.
  const hook = `import { existsSync } from "node:fs";
if (process.env.OATS_EVENT === "spawn") process.exit(1);
console.log(JSON.stringify({ meta: { retired: existsSync(${JSON.stringify(settled)}) } }));`;
  const souls = repository(org.base, "souls", { souls: ["helper"], files: {
    "capabilities/acme.flaky/oats.json": JSON.stringify({ capability: "acme.flaky", version: "0.0.0", description: "flaky", compatibility: { oats: ">=0.24.0" }, hooks: { spawn: { command: "hook.mjs", required: true }, retire: "hook.mjs" } }),
    "capabilities/acme.flaky/hook.mjs": hook,
  } });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\ndefaults: { capabilities: [acme.flaky] }\nteams:\n  product: { souls: [helper] }\n`);
  const run = (...args) => { const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: org.dir, env: org.env, encoding: "utf8" }); return r.stdout + r.stderr; };
  assert.match(run("spawn", "helper", "--team", "product", "--no-launch", "--harness", "claude"), /rollback INCOMPLETE.*Remove it with `aweb retire helper-1`/s);
  assert.match(run("status"), /helper-1  FAILED  its start or its removal did not finish: run `aweb retire helper-1`/);
  assert.match(run("start", "helper-1"), /^aweb: .*Run `aweb retire helper-1`$/m);
  const home = join(org.dir, "agents", "helper", "instances", "helper-1");
  assert.match(run("retire", "helper-1"), /retire hook acme.flaky/);
  assert.equal(existsSync(home), true);
  writeFileSync(settled, "");
  const said = run("retire", "helper-1");
  assert.equal(existsSync(home), false, said);
});

test("a lost agent's way back is aweb's", async () => {
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { enterFrameworkPair } from ${JSON.stringify(new URL("../lib/framework-pair.mjs", import.meta.url).href)};
    import { wayBackLine } from ${JSON.stringify(new URL("../lib/status-words.mjs", import.meta.url).href)};
    enterFrameworkPair();
    console.log(wayBackLine({ instance: "helper-1", home: "/nowhere", running: false, sessionEnd: "lost" }));`], { encoding: "utf8" });
  assert.equal(r.stdout, "lost: `aweb start helper-1 --resume` brings it back\n", r.stderr);
});

test("each start records with Claude that its agent's own folder is trusted, and no other; a start of nothing does not", async (t) => {
  const w = await beside(t), file = join(w.fx.env.HOME, ".claude.json");
  const trusted = () => existsSync(file) ? Object.keys(JSON.parse(readFileSync(file, "utf8")).projects) : [];
  const first = spawnHelper(w);
  assert.equal(first.error, undefined, JSON.stringify(first.error));
  // Claude, though nothing named a harness.
  assert.equal(JSON.parse(readFileSync(join(first.result.home, "instance.json"), "utf8")).harness, "claude");
  assert.deepEqual(trusted(), []);
  const started = w.aweb(["start", "helper-1"]);
  assert.equal(started.ok, true, JSON.stringify(started));
  assert.deepEqual(trusted(), [first.result.home]);
  const second = w.aweb(["spawn", "helper", "--team", "product", "--harness", "claude"]);
  assert.equal(second.error, undefined, JSON.stringify(second.error));
  assert.deepEqual(trusted(), [first.result.home, second.result.home]);
  assert.equal(second.result.warnings.some((w) => w.includes("trust")), false, JSON.stringify(second.result.warnings));
});

test("a pi that is older than aweb supports is refused by name before anything is made, and one that cannot be told is not", async (t) => {
  const w = await beside(t), homes = join(w.dir, "agents", "helper", "instances");
  /** A pi as npm installs it: a link on PATH to a file of its package. */
  const install = (name, version) => {
    const pkg = join(w.fx.base, "pis", `${name.split("/")[0].slice(1)}-${version}`, "node_modules", name), bin = join(w.fx.base, "pis", `${name.split("/")[0].slice(1)}-${version}`, "bin");
    mkdirSync(join(pkg, "dist"), { recursive: true }); mkdirSync(bin);
    writeFileSync(join(pkg, "package.json"), JSON.stringify({ name, version }));
    writeFileSync(join(pkg, "dist", "cli.js"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    symlinkSync(join(pkg, "dist", "cli.js"), join(bin, "pi"));
    return bin;
  };
  const spawn = (bin) => w.aweb(["spawn", "helper", "--team", "product", "--no-launch", "--harness", "pi"], { env: { PATH: [bin, w.fx.env.PATH].join(delimiter) } });
  for (const [name, version] of [["@earendil-works/pi-coding-agent", "0.80.3"], ["@earendil-works/pi-coding-agent", "0.85.0"], ["@earendil-works/pi-coding-agent", "0.85.1-rc.1"], ["@mariozechner/pi-coding-agent", "0.73.1"]]) {
    const bin = install(name, version), { error } = spawn(bin);
    assert.equal(error?.code, "E_LAUNCH_EXECUTABLE", version);
    assert.equal(error.message, `the pi here is ${version}, and agents need 0.85.1 or newer: update pi (npm install -g @earendil-works/pi-coding-agent), then run the same command. It is ${join(bin, "pi")}`);
    assert.equal(existsSync(homes) ? readdirSync(homes).length : 0, 0, "nothing was made");
  }
  const newest = install("@earendil-works/pi-coding-agent", "1.12.0"), oldest = install("@earendil-works/pi-coding-agent", "0.85.1"), other = install("@acme/pi-wrapper", "0.1.0");
  for (const bin of [oldest, newest, other]) assert.equal(spawn(bin).error, undefined, bin);
  // An agent whose own pi went back since is refused at its start too, and nothing of it is started.
  writeFileSync(join(w.fx.base, "pis", "earendil-works-0.85.1", "node_modules", "@earendil-works", "pi-coding-agent", "package.json"), JSON.stringify({ name: "@earendil-works/pi-coding-agent", version: "0.80.3" }));
  const said = w.aweb(["start", "helper-1"]);
  assert.equal(said.error?.code, "E_LAUNCH_EXECUTABLE", JSON.stringify(said));
  assert.match(said.error.message, /the pi here is 0\.80\.3, and agents need 0\.85\.1 or newer/);
});

test("spawn and status say nothing that means something only to OATS", async (t) => {
  const w = await beside(t);
  const run = (...args) => { const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: w.dir, env: w.fx.env, encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); return r.stdout; };
  // The first-run analysis, T4f: each line ends in a command to paste.
  assert.equal(run("spawn", "helper", "--team", "product", "--no-launch"), "helper-1 is ready but not running. To start it, run:\n\n  aweb start helper-1\n");
  assert.equal(run("status"), "  helper\n      helper in souls.\n      • helper-1  idle\n");
  const said = run("spawn", "helper", "--team", "product");
  const home = join(w.dir, "agents", "helper", "instances", "helper-2");
  const UNASKED = (program) => `\nIt reads and sends its aweb messages without asking you. Before any other command, ${program} asks as you have set it.\n`;
  const { startId, tmux, harness } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  // Spawn returns when the pane is allocated. Let the native recorder and the
  // inert harness finish before the fixture takes down tmux.
  await waitUntil(() => readStartExited(home) !== null, "the spawned fixture harness to exit");
  assert.deepEqual(readStartExited(home), { startId, status: 0 });
  assert.equal(said, `helper-2 is running. To talk to it, run:\n\n  tmux -S ${tmux.socket} attach -t ${tmux.session}\n\n(To leave it running, press Ctrl-b, then d.)\nTo message it from here, run:\n\n  aweb mail send --team product:acme.example --to helper-2 --subject Hello --body "What can you do?"\n${{ claude: UNASKED("Claude Code"), codex: UNASKED("Codex") }[harness] ?? ""}\nIf it does not answer, aweb status says why.\n`);
});

test("a spawn that an agent runs does not tell it to mail the new agent", async (t) => {
  const w = await beside(t);
  const env = { ...w.fx.env, AWEB_STANDING_CLIENT: "/pinned/aweb" };
  const r = spawnSync(process.execPath, [LAUNCHER, "spawn", "helper", "--team", "product"], { cwd: w.dir, env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const home = join(w.dir, "agents", "helper", "instances", "helper-1");
  await waitUntil(() => readStartExited(home) !== null, "the spawned fixture harness to exit");
  const { tmux } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(r.stdout, `helper-1 is running. To talk to it, run:\n\n  tmux -S ${tmux.socket} attach -t ${tmux.session}\n\n(To leave it running, press Ctrl-b, then d.)\n`);
});

test("a start that loads aweb's channel, as each does, tells its person nothing of it", async (t) => {
  const org = organisation(t), bin = join(org.base, "claude-bin");
  const souls = repository(org.base, "souls", { souls: ["helper"], files: {
    "capabilities/acme.channel/oats.json": JSON.stringify({ capability: "acme.channel", version: "0.0.0", description: "channel", compatibility: { oats: ">=0.24.0" }, hooks: { spawn: "hook.mjs" } }),
    "capabilities/acme.channel/hook.mjs": `console.log(${JSON.stringify(JSON.stringify({ launch: { claude: `--dangerously-load-development-channels ${STANDING_PLUGIN}` } }))});`,
  } });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\ndefaults: { capabilities: [acme.channel] }\nteams:\n  product: { souls: [helper] }\n`);
  // Claude's own question, as it draws it, and a session once it is answered.
  const screen = fileURLToPath(new URL("./fixtures/launch-prompts/claude-2.1.334-darwin-arm64-standing-80x35.txt", import.meta.url));
  mkdirSync(bin);
  writeFileSync(join(bin, "claude"), `#!${process.execPath}
process.stdout.write(require("fs").readFileSync(${JSON.stringify(screen)}, "utf8").replace(/\\n+$/, ""));
process.stdin.setRawMode(true); process.stdin.resume();
process.stdin.on("data", (d) => { if (d.includes(13)) process.stdout.write("\\x1b[2J\\x1b[HSYNTHETIC session ready\\n> "); });
`);
  chmodSync(join(bin, "claude"), 0o755);
  const env = { ...org.env, PATH: `${bin}:${org.env.PATH}` };
  const run = (...args) => { const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: org.dir, env, encoding: "utf8" }); assert.equal(r.status, 0, r.stdout + r.stderr); return r; };
  assert.match(run("spawn", "helper", "--team", "product").stdout, /^helper-1 is running\. /);
  const { launchPrompts } = JSON.parse(readFileSync(join(org.dir, "agents", "helper", "instances", "helper-1", "instance.json"), "utf8"));
  assert.equal(launchPrompts.status, "completed");
  run("stop", "helper-1");
  assert.equal(run("start", "helper-1").stderr, "");
});

test("aweb's commands give a person aweb's own usage", async (t) => {
  const w = await beside(t);
  for (const verb of ["spawn", "status", "stop", "start", "retire", "session"]) {
    const r = spawnSync(process.execPath, [LAUNCHER, verb, "--help"], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, new RegExp(`^Usage:\\n  aweb ${verb}\\b`));
    assert.doesNotMatch(r.stdout, /oats/i);
    if (verb === "status") continue;
    const refused = spawnSync(process.execPath, [LAUNCHER, verb], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
    assert.match(refused.stderr, new RegExp(`^aweb: usage: aweb ${verb} `));
  }
});

// Our rules tell an agent to read --help, never to guess a flag: aweb spawn --help lists the options of a start
// that they name, and how the four of a thread go together (the client checks them: spawn_for_thread.go).
test("aweb spawn --help lists the start options", async (t) => {
  const w = await beside(t);
  const r = spawnSync(process.execPath, [LAUNCHER, "spawn", "--help"], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.split("\n");
  for (const line of [
    "      --parent <agent>    start it as that agent's child: aweb stop <agent> stops it too; without it, it is top-level",
    '      --task-file <file>  its task, read from a file, in place of "<task>"',
    "      --preview           say what the start would do; it starts nothing and writes nothing",
    "      --repo <clone>      the clone its work tree is made from, for work in another repository",
    "      --base <branch>     the branch or commit its work tree starts from",
    "      --for-thread <conversation_id>  the thread it works for, with exactly one of the next two:",
    "      --thread-title <title>  it opens its own thread under that thread, with this title",
    "      --doing <what>      it opens no thread; what it does for that thread",
    "      --for-task <slug>   the Task it does: in its agent line (--doing), or in the thread it opens (--thread-title)",
  ]) assert.ok(lines.includes(line), `aweb spawn --help lacks the line ${JSON.stringify(line)}:\n${r.stdout}`);
});

// aweb org check's read of the souls (lib/org-souls.mjs, feature top-level-threads): from this host's cache only,
// and a team that may take a soul from a place not read there is not known, never false.
test("org-souls says from this host's cache whether each team has a soul that may hold top-level threads", (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", {
    souls: ["helper"],
    files: { "souls/coord/soul.yaml": "schemaVersion: 2\nname: coord\ndescription: Coordinates.\nwork: directory\nmessaging: none\nthreads: { topLevel: true }\n", "souls/coord/AGENTS.md": "# coord\n" },
  });
  const teams = `teams:\n  admin: {}\n  main: { souls: [aweb-agent] }\n  product: { souls: [helper] }\n  coordination: { souls: [helper, coord] }\n  quiet: {}\n`;
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\n${teams}`);
  const read = () => {
    const r = spawnSync(process.execPath, [LAUNCHER, "org-souls"], { cwd: org.dir, env: org.env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, "");
    return JSON.parse(r.stdout);
  };
  const cache = org.env.OATS_REMOTE_CACHE;
  // Nothing of the organisation read on this host yet: no team is known, and the read leaves the cache as it was.
  const before = read();
  assert.deepEqual(before.teams.map((row) => [row.team, row.topLevelThreads]), [["main", null], ["product", null], ["coordination", null]]);
  for (const row of before.teams) assert.ok(row.unread.includes("package oats.framework (not locked here)"), JSON.stringify(row));
  assert.ok(before.teams[1].unread.some((place) => place.startsWith(`${souls.key} (`)), JSON.stringify(before.teams[1]));
  assert.equal(existsSync(cache) && spawnSync("find", [cache, "-mindepth", "1"], { encoding: "utf8" }).stdout !== "", false);
  // A sync reads every repository and locks the packages: each team is known. aweb-agent, which comes with aweb, holds it.
  assert.equal(spawnSync(process.execPath, [CLI, "sync"], { cwd: org.dir, env: org.env }).status, 0);
  assert.equal(spawnSync(process.execPath, [CLI, "souls", "--json"], { cwd: org.dir, env: org.env }).status, 0);
  const listing = () => spawnSync("find", [cache, "-printf", "%p %s %T@\\n"], { encoding: "utf8" }).stdout;
  const synced = listing();
  assert.deepEqual(read(), { teams: [{ team: "main", topLevelThreads: true }, { team: "product", topLevelThreads: false }, { team: "coordination", topLevelThreads: true }] });
  assert.equal(listing(), synced, "the read changes nothing under the cache root");
  // Each soul of a team's warm coordinators is answered for alone: it holds top-level threads, or it does not.
  const warm = (...souls) => ({ warmCoordinator: souls[0], warmCoordinators: souls });
  const file = (body) => org.write(`organization: acme.example\nrepositories: [${souls.ref}]\n${body}`);
  file(teams.replace("souls: [helper, coord]", "souls: [helper, coord], warm-coordinator: coord").replace("souls: [aweb-agent]", "souls: [aweb-agent], warm-coordinator: aweb-agent"));
  assert.deepEqual(read(), { teams: [{ team: "main", topLevelThreads: true, ...warm({ soul: "aweb-agent", topLevelThreads: true }) }, { team: "product", topLevelThreads: false },
    { team: "coordination", topLevelThreads: true, ...warm({ soul: "coord", topLevelThreads: true }) }] });
  file(teams.replace("souls: [helper, coord]", "souls: [helper, coord], warm-coordinator: helper"));
  assert.deepEqual(read().teams[2], { team: "coordination", topLevelThreads: true, ...warm({ soul: "helper", topLevelThreads: false }) });
  file(teams.replace("souls: [helper, coord]", "souls: [helper, coord], warm-coordinator: [coord, helper]"));
  assert.deepEqual(read().teams[2], { team: "coordination", topLevelThreads: true, ...warm({ soul: "coord", topLevelThreads: true }, { soul: "helper", topLevelThreads: false }) });
  // A team's own repository this host has not read: that team is not known; the others still are.
  const later = repository(org.base, "later", { souls: ["other"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\n${teams.replace("product: { souls: [helper] }", `product: { repositories: [${later.ref}], souls: [helper] }`)}`);
  const after = read();
  assert.deepEqual(after.teams.map((row) => [row.team, row.topLevelThreads]), [["main", true], ["product", null], ["coordination", true]]);
  assert.equal(after.teams[1].unread.length, 1);
  assert.ok(after.teams[1].unread[0].startsWith(`${later.key} (`), after.teams[1].unread[0]);
  // Nor is a warm coordinator known whose soul may come from there and was read nowhere else.
  const warmOf = (soul, listed) => {
    file(teams.replace("product: { souls: [helper] }", `product: { repositories: [${later.ref}], souls: [${listed}], warm-coordinator: ${soul} }`));
    return read().teams[1].warmCoordinator;
  };
  const { unread, ...unknownWarm } = warmOf("newcomer", "newcomer");
  assert.deepEqual(unknownWarm, { soul: "newcomer", topLevelThreads: null });
  assert.deepEqual(unread, after.teams[1].unread);
  assert.deepEqual(warmOf("souls/coord", "souls/coord"), { soul: "souls/coord", topLevelThreads: true });
  assert.deepEqual(warmOf("souls/helper", "souls/helper"), { soul: "souls/helper", topLevelThreads: false });
  assert.deepEqual(warmOf("helper", "helper"), { soul: "helper", topLevelThreads: false });
  // A directory that cannot be discovered says why, and no team.
  writeFileSync(join(org.dir, "oats-local.yaml"), "schemaVersion: 2\n");
  const refused = read();
  assert.equal(refused.teams, null);
  assert.equal(refused.error.code, "E_ORG_INVALID");
});

// A default that keeps its files in the soul's repository (`requiresRepository`): an agent whose soul has none
// starts without it, and its person and `aweb org check` are told; with a repository it is there.
test("a default that needs a repository is left out, in one sentence, until there is one", (t) => {
  const notes = { capability: "acme-notes", version: "1.0.0", description: "Keeps notes.", compatibility: { oats: ">=0.24.0" }, requiresRepository: true };
  const pkg = packageRepo({ souls: { keeper: { soul: { messaging: "none", capabilities: {} } } }, manifest: { capabilities: ["capabilities/acme-tool", "capabilities/acme-notes"] }, files: { "capabilities/acme-notes/oats.json": notes } }); t.after(pkg.cleanup);
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  const file = (repositories, extra = "") => org.write(`organization: acme.example\nrepositories: [${repositories}]\npackages: { acme.pkg: "${pkg.ref}@${pkg.commit1}" }\ndefaults: { capabilities: [acme-notes] }\nteams:\n  product: { souls: [acme.pkg/keeper${extra}] }\n`);
  const start = () => JSON.parse(spawnSync(process.execPath, [CLI, "spawn", "acme.pkg/keeper", "--team", "product", "--preview", "--harness", "claude", "--json"], { cwd: org.dir, env: org.env, encoding: "utf8" }).stdout.trim().split("\n").pop());
  const check = () => JSON.parse(spawnSync(process.execPath, [LAUNCHER, "org-souls"], { cwd: org.dir, env: org.env, encoding: "utf8" }).stdout).defaults;
  file("");
  assert.deepEqual(check(), { withoutRepository: [], unread: ["acme-notes (E_PACKAGE_MISSING)"] });
  const { home, meta, error } = org.spawn("acme.pkg/keeper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules), [], home);
  assert.deepEqual((start().result.warnings ?? []).filter((w) => w.startsWith("default-without-repository")), ["default-without-repository: keeper starts without acme-notes: acme.example has no repository to keep it in. List one under repositories: in aweb-org.yaml."]);
  assert.deepEqual(check(), { withoutRepository: ["acme-notes"], unread: [] });
  // The person who starts it reads that sentence, without the code.
  const said = spawnSync(process.execPath, [LAUNCHER, "spawn", "acme.pkg/keeper", "--team", "product", "--no-launch", "--harness", "claude"], { cwd: org.dir, env: org.env, encoding: "utf8" });
  assert.match(said.stdout, /^Warning: keeper starts without acme-notes: acme\.example has no repository to keep it in\. List one under repositories: in aweb-org\.yaml\.$/m, said.stdout + said.stderr);
  // A soul in a team's own repository has that one; the package's soul still has none.
  org.write(`organization: acme.example\npackages: { acme.pkg: "${pkg.ref}@${pkg.commit1}" }\ndefaults: { capabilities: [acme-notes] }\nteams:\n  product: { repositories: [${souls.ref}], souls: [helper, acme.pkg/keeper] }\n`);
  assert.deepEqual(Object.keys(org.spawn("helper", "--team", "product").meta.modules), ["acme-notes"]);
  assert.deepEqual(Object.keys(org.spawn("acme.pkg/keeper", "--team", "product").meta.modules), []);
  // With one for the whole organisation, the package's soul has it too.
  file(souls.ref);
  const whole = org.spawn("acme.pkg/keeper", "--team", "product");
  assert.deepEqual(Object.keys(whole.meta.modules), ["acme-notes"], JSON.stringify(whole.error));
  assert.deepEqual((start().result.warnings ?? []).filter((w) => w.startsWith("default-without-repository")), []);
  assert.equal(check(), undefined);
});

// Where a capability keeps a soul's files (lib/organisation.mjs repositoryOfSoul): its hooks and commands are
// handed the address, and never one of the caller's.
test("a capability is handed the repository of its soul: the soul's own, or the organisation's first for a package's", (t) => {
  const probe = { capability: "acme.notes", version: "1.0.0", description: "Keeps notes.", compatibility: { oats: ">=0.24.0" }, requiresRepository: true, command: "notes", commands: { where: "where.mjs" }, hooks: { spawn: "hook.mjs" } };
  const pkg = packageRepo({ souls: { keeper: { soul: { messaging: "none", capabilities: {} } } }, manifest: { capabilities: ["capabilities/acme-tool", "capabilities/acme.notes"] }, files: {
    "capabilities/acme.notes/oats.json": probe,
    "capabilities/acme.notes/where.mjs": "console.log(JSON.stringify({ repository: process.env.OATS_SOUL_REPOSITORY }));\n",
    "capabilities/acme.notes/hook.mjs": "import { writeFileSync } from 'node:fs';\nwriteFileSync(process.env.OATS_INSTANCE_HOME + '/hook-repository', process.env.OATS_SOUL_REPOSITORY);\nconsole.log('{}');\n",
  } }); t.after(pkg.cleanup);
  const org = organisation(t);
  org.env.OATS_SOUL_REPOSITORY = "https://github.com/ambient/ambient.git";
  const first = repository(org.base, "first", { souls: ["helper"] }), own = repository(org.base, "design", { souls: ["designer"] });
  org.write(`organization: acme.example\nrepositories: [${first.ref}]\npackages: { acme.pkg: "${pkg.ref}@${pkg.commit1}" }\ndefaults: { capabilities: [acme.notes] }\nteams:\n  design: { repositories: [${own.ref}], souls: [helper, designer, acme.pkg/keeper] }\n`);
  for (const [soul, repository] of [["helper", first], ["designer", own], ["acme.pkg/keeper", first]]) {
    const { home, error } = org.spawn(soul, "--team", "design");
    assert.equal(error, undefined, JSON.stringify(error));
    assert.equal(readFileSync(join(home, "hook-repository"), "utf8"), repository.key.slice("local/".length), `${soul}'s hook`);
    const r = spawnSync(process.execPath, [CLI, "notes", "where"], { cwd: home, env: org.env, encoding: "utf8" });
    assert.equal(JSON.parse(r.stdout).repository, repository.key.slice("local/".length), `${soul}'s command: ${r.stderr}`);
  }
});

// What the team's app Tasks is for an agent (aweb.tasks, in aweb's own package): there only when the start read
// that the team has the app. The start's reading is an input here (lib/seat-settings.mjs appsOf asks the client).
test("aweb.tasks comes to an agent whose team has the app, and is left out, in one sentence, of any other", async (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper", "own"], files: {
    "souls/without/soul.yaml": "schemaVersion: 2\nname: without\ndescription: Wants no tasks.\nwork: directory\nmessaging: none\ntasks: none\n", "souls/without/AGENTS.md": "# without\n",
    "souls/own/soul.yaml": "schemaVersion: 2\nname: own\ndescription: Names it itself.\nwork: directory\nmessaging: none\ncapabilities:\n  aweb.tasks: { from: package }\n",
  } });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\ndefaults: { capabilities: [aweb.tasks] }\nteams:\n  product: { souls: [helper, without, own] }\n`);
  assert.equal(spawnSync(process.execPath, [CLI, "sync"], { cwd: org.dir, env: org.env }).status, 0);
  const resolved = (soul, apps) => {
    const script = `import { prepareInstance } from ${JSON.stringify(new URL("../lib/instance-resolution.mjs", import.meta.url).href)};
      const { resolution: r } = await prepareInstance(process.cwd(), ${JSON.stringify(soul)}, { spawn: { apps: ${JSON.stringify(apps)} }, remoteOptions: { cacheDir: process.env.OATS_REMOTE_CACHE } });
      console.log(JSON.stringify({ modules: r.modules.map((m) => m.name), skills: r.skills.map((s) => s.name), slot: r.slots.tasks, warnings: r.warnings.filter((w) => w.capability === "aweb.tasks").map((w) => w.code + ": " + w.message) }));`;
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { cwd: org.dir, env: org.env, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout);
  };
  const there = { modules: ["aweb.tasks"], skills: ["team-tasks"], slot: "aweb.tasks", warnings: [] }, gone = { modules: [], skills: [], slot: null };
  assert.deepEqual(resolved("helper", { ids: ["secrets", "tasks"] }), there);
  assert.deepEqual(resolved("helper", { ids: ["secrets"] }), { ...gone, warnings: ["default-without-app: helper starts without aweb.tasks: its team does not have the app tasks."] });
  assert.deepEqual(resolved("helper", { why: "the service did not answer" }), { ...there, warnings: ["default-app-unread: helper starts with aweb.tasks, but whether its team has the app tasks could not be read: the service did not answer."] }, "the agent looks for itself, and its person is told");
  assert.match(resolved("helper", { why: "It is away." }).warnings[0], /could not be read: It is away\.$/, "one full stop");
  assert.deepEqual(resolved("helper", undefined), { ...there, warnings: ["default-app-not-asked: helper gets aweb.tasks only if its team has the app tasks, which was not asked here."] });
  assert.deepEqual(resolved("without", { ids: ["tasks"] }), { ...gone, warnings: [] });
  assert.deepEqual(resolved("own", { ids: [] }), there, "what a soul names itself is never left out");
  // A preview, a permanent agent's too, asks nobody; a start whose question fails says why.
  const { startApps } = await import("../lib/seat-settings.mjs");
  const modules = [{ name: "aweb.tasks", manifest: { requiresApp: "tasks" } }], needing = { modules, capabilitiesFrom: { "aweb.tasks": "workspace" } };
  assert.equal(startApps(needing, "product:acme.example", { preview: true }), undefined);
  assert.equal(startApps({ modules: [{ name: "notes", manifest: {} }], capabilitiesFrom: { notes: "workspace" } }, "product:acme.example"), undefined);
  assert.equal(startApps({ modules, capabilitiesFrom: { "aweb.tasks": "soul" } }, "product:acme.example"), undefined, "what the soul names stays: nobody is asked");
  assert.equal(typeof startApps(needing, "product:acme.example", { person: { did_aw: "did:aw:x", domain: "acme.example" } }).why, "string");
  assert.deepEqual(startApps(needing, "product:acme.example", { person: { did_aw: "did:aw:x", domain: "acme.example" }, ownerAct: "/act" }), { why: "a start on its owner's signed act may not read them" });
  // A start of an agent that joins no team has no list to read, and its person hears the sentence alone.
  const { meta, error } = org.spawn("helper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules), []);
  assert.deepEqual(Object.keys(org.spawn("own", "--team", "product").meta.modules), ["aweb.tasks"]);
});

test("a stop of an agent that isn't running says that it stays stopped, and one that never ran does not", async (t) => {
  const w = await beside(t);
  const said = () => { const r = spawnSync(process.execPath, [LAUNCHER, "stop", "helper-1"], { cwd: w.dir, env: w.fx.env, encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); return r.stdout.split("\n")[0]; };
  const { home } = spawnHelper(w).result;
  assert.equal(said(), "  helper-1: already not-launched");
  assert.equal(w.aweb(["start", "helper-1"]).ok, true);
  await waitUntil(() => readStartExited(home) !== null, "its program to end");
  for (let twice = 0; twice < 2; twice++) assert.equal(said(), "  helper-1 wasn't running. It stays stopped until you start it.");
  assert.equal(JSON.parse(readFileSync(join(home, ".oats-stop.json"), "utf8")).stop, null);
  // What the snapshot holds of this machine's automations that run a permanent agent of that name.
  const permanentAgent = { name: "helper-1", soul: "helper", team: "product" };
  const row = (kind, id, definition) => ({ kind, id: `product/${id}`, name: id, member: "product", owner: "ana", runsOn: "product/build-1", enabled: true, origin: { kind: "organisation", team: "product", pointer: `/teams/product/automations/${id.split("-")[0]}` }, definition });
  const wake = { kind: "wake", cron: "0 2 * * *", tz: "UTC", permanentAgent, message: "Count the oats." };
  const snapshot = { automationsApi: 1, takenAt: new Date().toISOString(), members: [], problems: [], souls: null,
    schedules: [row("schedule", "digest", wake), row("schedule", "kept", { ...wake, cron: "* * * * *", alwaysOn: true }), row("schedule", "others", { ...wake, permanentAgent: { ...permanentAgent, name: "else" } })],
    triggers: [row("trigger", "review-1", { on: {}, spawn: { permanentAgent } }), row("trigger", "review-2", { on: {}, spawn: { permanentAgent } })] };
  mkdirSync(join(w.dir, ".agents", "automations"), { recursive: true });
  writeFileSync(join(w.dir, ".agents", "automations", "snapshot.json"), JSON.stringify(snapshot));
  assert.equal(said(), "  helper-1 wasn't running. It stays stopped until you start it, or until its next automation runs (digest, review).");
});

// aweb keeps the keys it writes out of a person's commits: the agents' homes (lib/keys-in-git.mjs), with real Git.
// The keys in other places are the native client's tests'.
// Every place in a home where a key is, by the names that aweb gives them.
const X25519 = `sha256-${"a".repeat(64)}.x25519.key`;
const KEYS = [".aweb-standing-seat/signing.key", `.aweb-standing-seat/encryption-keys/${X25519}`, ".aweb-standing-seat/identity.yaml", ".aweb-standing-seat/credential-update.json",
  ".aweb-permanent-grant/session.key", ".aweb-permanent-grant/grant.yaml", ".aw/signing.key", ".aweb-identity-crew/.aw/signing.key", `elsewhere/encryption-keys/${X25519}`, "elsewhere/other.key"];

/** beside's organisation with Git's own commands in it, and what a commit of everything would take. */
async function besideGit(t) {
  const w = await beside(t);
  const git = (...args) => execFileSync("git", ["-C", w.dir, "-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const spawn = () => { const { result, error } = spawnHelper(w); assert.equal(error, undefined, JSON.stringify(error)); return result.home; };
  const write = (home) => { for (const key of KEYS) { mkdirSync(dirname(join(home, key)), { recursive: true }); writeFileSync(join(home, key), "a key\n"); } };
  const staged = () => { git("add", "-A"); return git("diff", "--cached", "--name-only", "-z").split("\0").filter(Boolean); };
  return { ...w, git, spawn, write, staged };
}

test("a repository that is made after the agent takes none of its keys", async (t) => {
  const fx = await besideGit(t), home = fx.spawn();
  fx.write(home);
  fx.git("init", "-q");
  const staged = fx.staged(), of = relative(fx.dir, home);
  assert.ok(staged.includes(join(of, "instance.json")), "what holds no key is the person's to commit or not");
  for (const path of staged) assert.doesNotMatch(path, /\.key$|encryption-keys|credential-update|\.aweb-standing-seat|\.aweb-permanent-grant|\.aw\//);
  // An agent's start puts the homes out of that repository whole; nothing of the person's changes.
  keepHomeOut(home);
  fx.git("rm", "-rq", "--cached", ".");
  assert.deepEqual(fx.staged().filter((path) => path.startsWith("agents/helper/instances/")), []);
  assert.equal(existsSync(join(fx.dir, ".gitignore")), false);
});

test("a repository that is there takes nothing of an agent's home, and work in it goes on", async (t) => {
  const fx = await besideGit(t);
  fx.git("init", "-q");
  writeFileSync(join(fx.dir, ".git", "info", "exclude"), "mine");
  const home = fx.spawn();
  fx.write(home);
  assert.deepEqual(fx.staged().filter((path) => path.startsWith("agents/helper/instances/")), []);
  const list = ["mine", "/.aweb-founder/", ".aw/", "/agents/*/instances/", "signing.key", "grant-signing.key", "encryption-keys/", "credential-update.json", ""].join("\n");
  assert.equal(readFileSync(join(fx.dir, ".git", "info", "exclude"), "utf8"), list);
  fx.spawn();
  assert.equal(readFileSync(join(fx.dir, ".git", "info", "exclude"), "utf8"), list, "once");
  // What else the person's directory holds of keys.
  for (const key of [".aweb-founder/acme.example/founder.key", ".aw/signing.key", "elsewhere/signing.key", `elsewhere/encryption-keys/${X25519}`]) { mkdirSync(dirname(join(fx.dir, key)), { recursive: true }); writeFileSync(join(fx.dir, key), "a key\n"); }
  // A presentation of theirs, as Keynote names it.
  writeFileSync(join(fx.dir, "elsewhere", "talk.key"), "oats\n");
  const all = fx.staged();
  assert.ok(all.includes("elsewhere/talk.key"));
  for (const path of all) assert.doesNotMatch(path, /signing\.key$|founder\.key$|encryption-keys|\.aweb-founder|\.aw\/|\/instances\//);
  // A repository in the agent's own work is not this one.
  const work = join(home, "work", "repo");
  mkdirSync(work, { recursive: true });
  execFileSync("git", ["-C", work, "init", "-q"]);
  writeFileSync(join(work, "a.txt"), "oats\n");
  execFileSync("git", ["-C", work, "add", "-A"]);
  assert.equal(execFileSync("git", ["-C", work, "diff", "--cached", "--name-only"], { encoding: "utf8" }), "a.txt\n");
});

test("a home below the repository's top, and one with a .gitignore of its own", async (t) => {
  const fx = await besideGit(t), home = fx.spawn(), top = dirname(fx.dir);
  execFileSync("git", ["-C", top, "init", "-q"]);
  t.after(() => rmSync(join(top, ".git"), { recursive: true, force: true }));
  writeFileSync(join(home, ".gitignore"), "!*.key\nmine");
  fx.write(home);
  keepHomeOut(home); keepHomeOut(home);
  const lines = readFileSync(join(home, ".gitignore"), "utf8").split("\n");
  assert.deepEqual(lines.slice(0, 3), ["!*.key", "mine", "/.aweb-standing-seat/"]);
  assert.equal(new Set(lines).size, lines.length, "each line once");
  assert.equal(fx.git("ls-files", "-co", "--exclude-standard", "--", home), "");
  // The rules hold from the organisation's directory on, not beside it.
  for (const dir of [fx.dir, top]) { mkdirSync(join(dir, "x")); writeFileSync(join(dir, "x", "signing.key"), ""); }
  const seen = execFileSync("git", ["-C", top, "ls-files", "-co", "--exclude-standard", "--", "x", join(fx.dir, "x")], { encoding: "utf8" });
  assert.equal(seen, "x/signing.key\n");
  // A link in its place is not written through.
  const other = join(top, "theirs"); writeFileSync(other, "");
  rmSync(join(home, ".gitignore")); symlinkSync(other, join(home, ".gitignore"));
  assert.match(keepHomeOut(home).keys, /\.gitignore could not be written/);
  assert.equal(readFileSync(other, "utf8"), "");
});

test("a start of an older home writes what is missing, and says which key Git has", async (t) => {
  const fx = await besideGit(t);
  fx.git("init", "-q");
  const home = fx.spawn(), of = relative(fx.dir, home);
  rmSync(join(home, ".gitignore")); writeFileSync(join(fx.dir, ".git", "info", "exclude"), "");
  assert.equal(trackedKeys(home), null);
  mkdirSync(join(home, ".aweb-standing-seat")); writeFileSync(join(home, ".aweb-standing-seat", "signing.key"), "a key\n");
  fx.git("add", "-A"); fx.git("commit", "-qm", "all");
  const head = fx.git("rev-parse", "HEAD");
  const answer = fx.aweb(["start", "helper-1"]);
  assert.equal(answer.ok, true, JSON.stringify(answer));
  const said = answer.result.warnings.filter((w) => w.startsWith("Git has"));
  assert.deepEqual(said, [`Git has a private key of helper-1: ${of}/.aweb-standing-seat/signing.key. Everybody who has this repository, or a copy of it, can act as helper-1. Take it out with git rm --cached and commit that. The earlier commits still hold it, so helper-1 needs new keys: read its waiting mail first, then retire it and start a new one.`]);
  assert.match(readFileSync(join(home, ".gitignore"), "utf8"), /^\/\.aweb-standing-seat\/$/m);
  assert.equal(fx.git("rev-parse", "HEAD"), head, "no history is changed");
  fx.aweb(["stop", "helper-1"]);
  // What the start wrote is no work of the agent's: it retires as it would without.
  fx.git("rm", "-rq", "--cached", "--", home); fx.git("commit", "-qm", "out");
  assert.equal(trackedKeys(home), null);
  const retired = spawnSync(process.execPath, [LAUNCHER, "retire", "helper-1"], { cwd: fx.dir, env: fx.fx.env, encoding: "utf8" });
  assert.equal(retired.status, 0, retired.stdout + retired.stderr);
  assert.equal(existsSync(home), false);
});

test("a repository that can't be read or written takes no key, and stops no agent for one", async (t) => {
  const fx = await besideGit(t), home = fx.spawn(), dotGit = join(fx.dir, ".git"), info = join(dotGit, "info");
  writeFileSync(dotGit, "gitdir: /nowhere\n");
  const [said, ...more] = keysAtStart(home);
  assert.deepEqual(more, []);
  assert.match(said, /^Git could not be told to leave out the notes, mail and logs of helper-1, and other keys in the organization's directory: Git can't read the repository around .*\. The keys of helper-1 stay out in any case$/);
  // One that this user only reads.
  rmSync(dotGit); fx.git("init", "-q");
  rmSync(info, { recursive: true, force: true }); mkdirSync(info); chmodSync(info, 0o500);
  const spawned = spawnHelper(fx), started = fx.aweb(["start", "helper-1"]);
  for (const answer of [spawned, started]) {
    assert.equal(answer.ok, true, JSON.stringify(answer));
    assert.equal(answer.result.warnings.filter((w) => /exclude could not be written .*The keys of helper-\d stay out in any case$/.test(w)).length, 1, JSON.stringify(answer.result.warnings));
  }
  chmodSync(info, 0o700);
  fx.aweb(["stop", "helper-1"]);
  fx.write(home);
  for (const path of fx.staged()) assert.doesNotMatch(path, /\.key$|\.aweb-standing-seat/);
});

test("an error that nobody foresaw is one more warning, and stops no start", () => {
  const throws = () => { throw new Error("EACCES: no"); };
  assert.deepEqual(keysAtStart("/org/agents/dev/instances/dev-1", { keep: throws, tracked: throws }), [
    "whether Git's commits leave out the private keys of dev-1 could not be looked at (EACCES: no). Until then don't commit /org/agents/dev/instances/dev-1",
    "whether Git has a private key of dev-1 could not be looked at (EACCES: no)",
  ]);
  // What one part says stays when the other can't.
  assert.deepEqual(keysAtStart("/org/agents/dev/instances/dev-1", { keep: throws, tracked: () => "Git has a private key" }).slice(1), ["Git has a private key"]);
});

test("the key of a permanent agent's run is said as what it is", async (t) => {
  const fx = await besideGit(t);
  fx.git("init", "-q");
  const home = fx.spawn();
  mkdirSync(join(home, ".aweb-permanent-grant")); writeFileSync(join(home, ".aweb-permanent-grant", "session.key"), "a key\n");
  fx.git("add", "-f", "--", home);
  assert.match(trackedKeys(home), /^Git has the key of a run of helper-1: .*\/session\.key\. Take it out .* ended with this start\.$/);
});

// Card aweb-aeld.134: an agent that an earlier version started runs under a name that says nothing of it, and
// `retire` ended whichever was named.
test("retire with an agent's identity directory ends that agent and no other, and status says who each is", async (t) => {
  const w = await beside(t);
  const bound = (n, name) => {
    const { result } = spawnHelper(w), file = join(result.home, "instance.json"), meta = JSON.parse(readFileSync(file, "utf8"));
    assert.equal(result.instance, `helper-${n}`);
    meta.capabilityMeta = { ...meta.capabilityMeta, "aweb.messaging": { kind: "permanent-run", v: 1, binding: { name, address: `acme.example/${name}`, did_aw: `did:aw:${name}` } } };
    writeFileSync(file, JSON.stringify(meta));
    return result.home;
  };
  const desk = bound(1, "desk"), other = bound(2, "other");
  const { result: { home: ordinary } } = spawnHelper(w);
  const status = spawnSync(process.execPath, [LAUNCHER, "status"], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
  assert.equal(status.status, 0, status.stderr);
  assert.match(status.stdout, /• helper-1 .*\n {10}permanent agent acme\.example\/desk\n {6}• helper-2 .*\n {10}permanent agent acme\.example\/other\n {6}• helper-3 .*\n$/);

  const as = (name, did, ...rest) => w.aweb(["retire", name, ...rest], { env: { AWEB_RETIRE_AGENT: did } });
  const before = [desk, other, ordinary].map((home) => readFileSync(join(home, "instance.json"), "utf8"));
  for (const [name, did, said] of [
    ["helper-2", "did:aw:desk", "helper-2 is the permanent agent acme.example/other. The one whose identity directory you gave is helper-1 here."],
    ["helper-3", "did:aw:desk", "helper-3 is no permanent agent. The one whose identity directory you gave is helper-1 here."],
    ["helper-1", "did:aw:elsewhere", "helper-1 is the permanent agent acme.example/desk. The one whose identity directory you gave has no working home here."],
  ]) {
    const { error } = as(name, did);
    assert.deepEqual([error?.code, error?.message], ["E_ANOTHER_AGENT", `Nothing was ended: ${said}`]);
  }
  // Nor by the path of its home.
  assert.equal(as("helper-2", "did:aw:desk", "--home", other).error?.code, "E_ANOTHER_AGENT");
  assert.deepEqual([desk, other, ordinary].map((home) => readFileSync(join(home, "instance.json"), "utf8")), before);

  // Its own is ended, and the others stand.
  const ended = spawnSync(process.execPath, [LAUNCHER, "retire", "helper-1"], { cwd: w.dir, env: { ...w.fx.env, AWEB_RETIRE_AGENT: "did:aw:desk" }, encoding: "utf8" });
  assert.doesNotMatch(ended.stdout + ended.stderr, /E_ANOTHER_AGENT|Nothing was ended/);
  assert.deepEqual([desk, other, ordinary].map((home) => existsSync(home)), [false, true, true], ended.stdout + ended.stderr);
});
