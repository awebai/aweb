import "../scripts/test-file-tmpdir.mjs";
// An organisation's directory: its aweb-org.yaml is the whole definition a start reads (lib/organisation.mjs).
// Real git remotes and the real CLI; the directory holds nothing but the file.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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

const OATS_PACKAGE = fileURLToPath(new URL("../oats-package", import.meta.url));

test("organisation start selects delegated admission for an own-domain team", (t) => {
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
  const { error } = org.spawn("helper", "--team", "admin");
  assert.equal(error.code, "E_TEAM_ADMIN");
  assert.match(error.message, /aweb spawn helper --team product$/);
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
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\npackages: { acme.pkg: "${pkg.ref}@v1.0.0" }\ndefaults: { capabilities: [notes, acme-tool] }\nteams:\n  product: { souls: [helper, acme.pkg/keeper] }\n`);
  const { meta, error } = org.spawn("helper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules).sort(), ["acme-tool", "notes"]);
  assert.equal(JSON.parse(readFileSync(join(org.dir, "oats-lock.json"), "utf8")).packages["acme.pkg"].commit, pkg.commit1);
  assert.equal(org.spawn("acme.pkg/keeper", "--team", "product").error, undefined);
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
  org.write(`${text}packages: { oats.framework: v1.0.0 }\n`);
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
    assert.deepEqual(result.modules.map((m) => m.capability ?? m.id ?? m.name), ["aweb.messaging"]);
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

test("aweb starts opencode only with a named model and its provider's credential, confined to that provider, and types to it only while it shows that model", { timeout: 150_000 }, async (t) => {
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  product: { souls: [helper] }\n`);
  // This provider stand-in has no network or mail backend. It draws opencode 2.6.7's input box and
  // the row under it that names the model a message goes to, and as opencode does it starts on its
  // own default model and shows the configured one a moment later: a message is recorded with the
  // model shown when it was submitted. It takes a bracketed paste as one message, and a complete
  // reply is an outbox entry. While the file \`other\` exists it shows its default model.
  const started = join(org.base, "opencode-started.jsonl");
  const other = join(org.base, "opencode-other-model"), drawn = join(org.base, "opencode-drawn"), themed = join(org.base, "opencode-other-colour");
  const opencode = writeFixtureExecutable(org.base, join(org.base, "opencode"), `#!${process.execPath}
const fs = require('node:fs');
const { createHash } = require('node:crypto');
const argv = process.argv.slice(2);
const start = { pid: process.pid, cwd: process.cwd(), argv, config: process.env.OPENCODE_CONFIG_CONTENT ?? null,
  credentials: Object.fromEntries(Object.keys(process.env).filter(name => /^OPENCODE_.*_API_KEY$/.test(name)).sort().map(name => [name, createHash('sha256').update(process.env[name]).digest('hex')])) };
fs.appendFileSync(${JSON.stringify(started)}, JSON.stringify(start) + '\\n');
const publish = (path, text) => { fs.writeFileSync(path + '.tmp', text); fs.renameSync(path + '.tmp', path); };
const config = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT ?? '{}');
const [provider, ...rest] = String(config.model ?? '').split('/');
const named = config.provider?.[provider];
const configured = (named?.models?.[rest.join('/')]?.name ?? 'Fixture Model') + ' ' + (named?.name ?? 'Fixture Provider');
let draft = '', pasting = false, applied = false, sent = 0, last;
const shown = () => applied && !fs.existsSync(${JSON.stringify(other)}) ? configured : 'Big Pickle OpenCode';
const draw = () => {
  // The placeholder in opencode's own colour; what is typed, in the box's.
  const box = draft.includes('\\n') ? '[Pasted ~' + draft.split('\\n').length + ' lines]' : draft || (sent ? '' : (fs.existsSync(${JSON.stringify(themed)}) ? '\\x1b[38;5;244m' : '\\x1b[38;2;128;128;128m') + 'Ask anything… "Fix a TODO in the codebase"' + '\\x1b[38;2;255;255;255m');
  last = shown();
  process.stdout.write('\\x1b[2J\\x1b[H' + ['fixture opencode', '', '  ┃', '  ┃  ' + box, '  ┃', '  ┃  Build · ' + last, '  ╹▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀', '  shift+tab agents  ctrl+p commands'].join('\\r\\n'));
  publish(${JSON.stringify(drawn)}, last);
};
process.stdout.write('\\x1b[?2004h');
draw();
setTimeout(() => { applied = true; draw(); }, 700);
setInterval(() => { if (shown() !== last) draw(); }, 25);
process.stdin.setRawMode(true);
process.stdin.resume();
process.stdin.on('data', keys => {
  let text = keys.toString();
  while (text) {
    const mark = pasting ? '\\x1b[201~' : '\\x1b[200~', at = text.indexOf(mark);
    const piece = at < 0 ? text : text.slice(0, at);
    text = at < 0 ? '' : text.slice(at + mark.length);
    for (const key of piece) {
      if (pasting) draft += key === '\\r' ? '\\n' : key;
      else if (key !== '\\r') draft += key;
      else {
        const messages = fs.existsSync('messages.json') ? JSON.parse(fs.readFileSync('messages.json', 'utf8')) : [];
        messages.push({ model: shown(), text: draft });
        sent++;
        publish('messages.json', JSON.stringify(messages));
        if (draft.startsWith('Fixture mail is waiting.')) publish('outbox.json', JSON.stringify([{ replyTo: 'fixture-mail-1' }]));
        draft = '';
      }
    }
    if (at >= 0) pasting = !pasting;
  }
  draw();
});
`);
  const env = { ...org.env, PATH: `${org.base}:${org.env.PATH}` };
  function run(...args) {
    const r = spawnSync(process.execPath, [LAUNCHER, ...args, "--json"], { cwd: org.dir, env, encoding: "utf8", timeout: 45_000 });
    assert.ifError(r.error);
    return JSON.parse(r.stdout.trim().split("\n").at(-1));
  }
  function succeeded(...args) {
    const answer = run(...args);
    assert.equal(answer.ok, true, JSON.stringify(answer));
    return answer.result;
  }
  const spawnArgs = ["spawn", "helper", "--team", "product", "--harness", "opencode"];
  const instances = join(org.dir, "agents", "helper", "instances");
  const made = () => existsSync(instances) ? readdirSync(instances).filter((name) => !name.startsWith(".")) : [];
  const starts = () => existsSync(started) ? readFileSync(started, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [];
  async function waitFor(what, ready) {
    const deadline = Date.now() + 5_000;
    while (!ready()) {
      assert.ok(Date.now() < deadline, `${what} did not happen`);
      await delay(25);
    }
  }

  // No model: opencode would choose a provider itself. Refused before a home or a process exists.
  for (const extra of [[], ["--model", "fixture-model"]]) {
    const { error } = run(...spawnArgs, "--name", "unnamed", ...extra);
    assert.equal(error?.code, extra.length ? "E_MODEL_UNKNOWN" : "E_OPENCODE_MODEL_REQUIRED", JSON.stringify(error));
  }
  // A model, and no credential for its provider: refused the same way, in words that say what to do.
  const model = "anthropic/fixture-model";
  const { error: bare } = run(...spawnArgs, "--name", "bare", "--model", model);
  assert.equal(bare?.code, "E_OPENCODE_CREDENTIAL_MISSING", JSON.stringify(bare));
  assert.match(bare.message, /no API key for anthropic, the provider of the model anthropic\/fixture-model, so nothing was started/);
  assert.ok(bare.message.includes(` add this line to ${join(env.OATS_HOME_DIR, "config", "launch-configs.yaml")} `), bare.message);
  assert.match(bare.message, /OPENCODE_ANTHROPIC_API_KEY: \{ fromFile: /);
  const { error: unlaunched } = run(...spawnArgs, "--name", "bare", "--model", model, "--no-launch");
  assert.equal(unlaunched?.code, "E_OPENCODE_CREDENTIAL_MISSING");
  assert.deepEqual(made(), []);
  assert.deepEqual(starts(), [], "a refused opencode start ran nothing");
  t.diagnostic("with no model, and with a model and no credential, nothing was made and the fixture never ran");

  // The delivered token, named by the machine's launch configuration.
  const key = join(org.base, "opencode-token");
  writeFileSync(key, "fixture-provider-key\n", { mode: 0o600 });
  const machine = join(env.OATS_HOME_DIR, "config", "launch-configs.yaml");
  mkdirSync(join(machine, ".."), { recursive: true });
  writeFileSync(machine, JSON.stringify({ "launch-configs": {
    "fixture-opencode": { harness: "opencode", model, env: { OPENCODE_ANTHROPIC_API_KEY: { fromFile: key } }, default: true },
  } }));
  const pointer = "Read TASK.md in this directory first: it is your briefing and your task.";
  const config = (provider, id) => ({ model: `${provider}/${id}`, enabled_providers: [provider],
    provider: { [provider]: { name: provider, options: { apiKey: `{env:OPENCODE_${provider.toUpperCase()}_API_KEY}` }, models: { [id]: { name: id } } } } });
  const messages = (home) => existsSync(join(home, "messages.json")) ? JSON.parse(readFileSync(join(home, "messages.json"), "utf8")) : [];
  const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const home = succeeded(...spawnArgs, "--name", "worker", "--no-launch").home;
  assert.deepEqual(starts(), []);
  // The start returns once opencode showed the configured model and the task pointer was typed:
  // typed any earlier, it would have gone to the model opencode starts on.
  succeeded("start", "worker");
  const [first] = starts();
  assert.equal(first.cwd, realpathSync(home));
  assert.deepEqual(first.argv, ["--standalone"], "no prompt on the command line: opencode sends one before its configured model applies");
  assert.deepEqual(JSON.parse(first.config), config("anthropic", "fixture-model"));
  const digest = (text) => createHash("sha256").update(text).digest("hex");
  assert.deepEqual(first.credentials, { OPENCODE_ANTHROPIC_API_KEY: digest("fixture-provider-key") });
  // What the wake broker asks before it types: nothing is waiting on a person.
  const state = () => succeeded("session", "inspect", "--home", home).state;
  assert.notEqual(state(), "blocked");
  await waitFor("the task pointer", () => messages(home).length === 1);
  assert.deepEqual(messages(home), [{ model: "fixture-model anthropic", text: pointer }]);
  const recorded = readFileSync(join(home, "instance.json"), "utf8");
  assert.equal(recorded.includes("fixture-provider-key"), false, "the home records the reference, never the key");
  assert.equal(JSON.parse(recorded).harness, "opencode");

  // A wake: the broker's one call, a multi-line paste and one Enter, is one message.
  const mail = join(org.base, "mail.txt");
  const text = "Fixture mail is waiting.\nfrom: fixture\n\nAnswer it.";
  writeFileSync(mail, text);
  assert.equal(succeeded("session", "input", "--home", home, "--text-file", mail).submitted, true);
  await waitFor("the reply", () => existsSync(join(home, "outbox.json")));
  assert.deepEqual(messages(home).slice(1), [{ model: "fixture-model anthropic", text }]);
  assert.deepEqual(JSON.parse(readFileSync(join(home, "outbox.json"), "utf8")), [{ replyTo: "fixture-mail-1" }]);
  t.diagnostic("the fixture started confined to its model's provider with the delivered key, got its task on that model, took the mail as one message and wrote one reply");

  // opencode on another model (a person chose one in its interface, say): a wake is not typed.
  writeFileSync(other, "");
  await waitFor("the other model on screen", () => readFileSync(drawn, "utf8") === "Big Pickle OpenCode");
  // The broker's own question says so first: it sends nothing to a blocked session, keeps the
  // mail unread and offers it again (cli/go/aweb/internal/wake TestBundledBusyMailRecoversAtIdle),
  // and its status names a session waiting on a person.
  assert.equal(state(), "blocked");
  const { error: elsewhere } = run("session", "input", "--home", home, "--text-file", mail);
  assert.equal(elsewhere?.code, "E_SESSION_PROMPT_OPEN", JSON.stringify(elsewhere));
  assert.match(elsewhere.message, /opencode shows "Big Pickle OpenCode" under its input box, where this agent's model is "fixture-model anthropic", so nothing was sent/);
  assert.equal(messages(home).length, 2);
  rmSync(other);
  await waitFor("the configured model on screen", () => readFileSync(drawn, "utf8") === "fixture-model anthropic");
  assert.notEqual(state(), "blocked");
  assert.equal(succeeded("session", "input", "--home", home, "--text-file", mail).submitted, true);
  await waitFor("the second mail", () => messages(home).length === 3);

  // A person's draft in the input box: a wake would be joined to it and sent with it.
  const pane = JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).tmux, at = `=${pane.session}:=${pane.window}`;
  const tmux = (...args) => execFileSync("tmux", ["-u", "-S", pane.socket, ...args], { encoding: "utf8" });
  // (It begins as opencode's placeholder does: its colour, not its words, says it is a person's.)
  const draft = 'Ask anything… "half a thought"';
  tmux("send-keys", "-t", at, "-l", draft);
  await waitFor("the draft on screen", () => tmux("capture-pane", "-p", "-t", at).includes(draft));
  const { error: drafted } = run("session", "input", "--home", home, "--text-file", mail);
  assert.equal(drafted?.code, "E_SESSION_PROMPT_OPEN", JSON.stringify(drafted));
  assert.match(drafted.message, /opencode's input box shows its "Ask anything…" words in a colour that is not the one opencode 2\.6\.7 draws them in, so they cannot be told from words a person typed, so nothing was sent\..*if a person typed those words, send or clear them/);
  assert.equal(state(), "blocked");
  assert.equal(messages(home).length, 3);
  tmux("send-keys", "-t", at, "Enter");
  await waitFor("the draft sent by its author", () => messages(home).length === 4);

  // A model of another provider on a later start: the key this agent has is anthropic's, and is
  // given to no other provider. Nothing is stopped and nothing runs.
  succeeded("stop", "worker");
  const { error: crossed } = run("start", "worker", "--model", "openrouter/fixture-model");
  assert.equal(crossed?.code, "E_OPENCODE_CREDENTIAL_MISSING", JSON.stringify(crossed));
  assert.match(crossed.message, /no API key for openrouter.*It has anthropic's \(OPENCODE_ANTHROPIC_API_KEY\), which is given to no other provider/);
  assert.equal(starts().length, 1);
  // Another model of the same provider starts; and that other provider's own key lets its model start.
  succeeded("start", "worker", "--model", "anthropic/fixture-model-b", "--yolo");
  const second = starts()[1];
  assert.deepEqual(second.argv, ["--standalone", "--auto"]);
  assert.deepEqual(JSON.parse(second.config), config("anthropic", "fixture-model-b"));
  await waitFor("the second start's task pointer", () => messages(home).length === 5);
  assert.deepEqual(messages(home)[4], { model: "fixture-model-b anthropic", text: pointer });
  succeeded("stop", "worker");
  const routerKey = join(org.base, "openrouter-token");
  writeFileSync(routerKey, "fixture-router-key\n", { mode: 0o600 });
  writeFileSync(machine, JSON.stringify({ "launch-configs": {
    "fixture-opencode": { harness: "opencode", model, env: { OPENCODE_ANTHROPIC_API_KEY: { fromFile: key }, OPENCODE_OPENROUTER_API_KEY: { fromFile: routerKey } }, default: true },
  } }));
  succeeded("start", "worker", "--launch-config", "fixture-opencode", "--model", "openrouter/fixture-model");
  const third = starts()[2];
  assert.deepEqual(JSON.parse(third.config), config("openrouter", "fixture-model"));
  assert.deepEqual(third.credentials, { OPENCODE_ANTHROPIC_API_KEY: digest("fixture-provider-key"), OPENCODE_OPENROUTER_API_KEY: digest("fixture-router-key") });
  await waitFor("the third start's task pointer", () => messages(home).length === 6);
  assert.deepEqual(messages(home)[5], { model: "fixture-model openrouter", text: pointer });
  succeeded("stop", "worker");

  // An opencode that never shows the agent's model (the last start's): nothing is typed, it is
  // stopped, and the refusal says what it showed and what to do.
  writeFileSync(other, "");
  const { error: stuck } = run("start", "worker");
  assert.equal(stuck?.code, "E_SPAWN_INCOMPLETE", JSON.stringify(stuck));
  assert.match(stuck.message, /opencode showed "Big Pickle OpenCode" under its input box and never "fixture-model openrouter", this agent's model, so its task was not typed and opencode was stopped/);
  assert.match(stuck.message, /aweb start worker/);
  assert.equal(starts().length, 4);
  await waitFor("the stopped opencode", () => !alive(starts()[3].pid));
  assert.equal(messages(home).length, 6, "nothing was typed into it");
  rmSync(other);
  // An opencode that draws its placeholder in another colour (a theme, a terminal): an empty box
  // cannot be told from typed words, so nothing is typed, and the refusal says the likely cause.
  writeFileSync(themed, "");
  const { error: coloured } = run("start", "worker");
  assert.equal(coloured?.code, "E_SPAWN_INCOMPLETE", JSON.stringify(coloured));
  assert.match(coloured.message, /opencode started on this agent's model, but opencode's input box shows its "Ask anything…" words in a colour that is not the one opencode 2\.6\.7 draws them in.*its task was not typed and opencode was stopped\. The likely cause is an opencode theme, or a terminal setting.*aweb start worker/);
  assert.equal(starts().length, 5);
  await waitFor("the stopped themed opencode", () => !alive(starts()[4].pid));
  assert.equal(messages(home).length, 6, "nothing was typed into it");
  rmSync(themed);
  succeeded("start", "worker");
  await waitFor("the task pointer of the start after the refused one", () => messages(home).length === 7);
  succeeded("stop", "worker");

  // The key of the agent's provider gone from the machine: the next start is refused, and nothing
  // runs. The other provider's key, still there, does not stand in for it.
  writeFileSync(routerKey, "\n");
  const { error: emptied } = run("start", "worker");
  assert.equal(emptied?.code, "E_OPENCODE_CREDENTIAL_MISSING");
  assert.ok(emptied.message.includes(`The key file ${routerKey} is empty: put openrouter's API key in it`), emptied.message);
  assert.equal(starts().length, 6);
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
    ["blocked-claude", ["--launch-config", "fixture-claude"], /Claude is not ready.*run claude once and sign in/s],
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
const VERBS = [["status"], ["stop", "theirs"], ["start", "theirs"], ["retire", "theirs", "--force"], ["retire", "theirs", "--plan"]];

test("an organisation's agents are its own directory's, not the nearest agents/ above it", async (t) => {
  const w = await beside(t, { under: true });
  for (const args of VERBS) assert.equal(w.aweb(args).error?.code, "E_NO_DEPLOYMENT", args.join(" "));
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
  assert.equal((await next()).error?.code, "E_NO_DEPLOYMENT");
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
      assert.match(error.message, /your organisation's directory/);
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
    import { lostLine } from ${JSON.stringify(new URL("../lib/status-words.mjs", import.meta.url).href)};
    enterFrameworkPair();
    console.log(lostLine({ instance: "helper-1", home: "/nowhere", running: false, sessionEnd: "lost" }));`], { encoding: "utf8" });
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

test("spawn and status say nothing that means something only to OATS", async (t) => {
  const w = await beside(t);
  const run = (...args) => { const r = spawnSync(process.execPath, [LAUNCHER, ...args], { cwd: w.dir, env: w.fx.env, encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); return r.stdout; };
  // The first-run analysis, T4f: each line ends in a command to paste.
  assert.equal(run("spawn", "helper", "--team", "product", "--no-launch"), "helper-1 is ready but not running. To start it, run:\n\n  aweb start helper-1\n");
  assert.equal(run("status"), "  helper\n      helper in souls.\n      • helper-1  idle\n");
  const said = run("spawn", "helper", "--team", "product");
  const home = join(w.dir, "agents", "helper", "instances", "helper-2");
  const { startId, tmux } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  // Spawn returns when the pane is allocated. Let the native recorder and the
  // inert harness finish before the fixture takes down tmux.
  await waitUntil(() => readStartExited(home) !== null, "the spawned fixture harness to exit");
  assert.deepEqual(readStartExited(home), { startId, status: 0 });
  assert.equal(said, `helper-2 is running. To talk to it, run:\n\n  tmux -S ${tmux.socket} attach -t ${tmux.session}\n\n(To leave it running, press Ctrl-b, then d.)\nTo message it from here, run:\n\n  aweb mail send --team product:acme.example --to helper-2 --subject Hello --body "What can you do?"\n`);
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
  // A team's own repository this host has not read: that team is not known; the others still are.
  const later = repository(org.base, "later", { souls: ["other"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\n${teams.replace("product: { souls: [helper] }", `product: { repositories: [${later.ref}], souls: [helper] }`)}`);
  const after = read();
  assert.deepEqual(after.teams.map((row) => [row.team, row.topLevelThreads]), [["main", true], ["product", null], ["coordination", true]]);
  assert.equal(after.teams[1].unread.length, 1);
  assert.ok(after.teams[1].unread[0].startsWith(`${later.key} (`), after.teams[1].unread[0]);
  // A directory that cannot be discovered says why, and no team.
  writeFileSync(join(org.dir, "oats-local.yaml"), "schemaVersion: 2\n");
  const refused = read();
  assert.equal(refused.teams, null);
  assert.equal(refused.error.code, "E_ORG_INVALID");
});
