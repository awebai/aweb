import "../scripts/test-file-tmpdir.mjs";
// An organisation's directory: its aweb-org.yaml is the whole definition a start reads (lib/organisation.mjs).
// Real git remotes and the real CLI; the directory holds nothing but the file.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { CLI, git, v2Deployment } from "./helpers/v2-deployment.mjs";
import { packageRepo } from "./helpers/package-repo.mjs";
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { isDeepStrictEqual } from "node:util";
import { STANDING_PLUGIN } from "../lib/launch-prompt-fixtures.mjs";
import { admissionSettings, chooseTeam } from "../lib/seat-settings.mjs";

const OATS_PACKAGE = fileURLToPath(new URL("../oats-package", import.meta.url));

test("organisation start selects delegated admission for an own-domain team", () => {
  const state = mkdtempSync(join(tmpdir(), "admission-"));
  const founder = { founder_home: join(state, "founding") };
  assert.deepEqual(admissionSettings(founder, state), { team_key_holder: true });
  assert.deepEqual(admissionSettings({}, state), { team_key_holder: true });
  assert.equal(existsSync(join(state, "invitations")), false);
});

test("organisation start selects the invitation route for a hosted team", () => {
  const state = mkdtempSync(join(tmpdir(), "admission-"));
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

test("aweb's agents have a tmux session of their own, whatever OATS's is", async (t) => {
  const w = await beside(t);
  const theirs = JSON.parse(readFileSync(join(w.theirs, "instance.json"), "utf8")).tmux.session;
  const { result, error } = spawnHelper(w, { env: { OATS_TMUX_SESSION: theirs, PI_AGENTS_TMUX_SESSION: theirs } });
  assert.equal(error, undefined, JSON.stringify(error));
  assert.equal(JSON.parse(readFileSync(join(result.home, "instance.json"), "utf8")).tmux.session, "aweb-agents");
  assert.notEqual(theirs, "aweb-agents");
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
  assert.equal(run("spawn", "helper", "--team", "product", "--no-launch"), "helper-1 is ready. To start it: aweb start helper-1\n");
  assert.equal(run("status"), "  helper\n      helper in souls.\n      • helper-1  idle\n");
  const said = run("spawn", "helper", "--team", "product");
  const { tmux } = JSON.parse(readFileSync(join(w.dir, "agents", "helper", "instances", "helper-2", "instance.json"), "utf8"));
  assert.equal(said, `helper-2 is running. To talk to it:\n\n  tmux -S ${tmux.socket} attach -t ${tmux.session}\n\nTo leave it running, press Ctrl-b, then d.\n`);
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
  for (const verb of ["spawn", "status", "stop", "start", "retire"]) {
    const r = spawnSync(process.execPath, [LAUNCHER, verb, "--help"], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, new RegExp(`^Usage:\\n  aweb ${verb}\\b`));
    assert.doesNotMatch(r.stdout, /oats/i);
    if (verb === "status") continue;
    const refused = spawnSync(process.execPath, [LAUNCHER, verb], { cwd: w.dir, env: w.fx.env, encoding: "utf8" });
    assert.match(refused.stderr, new RegExp(`^aweb: usage: aweb ${verb} `));
  }
});
