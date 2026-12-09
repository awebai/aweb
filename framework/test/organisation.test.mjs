// An organisation's directory: its aweb-org.yaml is the whole definition a start reads (lib/organisation.mjs).
// Real git remotes and the real CLI; the directory holds nothing but the file.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { CLI, git, v2Deployment } from "./helpers/v2-deployment.mjs";
import { packageRepo } from "./helpers/package-repo.mjs";
import { spawnSync } from "node:child_process";

/** A bare repository of souls and capabilities, with no oats file in it. */
function repository(base, name, { souls = [], capabilities = [] }) {
  const bare = join(base, "repos", `${name}.git`), seed = join(base, "seeds", name);
  mkdirSync(bare, { recursive: true }); mkdirSync(seed, { recursive: true });
  git(bare, "init", "-q", "--bare");
  git(seed, "init", "-q", "-b", "main");
  const write = (rel, text) => { mkdirSync(join(seed, rel, ".."), { recursive: true }); writeFileSync(join(seed, rel), text); };
  for (const soul of souls) {
    write(`souls/${soul}/soul.yaml`, `schemaVersion: 2\nname: ${soul}\ndescription: ${soul} in ${name}.\nwork: directory\n`);
    write(`souls/${soul}/AGENTS.md`, `# ${soul}\n`);
  }
  for (const id of capabilities) write(`capabilities/${id}/oats.json`, JSON.stringify({ capability: id, version: "0.0.0", description: id, compatibility: { oats: ">=0.24.0" } }));
  write("README.md", name);
  git(seed, "add", "-A"); git(seed, "commit", "-qm", "souls"); git(seed, "push", "-q", bare, "HEAD:main");
  git(bare, "symbolic-ref", "HEAD", "refs/heads/main");
  return { ref: pathToFileURL(bare).href, key: `local/${bare}` };
}

function organisation(t, text) {
  const fx = v2Deployment({ t });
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
  return { ...fx, fx, dir, write, spawn };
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
  assert.equal(org.spawn("helper", "--team", "admin").error.code, "E_SOUL_UNKNOWN");
  const souls = repository(org.base, "souls", { souls: ["helper", "other"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  admin: {}\n  product: { souls: [helper] }\n`);
  assert.equal(org.spawn("helper", "--team", "admin").error.code, "E_TEAM_NOT_ELIGIBLE");
  assert.equal(org.spawn("other", "--team", "product").error.code, "E_TEAM_NOT_ELIGIBLE");
  assert.equal(org.spawn("helper", "--team", "product").error, undefined);
});

test("a team's own repository is that team's: no other team can offer its souls", (t) => {
  const org = organisation(t);
  const own = repository(org.base, "design", { souls: ["designer"] });
  org.write(`organization: acme.example\nteams:\n  design: { repositories: [${own.ref}], souls: [designer] }\n  product: { souls: [designer] }\n`);
  assert.equal(org.spawn("designer", "--team", "product").error.code, "E_TEAM_NOT_ELIGIBLE");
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
  const pkg = packageRepo(); t.after(pkg.cleanup);
  const org = organisation(t);
  const souls = repository(org.base, "souls", { souls: ["helper"], capabilities: ["notes"] });
  org.write(`organization: acme.example\nrepositories: [${souls.ref}]\npackages: { acme.pkg: "${pkg.ref}@v1.0.0" }\ndefaults: { capabilities: [notes, acme-tool] }\nteams:\n  product: { souls: [helper, acme.pkg/keeper] }\n`);
  const { meta, error } = org.spawn("helper", "--team", "product");
  assert.equal(error, undefined, JSON.stringify(error));
  assert.deepEqual(Object.keys(meta.modules).sort(), ["acme-tool", "notes"]);
  assert.equal(JSON.parse(readFileSync(join(org.dir, "oats-lock.json"), "utf8")).packages["acme.pkg"].commit, pkg.commit1);
  assert.equal(org.spawn("acme.pkg/keeper", "--team", "product").error, undefined);
});

test("a malformed file is refused with its line, and nothing is made", (t) => {
  const org = organisation(t, "organization: acme.example\npeople: [ana]\nteams:\n  admin: {}\n");
  const { error } = org.spawn("helper", "--team", "admin");
  assert.equal(error.code, "E_ORG_INVALID");
  assert.match(error.message, /aweb-org\.yaml:2: .*people/);
  assert.equal(existsSync(join(org.dir, "agents")), false);
});

test("only aweb-org.yaml admits a repository without its backlink: an oats-workspace.yaml member still needs one", (t) => {
  const fx = v2Deployment({ t });
  fx.commit({ "oats-membership.yaml": null });
  const r = fx.cli(["spawn", "dev", "--no-launch", "--harness", "claude", "--json"]);
  assert.equal(r.json().ok, false, r.stdout);
});
