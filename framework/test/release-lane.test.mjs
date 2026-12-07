// scripts/release-lane.mjs — the runnerless mirror of release.yml.
//
// Phase logic is tested against fixtures and stubs: a throwaway git repo for
// the build gates, a hand-written stage directory for stage/publish-npm, and
// a fake `npm` ahead on PATH that records its argv. The real `build` takes
// minutes and is exercised by operators, not here.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const LANE = fileURLToPath(new URL("../scripts/release-lane.mjs", import.meta.url));
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

function lane(args, { cwd = tmpdir(), env = {}, script = LANE } = {}) {
  const childEnv = { ...process.env, ...env };
  delete childEnv.NODE_TEST_CONTEXT; // never let a nested node --test think it is recursive
  // The host's npm auth must not leak into the fake npm: CI's setup-node exports
  // NPM_CONFIG_USERCONFIG (and NODE_AUTH_TOKEN) for the runner, and the lane
  // correctly passes an operator's userconfig through. These tests assert what
  // the LANE adds, so they start from no userconfig at all.
  for (const k of ["NPM_CONFIG_USERCONFIG", "NODE_AUTH_TOKEN", "NPM_TOKEN"]) if (!(k in env)) delete childEnv[k];
  return spawnSync(process.execPath, [script, ...args], { cwd, env: childEnv, encoding: "utf8" });
}
function scratch(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), `oats-lane-${prefix}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function fixtureRepo(t) {
  const repo = scratch(t, "repo");
  const run = (...args) => { const r = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
  run("init", "-q", "-b", "main");
  run("config", "user.name", "Lane Test");
  run("config", "user.email", "lane@example.invalid");
  writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "@awebai/oats", version: "0.0.0", private: true }));
  mkdirSync(join(repo, "docs", "release-notes"), { recursive: true });
  writeFileSync(join(repo, "docs", "release-notes", "README.md"), "notes\n");
  run("add", ".");
  run("commit", "-qm", "fixture");
  return { repo, run, sha: run("rev-parse", "HEAD") };
}
/** The lane copied into a git repository at `prefix` (no prefix: its root), with the one script it
 *  imports → { repo, script }. At a root it is a plain lane; under a prefix it is a lane imported into
 *  a larger repository. With git: false the copy is in no repository at all. */
function laneAt(t, prefix, { git = true } = {}) {
  const repo = scratch(t, "lane");
  const scripts = join(repo, prefix, "scripts");
  mkdirSync(scripts, { recursive: true });
  for (const name of ["release-lane.mjs", "assemble-release-notes.mjs"]) copyFileSync(join(LANE, "..", name), join(scripts, name));
  if (!git) return { repo, script: join(scripts, "release-lane.mjs") };
  const run = (...args) => { const r = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); };
  run("init", "-q"); run("add", "."); run("-c", "user.name=Lane Test", "-c", "user.email=lane@example.invalid", "commit", "-qm", "lane");
  return { repo, script: join(scripts, "release-lane.mjs") };
}
/** A stage directory the way `build` leaves it: MANIFEST.json + npm/ tarballs. */
function stagedBuild(t, { version = "1.2.3", sha = "0123456789abcdef0123456789abcdef01234567" } = {}) {
  const stage = scratch(t, "stage");
  mkdirSync(join(stage, "npm"));
  const tarballs = [];
  for (const [pkg, file] of [["@awebai/oats", `awebai-oats-${version}.tgz`], ["@awebai/oats-pi", `awebai-oats-pi-${version}.tgz`]]) {
    writeFileSync(join(stage, "npm", file), `fake tarball ${pkg}\n`);
    tarballs.push({ package: pkg, version, filename: file, sha256: sha256(join(stage, "npm", file)), size: 1 });
  }
  const manifest = { lane: "scripts/release-lane.mjs", tag: `v${version}`, version, sha, createdAt: "2026-01-01T00:00:00.000Z", node: process.version, phases: { build: { completedAt: "2026-01-01T00:00:00.000Z" } }, npm: { tarballs }, assets: [] };
  writeFileSync(join(stage, "MANIFEST.json"), JSON.stringify(manifest, null, 2));
  return { stage, manifest };
}
/** A fake npm ahead on PATH: records argv (and any userconfig it was handed), answers `view` from FAKE_NPM_LIVE. */
function fakeNpm(t) {
  const bin = scratch(t, "bin");
  const log = join(bin, "npm.log");
  writeFileSync(join(bin, "npm"), [
    "#!/bin/sh",
    `printf '%s\\n' "$*" >> "$FAKE_NPM_LOG"`,
    `if [ -n "$NPM_CONFIG_USERCONFIG" ] && [ -f "$NPM_CONFIG_USERCONFIG" ]; then printf 'userconfig: %s\\n' "$(cat "$NPM_CONFIG_USERCONFIG")" >> "$FAKE_NPM_LOG"; fi`,
    'case "$1" in',
    '  --version) echo 99.8.7; exit 0;;',
    '  view) case ",$FAKE_NPM_LIVE," in *",$2,"*) echo 1.2.3; exit 0;; *) echo "npm ERR! 404" >&2; exit 1;; esac;;',
    '  publish) echo "+ fake publish $2"; exit 0;;',
    "esac",
    "exit 0",
    "",
  ].join("\n"));
  chmodSync(join(bin, "npm"), 0o755);
  const calls = () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : []);
  return { env: { PATH: `${bin}:${process.env.PATH}`, FAKE_NPM_LOG: log }, calls };
}

test("--help works and names every phase", () => {
  const r = lane(["--help"]);
  assert.equal(r.status, 0, r.stderr);
  for (const phase of ["build", "desktop", "stage", "publish-npm", "tag", "release-github", "status"]) assert.match(r.stdout, new RegExp(`^  ${phase}\\b`, "m"), `help documents ${phase}`);
  assert.match(r.stdout, /Linux AppImage\/DEB leg needs a Linux host/);
  assert.match(r.stdout, /release-notes gate, unassembled-entries gate \(no\s+file left under docs\/release-notes\/next\/\), version bump/, "build names its two release-notes gates, before the bump");
  assert.match(r.stdout, /NO npm provenance attestation/);
  assert.match(r.stdout, /Pushing triggers release\.yml/);
  assert.equal(lane([]).status, 2, "no phase: usage, refused");
  assert.match(lane(["bogus", "--tag", "v1.0.0"]).stderr, /unknown phase/);
  assert.match(lane(["status", "--tag", "1.0.0"]).stderr, /--tag must look like vX\.Y\.Z/);
});

test("build refuses on a dirty tree before touching anything", (t) => {
  const { repo } = fixtureRepo(t);
  writeFileSync(join(repo, "package.json"), "{ \"dirty\": true }\n");
  const stage = join(repo, "stage");
  const r = lane(["build", "--tag", "v9.9.9", "--stage", stage, "--allow-off-main"], { cwd: repo });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /working tree is not clean/);
  assert.match(r.stderr, /package\.json/);
  assert.ok(!existsSync(stage), "nothing staged");
});

test("every phase refuses a prerelease tag: an integration head (0.71.0-0) is never tagged or built as it is", (t) => {
  const { repo } = fixtureRepo(t);
  const stage = join(repo, "stage");
  for (const phase of ["build", "tag", "status"]) {
    const r = lane([phase, "--tag", "v0.71.0-0", "--stage", stage, "--allow-off-main"], { cwd: repo });
    assert.notEqual(r.status, 0, phase);
    assert.match(r.stderr, /--tag must look like vX\.Y\.Z \(got "v0\.71\.0-0"\)/, phase);
  }
  assert.ok(!existsSync(stage), "nothing staged");
});

test("build refuses when the SHA is not on origin/main unless --allow-off-main", (t) => {
  const { repo } = fixtureRepo(t);
  const r = lane(["build", "--tag", "v9.9.9", "--stage", join(repo, "stage")], { cwd: repo });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /not on origin\/main/);
  assert.match(r.stderr, /--allow-off-main/);
});

test("build refuses when docs/release-notes/<tag>.md is missing at the SHA (fixture repo)", (t) => {
  const { repo, sha } = fixtureRepo(t);
  const stage = join(scratch(t, "stage"), "v9.9.9");
  const exportDir = join(scratch(t, "export"), "v9.9.9");
  const r = lane(["build", "--tag", "v9.9.9", "--stage", stage, "--export", exportDir, "--allow-off-main"], { cwd: repo });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /missing docs\/release-notes\/v9\.9\.9\.md/);
  // it got as far as a clean detached export of the SHA, and no further
  const manifest = JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8"));
  assert.equal(manifest.sha, sha);
  assert.equal(manifest.export, exportDir);
  assert.deepEqual(manifest.phases, {});
  assert.equal(spawnSync("git", ["-C", exportDir, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim(), sha);
  assert.ok(!existsSync(join(exportDir, "node_modules")), "no install happened");
  assert.equal(spawnSync("git", ["-C", repo, "status", "--porcelain"], { encoding: "utf8" }).stdout, "", "the checkout is untouched");
});

test("build refuses while a release-notes entry is left unassembled at the SHA, before the bump (fixture repo)", (t) => {
  // The workflow's "Verify no release-notes entry is left unassembled": the notes file is there,
  // and so is an entry the release-prep pull request did not move into it.
  const { repo, run } = fixtureRepo(t);
  const write = (file, text) => { mkdirSync(join(repo, file, ".."), { recursive: true }); writeFileSync(join(repo, file), text); };
  for (const sub of ["", "packages/pi/", "packages/desktop/"]) write(`${sub}package.json`, JSON.stringify({ name: `fixture${sub.length}`, version: "9.9.9", private: true }));
  write("docs/release-notes/v9.9.9.md", "# OATS 9.9.9\n");
  write("docs/release-notes/next/1018-entry-files.md", "## Changed\n\n- an entry\n");
  write("docs/release-notes/next/991-pi-folders.md", "## Fixed\n\n- another\n");
  run("add", "."); run("commit", "-qm", "notes file and two entries");
  const sha = run("rev-parse", "HEAD");
  const stage = join(scratch(t, "stage"), "v9.9.9");
  const exportDir = join(scratch(t, "export"), "v9.9.9");
  const npm = fakeNpm(t);
  const r = lane(["build", "--tag", "v9.9.9", "--stage", stage, "--export", exportDir, "--allow-off-main"], { cwd: repo, env: npm.env });
  // the same class of error as the notes-file gate beside it
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /release notes present: docs\/release-notes\/v9\.9\.9\.md/, "the notes-file gate passed first");
  assert.match(r.stderr, /unassembled release-notes entries under docs\/release-notes\/next\//);
  assert.ok(r.stderr.includes('run "node scripts/assemble-release-notes.mjs --tag v9.9.9" in the release-prep pull request'), "names the command with the tag");
  assert.ok(r.stderr.includes(": 1018-entry-files.md, 991-pi-folders.md "), "names the files it found");
  assert.ok(r.stderr.includes(sha));
  // no phase is recorded, and npm was asked for its own version only (the manifest's field, before
  // every gate): no bump, and nothing after it
  const manifest = JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8"));
  assert.equal(manifest.sha, sha);
  assert.deepEqual(manifest.phases, {});
  assert.deepEqual(npm.calls(), ["--version"]);
  // and its answer is recorded under a key of its own: `npm` is the tarball list (#1030)
  assert.equal(manifest.npmVersion, "99.8.7", "the manifest records the npm that built the release");
  assert.deepEqual(manifest.npm, { tarballs: [] }, "and the tarball list keeps its key");
  assert.equal(run("status", "--porcelain"), "", "the checkout is untouched");

  // With the entries assembled away, the same build passes this gate and goes on to the bump.
  run("rm", "-rq", "docs/release-notes/next"); run("commit", "-qm", "entries assembled");
  const passed = lane(["build", "--tag", "v9.9.9", "--stage", stage, "--export", exportDir, "--allow-off-main", "--force"], { cwd: repo, env: npm.env });
  assert.match(passed.stdout, /no unassembled release-notes entry/);
  assert.doesNotMatch(passed.stderr, /unassembled release-notes entries/);
  assert.equal(npm.calls().filter((c) => c === "version 9.9.9 --no-git-tag-version --allow-same-version").length, 3, "it reached the three-manifest bump");
});

test("stage writes SHA256SUMS.txt in shasum format and records staged/missing assets in MANIFEST.json", (t) => {
  const { stage, manifest } = stagedBuild(t);
  mkdirSync(join(stage, "assets"));
  const files = ["oats-desktop-1.2.3-mac-arm64.dmg", "oats-desktop-1.2.3-mac-arm64.zip"];
  for (const f of files) writeFileSync(join(stage, "assets", f), `payload ${f}\n`);
  const r = lane(["stage", "--tag", "v1.2.3", "--stage", stage]);
  assert.equal(r.status, 0, r.stderr);
  const sums = readFileSync(join(stage, "assets", "SHA256SUMS.txt"), "utf8");
  assert.equal(sums, files.map((f) => `${sha256(join(stage, "assets", f))}  ${f}\n`).join(""));
  const after = JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8"));
  assert.equal(after.tag, manifest.tag);
  assert.equal(after.sha, manifest.sha);
  assert.deepEqual(after.npm, manifest.npm, "build outputs untouched");
  assert.ok(after.phases.build, "earlier phases kept");
  assert.equal(after.phases.stage.checksums, "assets/SHA256SUMS.txt");
  assert.match(after.phases.stage.completedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.deepEqual(after.phases.stage.staged, files);
  assert.deepEqual(after.phases.stage.missing, [
    "oats-desktop-1.2.3-mac-x64.dmg", "oats-desktop-1.2.3-mac-x64.zip",
    "oats-desktop-1.2.3-linux-x64.AppImage", "oats-desktop-1.2.3-linux-x64.deb",
  ]);
  assert.deepEqual(after.assets.map((a) => a.filename), files);
  for (const a of after.assets) { assert.equal(a.sha256, sha256(join(stage, "assets", a.filename))); assert.equal(typeof a.size, "number"); }
  assert.match(r.stdout, /linux-x64\.AppImage — Linux x64 host/);
  // rerun is idempotent: SHA256SUMS.txt never lists itself
  assert.equal(lane(["stage", "--tag", "v1.2.3", "--stage", stage]).status, 0);
  assert.equal(readFileSync(join(stage, "assets", "SHA256SUMS.txt"), "utf8"), sums);
});

test("stage refuses with no assets; status reports what remains", (t) => {
  const { stage } = stagedBuild(t);
  assert.equal(lane(["stage", "--tag", "v1.2.3", "--stage", stage]).status, 2);
  const r = lane(["status", "--tag", "v1.2.3", "--stage", stage]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /"tag": "v1\.2\.3"/);
  assert.match(r.stdout, /done +build/);
  assert.match(r.stdout, /ok +npm\/awebai-oats-1\.2\.3\.tgz/);
  assert.match(r.stdout, /assets\/oats-desktop-1\.2\.3-linux-x64\.deb +\(desktop --arch x64 on Linux x64 host\)/);
  assert.match(r.stdout, /remaining: desktop, stage, publish-npm, tag, release-github/);
  assert.match(lane(["status", "--tag", "v1.2.4", "--stage", stage]).stderr, /is for v1\.2\.3, not v1\.2\.4/);
});

test("publish-npm refuses without --yes, prints the plan, and never calls npm publish", (t) => {
  const { stage } = stagedBuild(t);
  const npm = fakeNpm(t);
  const r = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage], { env: npm.env });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /refusing to publish without --yes/);
  assert.match(r.stdout, /@awebai\/oats@1\.2\.3 {2}awebai-oats-1\.2\.3\.tgz/);
  assert.match(r.stdout, /@awebai\/oats-pi@1\.2\.3/);
  assert.match(r.stdout, /no npm provenance attestation/);
  assert.deepEqual(npm.calls(), [], "npm was not invoked at all");
  // --dry-run alone is still not consent
  assert.equal(lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--dry-run"], { env: npm.env }).status, 2);
  assert.deepEqual(npm.calls(), []);
});

test("publish-npm --dry-run --yes: guard, then kernel before adapter, --access public --dry-run", (t) => {
  const { stage } = stagedBuild(t);
  const npm = fakeNpm(t);
  const r = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--dry-run", "--yes"], { env: npm.env });
  assert.equal(r.status, 0, r.stderr);
  const kernel = join(stage, "npm", "awebai-oats-1.2.3.tgz");
  const adapter = join(stage, "npm", "awebai-oats-pi-1.2.3.tgz");
  assert.deepEqual(npm.calls(), [
    "view @awebai/oats@1.2.3 version",
    `publish ${kernel} --access public --dry-run`,
    "view @awebai/oats-pi@1.2.3 version",
    `publish ${adapter} --access public --dry-run`,
  ]);
  assert.match(r.stdout, /publishing as whatever npm is logged in as/);
  assert.match(r.stdout, /@awebai\/oats: dry-run/);
  const manifest = JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8"));
  assert.equal(manifest.phases["publish-npm"], undefined, "a dry run does not mark the phase complete");
  assert.ok(existsSync(join(stage, "logs")), "npm output logged under the stage directory");
});

test("publish-npm skips a version npm view reports live (same-tag retry), publishes the rest", (t) => {
  const { stage } = stagedBuild(t);
  const npm = fakeNpm(t);
  const { script } = laneAt(t, "");
  const r = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--yes"], { script, env: { ...npm.env, FAKE_NPM_LIVE: "@awebai/oats@1.2.3" } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /@awebai\/oats@1\.2\.3 already published — skipping \(same-tag retry\)/);
  assert.deepEqual(npm.calls(), [
    "view @awebai/oats@1.2.3 version",
    "view @awebai/oats-pi@1.2.3 version",
    `publish ${join(stage, "npm", "awebai-oats-pi-1.2.3.tgz")} --access public`,
  ]);
  const manifest = JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8"));
  assert.deepEqual(manifest.phases["publish-npm"].results, [
    { package: "@awebai/oats", status: "already-published" },
    { package: "@awebai/oats-pi", status: "published" },
  ]);
});

test("publish-npm with NPM_TOKEN hands npm a temporary userconfig and removes it afterwards", (t) => {
  const { stage } = stagedBuild(t);
  const npm = fakeNpm(t);
  const r = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--dry-run", "--yes"], { env: { ...npm.env, NPM_TOKEN: "npm_test_token_123" } });
  assert.equal(r.status, 0, r.stderr);
  const userconfigLines = npm.calls().filter((l) => l.startsWith("userconfig: "));
  assert.equal(userconfigLines.length, 4, "every npm call saw the userconfig");
  assert.equal(userconfigLines[0], "userconfig: //registry.npmjs.org/:_authToken=npm_test_token_123");
  const m = r.stdout.match(/temporary userconfig (\S+)/);
  assert.ok(m, "reports the temporary userconfig path");
  assert.ok(!existsSync(m[1]), "temporary .npmrc removed");
  assert.ok(!m[1].startsWith(stage), "never written under the stage directory");
});

test("publish-npm refuses a tarball whose bytes differ from MANIFEST.json", (t) => {
  const { stage } = stagedBuild(t);
  const npm = fakeNpm(t);
  writeFileSync(join(stage, "npm", "awebai-oats-1.2.3.tgz"), "tampered\n");
  const r = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--yes"], { env: npm.env });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /sha256 .* differs from MANIFEST\.json/);
  assert.deepEqual(npm.calls(), []);
});

test("tag creates the annotated tag at the recorded SHA and does not push without --push --yes", (t) => {
  const { repo, run, sha } = fixtureRepo(t);
  const { stage } = stagedBuild(t, { sha });
  const { script: plain } = laneAt(t, "");
  const r = lane(["tag", "--tag", "v1.2.3", "--stage", stage], { cwd: repo, script: plain });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(run("rev-parse", "v1.2.3^{commit}"), sha);
  assert.equal(run("cat-file", "-t", "v1.2.3"), "tag", "annotated");
  assert.match(r.stdout, /tag not pushed/);
  assert.match(r.stdout, /triggers release\.yml/);
  assert.equal(JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8")).phases.tag.pushed, false);
  // rerun: exists at the same SHA, fine; --push without --yes refuses
  assert.match(lane(["tag", "--tag", "v1.2.3", "--stage", stage], { cwd: repo, script: plain }).stdout, /already exists at/);
  const pushless = lane(["tag", "--tag", "v1.2.3", "--stage", stage, "--push"], { cwd: repo, script: plain });
  assert.equal(pushless.status, 2);
  assert.match(pushless.stderr, /without --yes/);
  // a tag that already exists elsewhere is a hard error, never retagged
  run("commit", "-q", "--allow-empty", "-m", "later");
  const { stage: other } = stagedBuild(t, { sha: run("rev-parse", "HEAD") });
  assert.match(lane(["tag", "--tag", "v1.2.3", "--stage", other], { cwd: repo, script: plain }).stderr, /already exists at .* but the staged build is/);
});

test("runnerless and hosted builds use the same recursive syntax and validation gates", () => {
  const source = readFileSync(LANE, "utf8");
  assert.match(source, /\["scripts\/check-package-dry-runs\.mjs", "--syntax-only"\]/);
  assert.doesNotMatch(source, /const SHIPPED_JS|git\(exportDir, \["ls-files"/);
  assert.match(source, /\["version", this\.version, "--no-git-tag-version", "--allow-same-version"\]/);
  assert.doesNotMatch(source, /if \(current === this\.version\)/, "same-version lock roots still get npm's alignment step");
  const build = source.slice(source.indexOf("async build()"), source.indexOf("async desktop()"));
  for (const command of ["npm run check:pi", "npm run validate", "npm run pack:check", "npm run smoke:tarball"]) {
    assert.ok(build.indexOf(command) > 0 && build.indexOf(command) < build.indexOf('this.recordPhase("build"'), `${command} gates build completion`);
  }
});

test("same-version fixture bumps all three packages, then fails on nested shipped syntax before install/publication", (t) => {
  const { repo, run } = fixtureRepo(t);
  const write = (file, text) => { mkdirSync(join(repo, file, ".."), { recursive: true }); writeFileSync(join(repo, file), text); };
  for (const sub of ["", "packages/pi/", "packages/desktop/"]) write(`${sub}package.json`, JSON.stringify({ name: `fixture${sub.length}`, version: "1.2.3", private: true }));
  write("docs/release-notes/v1.2.3.md", "# Fixture notes\n");
  for (const file of ["check-package-dry-runs.mjs", "check-knowledge-theory-package.mjs", "check-okf-mirror.mjs"]) {
    write(`scripts/${file}`, readFileSync(new URL(`../scripts/${file}`, import.meta.url)));
  }
  // The package check reads the core's floor from the kernel's own constant (lib/work-briefing.mjs).
  for (const file of ["work-briefing.mjs", "errors.mjs"]) write(`lib/${file}`, readFileSync(new URL(`../lib/${file}`, import.meta.url)));
  write("capabilities/provider/lib/deep/io.mjs", "export const = broken;\n");
  run("add", "."); run("commit", "-qm", "same-version syntax fixture");
  const stage = join(scratch(t, "stage"), "v1.2.3");
  const exportDir = join(scratch(t, "export"), "v1.2.3");
  const npm = fakeNpm(t);
  const r = lane(["build", "--tag", "v1.2.3", "--stage", stage, "--export", exportDir, "--allow-off-main"], { cwd: repo, env: npm.env });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout + r.stderr, /syntax error in capabilities\/provider\/lib\/deep\/io\.mjs/);
  assert.equal(npm.calls().filter((c) => c === "version 1.2.3 --no-git-tag-version --allow-same-version").length, 3);
  assert.ok(!npm.calls().some((c) => /^(ci|test|pack|publish)\b/.test(c)), "syntax failure precedes install/test/pack/publish");
  assert.deepEqual(JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8")).phases, {});
  assert.equal(run("status", "--porcelain"), "", "source fixture checkout untouched");
});

test("a lane imported into a larger repository refuses tag, release-github and live publish-npm before any side effect", (t) => {
  // Until that repository's release namespace is agreed. Where it is run from, and the stage
  // directory it is given, do not change that it is the imported copy.
  const imported = laneAt(t, "framework/");
  const { repo, run, sha } = fixtureRepo(t);
  const { stage } = stagedBuild(t, { sha });
  const npm = fakeNpm(t);
  for (const cwd of [repo, imported.repo, join(imported.repo, "framework")]) {
    for (const args of [["tag", "--push", "--yes"], ["release-github", "--yes"], ["publish-npm", "--yes"]]) {
      const r = lane([args[0], "--tag", "v1.2.3", "--stage", stage, ...args.slice(1)], { cwd, env: npm.env, script: imported.script });
      assert.equal(r.status, 2, `${args[0]} from ${cwd}: ${r.stderr}`);
      assert.match(r.stderr, /imported into a larger repository at framework\//, args[0]);
      assert.match(r.stderr, /release namespace/, args[0]);
    }
  }
  assert.equal(spawnSync("git", ["-C", repo, "rev-parse", "-q", "--verify", "refs/tags/v1.2.3"], { encoding: "utf8" }).status, 1, "no tag was made");
  assert.deepEqual(npm.calls(), [], "npm was not invoked");
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8")).phases), ["build"], "no phase recorded");
  // A dry run publishes nothing, and stays available.
  const dry = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--dry-run", "--yes"], { env: npm.env, script: imported.script });
  assert.equal(dry.status, 0, dry.stderr);
  assert.equal(npm.calls().filter((c) => c.startsWith("publish ")).every((c) => c.endsWith("--dry-run")), true);
  assert.equal(npm.calls().filter((c) => c.startsWith("publish ")).length, 2);
});

test("build from a project inside a larger repository reads the project in an export of the exact SHA", (t) => {
  // The project is framework/; the repository root holds something else.
  const { repo, run } = fixtureRepo(t);
  const write = (file, text) => { mkdirSync(join(repo, file, ".."), { recursive: true }); writeFileSync(join(repo, file), text); };
  write("framework/package.json", JSON.stringify({ name: "@awebai/oats", version: "9.9.9", private: true }));
  write("framework/docs/release-notes/v9.9.9.md", "# OATS 9.9.9\n");
  write("framework/docs/release-notes/next/1-entry.md", "## Changed\n\n- an entry\n");
  run("add", "."); run("commit", "-qm", "a project in a subdirectory");
  const sha = run("rev-parse", "HEAD");
  const stage = join(scratch(t, "stage"), "v9.9.9");
  const exportDir = join(scratch(t, "export"), "v9.9.9");
  const npm = fakeNpm(t);
  const r = lane(["build", "--tag", "v9.9.9", "--stage", stage, "--export", exportDir, "--allow-off-main"], { cwd: join(repo, "framework"), env: npm.env });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /release notes present: docs\/release-notes\/v9\.9\.9\.md/, "the project's notes file, not the repository root's");
  assert.match(r.stderr, /unassembled release-notes entries under docs\/release-notes\/next\/ at [0-9a-f]{40}: 1-entry\.md /);
  assert.equal(JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8")).sha, sha);
  assert.equal(spawnSync("git", ["-C", exportDir, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim(), sha, "the export is the exact SHA");
  assert.equal(run("status", "--porcelain"), "", "the checkout is untouched");
});

test("the live phases refuse when the lane's own repository cannot be identified, whatever Git is pointed at", (t) => {
  // A lane in no repository, and an imported lane, each run with GIT_DIR naming a plain repository
  // whose root is the working directory: neither may pass for a plain lane.
  const unidentified = laneAt(t, "", { git: false });
  const imported = laneAt(t, "framework/");
  const { repo, sha } = fixtureRepo(t);
  const { stage } = stagedBuild(t, { sha });
  const npm = fakeNpm(t);
  const ambient = { ...npm.env, GIT_DIR: join(repo, ".git"), GIT_WORK_TREE: repo };
  for (const [name, lane_, why] of [["unidentified", unidentified, /cannot tell which repository this lane belongs to/], ["imported", imported, /imported into a larger repository at framework\//]]) {
    for (const args of [["tag", "--push", "--yes"], ["release-github", "--yes"], ["publish-npm", "--yes"]]) {
      const r = lane([args[0], "--tag", "v1.2.3", "--stage", stage, ...args.slice(1)], { cwd: repo, env: ambient, script: lane_.script });
      assert.equal(r.status, 2, `${name} ${args[0]}: ${r.stderr}`);
      assert.match(r.stderr, why, `${name} ${args[0]}`);
    }
  }
  assert.equal(spawnSync("git", ["-C", repo, "rev-parse", "-q", "--verify", "refs/tags/v1.2.3"], { encoding: "utf8" }).status, 1, "no tag was made");
  assert.deepEqual(npm.calls(), [], "npm was not invoked");
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(stage, "MANIFEST.json"), "utf8")).phases), ["build"], "no phase recorded");
  // The dry run stays available to the unidentified lane, and a plain lane still publishes live.
  assert.equal(lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--dry-run", "--yes"], { env: npm.env, script: unidentified.script }).status, 0);
  assert.ok(npm.calls().filter((c) => c.startsWith("publish ")).every((c) => c.endsWith("--dry-run")));
  const plain = laneAt(t, "");
  const live = lane(["publish-npm", "--tag", "v1.2.3", "--stage", stage, "--yes"], { env: ambient, script: plain.script });
  assert.equal(live.status, 0, live.stderr);
  assert.ok(npm.calls().some((c) => c.startsWith("publish ") && !c.endsWith("--dry-run")), "the plain lane published live");
});
