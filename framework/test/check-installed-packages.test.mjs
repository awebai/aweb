import "../scripts/test-file-tmpdir.mjs";
// scripts/check-installed-packages.mjs: what it finds, and that it fails closed. Each case is a small
// project of its own with a lock, a node_modules and a cache laid out as npm lays them out; no network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseConfigData } from "../lib/config-data.mjs";
import { checkInstalledPackages } from "../scripts/check-installed-packages.mjs";

const SCRIPT = fileURLToPath(new URL("../scripts/check-installed-packages.mjs", import.meta.url));
const OUTER = "node_modules/@example/outer", ONE = `${OUTER}/node_modules/@example/one`, TWO = `${OUTER}/node_modules/two`, THREE = `${OUTER}/node_modules/three`;
// Longer than the 100 bytes that a tar's first name field holds.
const LONG = `dist/${"a-long-folder-name/".repeat(7)}deep.js`;

const write = (file, content) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, content); };

/** A project whose lock holds `outer`, which brings a list that names `one` and `two` with no checksum and `three` with one. */
function project(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "installed-")));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const directory = join(base, "project"), cache = join(base, "cache");
  const archived = {}; // the lock's checksum of each package, and where the cache holds its archive
  const install = (key, files) => {
    const packed = mkdtempSync(join(base, "pack-"));
    for (const [path, content] of Object.entries(files)) {
      write(join(packed, "package", path), content);
      write(join(directory, key, path), content);
    }
    execFileSync("tar", ["-czf", "archive.tgz", "package"], { cwd: packed });
    const digest = createHash("sha512").update(readFileSync(join(packed, "archive.tgz"))).digest(), hex = digest.toString("hex");
    const file = join(cache, "_cacache/content-v2/sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
    mkdirSync(dirname(file), { recursive: true });
    copyFileSync(join(packed, "archive.tgz"), file);
    archived[key] = { file, integrity: `sha512-${digest.toString("base64")}` };
  };
  install(ONE, { "package.json": '{"name":"@example/one"}', "index.js": "export const one = 1;\n", [LONG]: "export {};\n", "empty.txt": "" });
  install(TWO, { "package.json": '{"name":"two"}', "index.js": "export const two = 2;\n" });
  install(THREE, { "package.json": '{"name":"three"}' });
  install(OUTER, {
    "package.json": '{"name":"@example/outer"}',
    "npm-shrinkwrap.json": JSON.stringify({ lockfileVersion: 3, packages: {
      "": { name: "@example/outer" },
      "node_modules/@example/one": { version: "1.0.0" },
      "node_modules/two": { version: "2.0.0" },
      "node_modules/three": { version: "3.0.0", integrity: archived[THREE].integrity },
    } }),
  });
  const lock = { "": { name: "project" }, "node_modules/plain": { version: "1.0.0", integrity: archived[TWO].integrity } };
  for (const key of [OUTER, ONE, TWO, THREE]) lock[key] = { version: "1.0.0", dev: true, integrity: archived[key].integrity };
  lock[OUTER].hasShrinkwrap = true;
  const saveLock = () => write(join(directory, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: lock }));
  saveLock();
  return { directory, cache, lock, saveLock, archived, at: (...path) => join(directory, ...path), check: (options) => checkInstalledPackages({ directory, cache, ...options }) };
}

test("an install that is the lock's passes: the package that brings a list, and each package that this list names with no checksum", (t) => {
  const here = project(t);
  assert.deepEqual(here.check(), { same: [OUTER, ONE, TWO], absent: [], problems: [] });
});

// One change of a good install each, and the one problem that it is.
const REFUSED = {
  "a changed file": [(p) => writeFileSync(p.at(ONE, "index.js"), "export const one = 7;\n"), `${ONE}: index.js differs`],
  "a changed file with a long path": [(p) => writeFileSync(p.at(ONE, LONG), "import 'x';\n"), `${ONE}: ${LONG} differs`],
  "a file with content that is empty in the archive": [(p) => writeFileSync(p.at(ONE, "empty.txt"), "x"), `${ONE}: empty.txt differs`],
  "a missing file": [(p) => rmSync(p.at(TWO, "index.js")), `${TWO}: index.js is missing`],
  "a file more": [(p) => write(p.at(TWO, "lib/more.js"), ""), `${TWO}: lib/more.js is not in the archive`],
  "a link in the place of a file": [(p) => { renameSync(p.at(TWO, "index.js"), p.at("index.js")); symlinkSync(p.at("index.js"), p.at(TWO, "index.js")); }, `${TWO}: index.js differs`],
  "a missing package": [(p) => rmSync(p.at(ONE), { recursive: true }), `${ONE}: it is not installed`],
  "a link in the place of a package": [(p) => { renameSync(p.at(ONE), p.at("one")); symlinkSync(p.at("one"), p.at(ONE)); }, `${ONE}: it is not installed`],
  "a package that the lock does not hold": [(p) => { delete p.lock[TWO]; p.saveLock(); }, `${TWO}: package-lock.json does not hold it`],
  "a lock entry with no checksum": [(p) => { delete p.lock[TWO].integrity; p.saveLock(); }, `${TWO}: package-lock.json holds no sha512 checksum for it`],
  "a lock entry with a weak checksum": [(p) => { p.lock[TWO].integrity = "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="; p.saveLock(); }, `${TWO}: package-lock.json holds no sha512 checksum for it`],
  "a lock entry with the checksum of another package": [(p) => { p.lock[TWO].integrity = p.archived[THREE].integrity; p.saveLock(); }, `${TWO}: index.js is not in the archive, package.json differs`],
  "an archive that the cache does not hold": [(p) => rmSync(p.archived[ONE].file), `${ONE}: npm's cache holds no archive with the lock's checksum`],
  "an archive that was changed in the cache": [(p) => copyFileSync(p.archived[TWO].file, p.archived[ONE].file), `${ONE}: the archive in npm's cache does not have the lock's checksum`],
  "a package that brings a list and does not have the lock's": [(p) => writeFileSync(p.at(OUTER, "package.json"), "{}"), `${OUTER}: package.json differs`],
};
for (const [name, [change, problem]] of Object.entries(REFUSED)) {
  test(`${name} is refused`, (t) => {
    const here = project(t);
    change(here);
    const { same, problems } = here.check();
    assert.deepEqual(problems, [problem]);
    assert.equal(same.length, 2, "the others are still compared");
  });
}

test("a list that names less than it did, and one that cannot be read, are refused", (t) => {
  const here = project(t), list = here.at(OUTER, "npm-shrinkwrap.json");
  writeFileSync(list, '{"packages":{}}');
  assert.deepEqual(here.check().problems, [`${OUTER}: npm-shrinkwrap.json differs`]);
  writeFileSync(list, "{");
  assert.equal(here.check().problems.length, 2);
  rmSync(list);
  const { problems } = here.check();
  assert.equal(problems[0], `${OUTER}: npm-shrinkwrap.json is missing`);
  assert.match(problems[1], /its npm-shrinkwrap\.json cannot be read/);
});

test("a package that brings a list is found by its list too, when the lock does not say so", (t) => {
  const here = project(t);
  delete here.lock[OUTER].hasShrinkwrap; here.saveLock();
  writeFileSync(here.at(ONE, "index.js"), "");
  assert.deepEqual(here.check().problems, [`${ONE}: index.js differs`]);
});

test("nothing to compare is refused, and no lock is an error", (t) => {
  const here = project(t);
  for (const key of [OUTER, ONE, TWO, THREE]) delete here.lock[key];
  here.saveLock();
  assert.match(here.check().problems.join("\n"), /^package-lock\.json names no package that brings a list of its own/);
  rmSync(here.at("package-lock.json"));
  assert.throws(() => here.check(), /ENOENT/);
});

test("an install without the development packages passes only by its option, and only while they are absent", (t) => {
  const here = project(t);
  writeFileSync(here.at(ONE, "index.js"), "");
  assert.deepEqual(here.check({ omitDev: true }).problems, [`${ONE}: index.js differs`], "what is installed is compared with the option too");
  rmSync(here.at("node_modules"), { recursive: true });
  assert.deepEqual(here.check().problems, [`${OUTER}: it is not installed`]);
  assert.deepEqual(here.check({ omitDev: true }), { same: [], absent: [OUTER], problems: [] });
  delete here.lock[OUTER].dev; here.saveLock();
  assert.deepEqual(here.check({ omitDev: true }).problems, [`${OUTER}: it is not installed`], "a package that the lock does not call a development one");
});

test("the command says what it compared, and exits 1 on a problem and 2 on an option that it does not know", (t) => {
  const here = project(t), script = here.at("scripts/check-installed-packages.mjs");
  mkdirSync(dirname(script)); copyFileSync(SCRIPT, script);
  const run = (...options) => spawnSync(process.execPath, [script, ...options], { encoding: "utf8", env: { ...process.env, npm_config_cache: here.cache } });
  const good = run();
  assert.deepEqual([good.status, good.stdout, good.stderr], [0, "Installed packages: 3 are the ones of package-lock.json (@example/outer, @example/one, two).\n", ""]);
  writeFileSync(here.at(TWO, "index.js"), "");
  const bad = run();
  assert.deepEqual([bad.status, bad.stdout], [1, ""]);
  assert.ok(bad.stderr.includes(`  ${TWO}: index.js differs\n`), bad.stderr);
  assert.ok(bad.stderr.endsWith(`The way out: in ${here.directory}, run \`npm ci --ignore-scripts\`, then this check again. If it stays red, do not run this install.\n`), bad.stderr);
  assert.match(run("--omit=dev").stderr, /run `npm ci --omit=dev --ignore-scripts`, then this check again/);
  assert.equal(run("--omit=optional").status, 2);
  rmSync(here.at("node_modules"), { recursive: true });
  assert.equal(run().status, 1);
  const without = run("--omit=dev");
  assert.deepEqual([without.status, without.stdout], [0, "Installed packages: not installed, as --omit=dev asks: @example/outer.\n"]);
});

// Every place that installs from this lock runs the check next. An install that is added without it fails here.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const CHECK = "npm run check:installed", CHECK_WITHOUT_DEV = "node scripts/check-installed-packages.mjs --omit=dev";

test("each install from this lock in a workflow is followed by the check", () => {
  assert.equal(JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).scripts["check:installed"], "node scripts/check-installed-packages.mjs");
  const own = join(ROOT, ".github/workflows"), files = readdirSync(own).filter((name) => name.endsWith(".yml")).map((name) => join(own, name));
  // In the repository that holds this one as `framework/`, its workflow installs from this lock too.
  const outer = join(ROOT, "../.github/workflows/framework.yml");
  if (existsSync(outer)) files.push(outer);
  const found = [];
  for (const file of files) {
    const workflow = parseConfigData(readFileSync(file, "utf8")).value;
    for (const [name, job] of Object.entries(workflow.jobs)) {
      for (const step of job.steps ?? []) {
        const folder = step["working-directory"] ?? job.defaults?.run?.["working-directory"] ?? workflow.defaults?.run?.["working-directory"] ?? ".";
        if (folder.endsWith("packages/desktop")) continue; // the Desktop's own lock
        // A command for each line, and for each part of a line that one command alone holds.
        const commands = (step.run ?? "").split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("#")).flatMap((line) => (/^npm ci\b/.test(line) ? line.split(" && ") : [line]));
        commands.forEach((command, i) => {
          if (!/^npm ci\b/.test(command)) return;
          assert.equal(commands[i + 1], command.includes("--omit=dev") ? CHECK_WITHOUT_DEV : CHECK, `${file}, job ${name}: \`${command}\` is not followed by the check`);
          found.push(name);
        });
      }
    }
  }
  assert.ok(found.length >= 13, `only ${found.length} installs found: ${found}`);
});

test("each install from this lock by the repository around this one is followed by the check", (t) => {
  const outer = (path) => join(ROOT, "..", path);
  if (!existsSync(outer("scripts/build-aweb-dev-pair.sh"))) return t.skip("this repository stands alone");
  const lines = (path, wanted) => readFileSync(outer(path), "utf8").split("\n").filter((line) => wanted.test(line));
  const made = lines("Makefile", /^\tcd framework && npm ci\b/);
  assert.equal(made.length, 2);
  for (const line of made) assert.ok(line.endsWith(` && ${CHECK}`), line);
  const built = lines("scripts/build-aweb-dev-pair.sh", /^[^#]*\bnpm ci\b/);
  assert.equal(built.length, 1);
  // The builder prints its receipt and nothing else, so what the check says when it is green stays out.
  assert.ok(built[0].endsWith(` && ${CHECK_WITHOUT_DEV} >/dev/null)`), built[0]);
});
