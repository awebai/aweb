import "../scripts/test-file-tmpdir.mjs";
// A test reaches no tmux server but its own file's (scripts/test-file-tmpdir.mjs): an agent's session
// lives on another, and a test that reaches it can end it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const FIRST = /^import "(?:\.\.\/)+scripts\/test-file-tmpdir\.mjs";\n/;

test("every test file starts by importing the guard, so one run alone has it too", () => {
  const unguarded = [];
  let seen = 0;
  for (const dir of ["test", "tests", "capabilities", "packages"]) {
    for (const entry of readdirSync(join(ROOT, dir), { recursive: true })) {
      if (entry.split(sep).includes("node_modules") || !/\.(test|integration)\.mjs$/.test(entry)) continue;
      seen++;
      if (!FIRST.test(readFileSync(join(ROOT, dir, entry), "utf8"))) unguarded.push(join(dir, entry));
    }
  }
  assert.ok(seen > 1000, `${seen} test files found`);
  assert.deepEqual(unguarded, [], 'the first line of a test file is import "../scripts/test-file-tmpdir.mjs"; from where it is');
});

const hasTmux = !spawnSync("tmux", ["-V"], { stdio: "ignore" }).error;

// No command here could harm a live server, were the guard to fail.
/** Run tmux with `args` from a file run alone, with node --test, in a session whose TMUX is `live`. */
function aloneRuns(t, args, env = {}) {
  const dir = mkdtempSync(join(tmpdir(), "alone-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "alone.test.mjs"), said = join(dir, "said.json");
  writeFileSync(file, `import ${JSON.stringify(join(ROOT, "scripts", "test-file-tmpdir.mjs"))};
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
const { status, stdout, stderr } = spawnSync("tmux", ${JSON.stringify(args)}, { encoding: "utf8", env: { ...process.env, ...${JSON.stringify(env)} } });
writeFileSync(${JSON.stringify(said)}, JSON.stringify({ status, stdout, stderr, own: process.env.TMPDIR, tmux: process.env.TMUX, pane: process.env.TMUX_PANE }));
`);
  // Not this file's own guard: the one the file run alone makes.
  const path = process.env.PATH.split(delimiter).filter((entry) => !/[/\\]ot-[^/\\]+[/\\]\d+\.bin$/.test(entry)).join(delimiter);
  const outer = { ...process.env, PATH: path, TMPDIR: "/tmp", TMUX: "/live/oats,1,0", TMUX_PANE: "%1" };
  delete outer.NODE_TEST_CONTEXT;
  const run = spawnSync(process.execPath, ["--test", file], { encoding: "utf8", env: outer });
  assert.equal(run.status, 0, `${run.stdout}${run.stderr}`);
  return JSON.parse(readFileSync(said, "utf8"));
}

const live = `/tmp/tmux-${process.getuid()}/oats`;
for (const [what, args, env] of [
  ["a live server by its socket", ["-S", live, "list-sessions"]],
  ["the server of a session it runs in", ["list-sessions"], { TMUX: `${live},1,0` }],
  ["a named server, its TMUX_TMPDIR removed (tmux itself goes to /tmp)", ["-L", "oats", "list-sessions"], { TMUX_TMPDIR: "/tmp/removed-directory-of-a-test" }],
  ["a named server, with no TMUX_TMPDIR", ["-L", "oats", "list-sessions"], { TMUX_TMPDIR: "" }],
  ["a named server of another directory", ["-L", "oats", "list-sessions"], { TMUX_TMPDIR: "/tmp" }],
  ["a socket that climbs out of the directory", ["-L", "../../../x", "list-sessions"]],
  ["options run together", ["-L", "oats", `-uS${live}`, "list-sessions"]],
]) test(`tmux is refused: ${what}`, { skip: !hasTmux && "tmux is not installed" }, (t) => {
  const r = aloneRuns(t, args, env);
  assert.match(r.stderr, /^test tmux refused: /);
  assert.equal(r.status, 1);
});

test("tmux runs a server of the file's own, by name, as the kernel names it", { skip: !hasTmux && "tmux is not installed" }, (t) => {
  const r = aloneRuns(t, ["-L", "oats", "start-server", ";", "display-message", "-p", "#{socket_path}"]);
  assert.equal(r.stdout.trim(), `${r.own}/tmux-${process.getuid()}/oats`, r.stderr);
});

test("a file run alone inherits no tmux session", (t) => {
  const r = aloneRuns(t, ["-V"]);
  assert.deepEqual([r.tmux, r.pane], [undefined, undefined]);
});

test("a test file that uses the fixture and does not import the guard fails", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "alone-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "unguarded.test.mjs");
  writeFileSync(file, `import ${JSON.stringify(join(ROOT, "test", "helpers", "host-fixture.mjs"))};\n`);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const run = spawnSync(process.execPath, ["--test", file], { encoding: "utf8", env });
  assert.notEqual(run.status, 0);
  assert.match(run.stdout, /must import scripts\/test-file-tmpdir\.mjs/);
});
