import "../scripts/test-file-tmpdir.mjs";
// Before an agent puts a repository on GitHub it lists what would go there: every file of every commit. The commands
// are taken from the instructions that the agents read, and run in a real repository.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const PACKAGE = fileURLToPath(new URL("../oats-package", import.meta.url));
const text = (path) => readFileSync(join(PACKAGE, path), "utf8");

/** A repository whose files each came by another way: a first commit, a branch, a merge, and one of those gone since;
 *  and one that Git is told to show no text of. */
function repository(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "what-goes-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { stdio: "pipe", encoding: "utf8" });
  const write = (path, body) => { mkdirSync(dirname(join(dir, path)), { recursive: true }); writeFileSync(join(dir, path), body); };
  git("init", "-q", "-b", "main");
  write("aweb-org.yaml", "organization: acme.test\n"); write(".gitattributes", "*.pem -diff\n"); write("a.pem", "-----BEGIN PRIVATE KEY----- 3\n"); git("add", "."); git("commit", "-qm", "first");
  git("switch", "-qc", "side"); write("on-a-branch", "a\n"); git("add", "."); git("commit", "-qm", "side");
  git("switch", "-q", "main"); write("on-main", "b\n"); git("add", "."); git("commit", "-qm", "main");
  git("merge", "-q", "--no-commit", "--no-ff", "side");
  write("with-the-merge", "-----BEGIN PRIVATE KEY-----\n"); write("gone/with-the-merge", "-----BEGIN PRIVATE KEY----- 2\n");
  git("add", "."); git("commit", "-qm", "merge");
  git("rm", "-q", "gone/with-the-merge"); git("commit", "-qm", "removed");
  return dir;
}
const ALL = [".gitattributes", "a.pem", "aweb-org.yaml", "gone/with-the-merge", "on-a-branch", "on-main", "with-the-merge"];
// In the C order: `sort` follows the machine's language.
const lines = (dir, command) => execFileSync("sh", ["-c", command], { cwd: dir, encoding: "utf8", env: { ...process.env, LC_ALL: "C", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } }).split("\n").filter(Boolean);

test("the aweb agent lists every file of every commit before the organisation's file goes to GitHub", (t) => {
  const said = text("souls/aweb-agent/AGENTS.md");
  const [, command] = /```sh\n\s*(\(git log --all [^\n]*sort -u)\n/.exec(said) ?? [];
  assert.ok(command, "the instructions have the command");
  assert.deepEqual(lines(repository(t), command), ALL);
});

test("the setup expert's searches of a repository's history read every commit", (t) => {
  const said = text("capabilities/oats-setup/skills/oats-setup-expert/SKILL.md"), dir = repository(t);
  const commands = [...said.matchAll(/(P='[^\n]* && )?git -C "<dir>" log --all [^`\n]*/g)].map(([command]) => command.replaceAll("<dir>", dir));
  assert.equal(commands.length, 3, commands.join("\n"));
  const names = commands.map((command) => [...new Set(lines(dir, command).filter((line) => !/^[0-9a-f]{7,40}$/.test(line)))].sort());
  const keys = ["a.pem", "gone/with-the-merge", "with-the-merge"];
  assert.deepEqual(names, [keys, ALL, keys]);
});
