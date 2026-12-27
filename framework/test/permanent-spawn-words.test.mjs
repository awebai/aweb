import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const LAUNCHER = fileURLToPath(new URL("../aweb-framework", import.meta.url));
const accepted = (...words) => JSON.parse(spawnSync(process.execPath, [LAUNCHER, "permanent-spawn-words", "librarian", "--team", "main", ...words], { encoding: "utf8" }).stdout).accepted;

test("the words of a permanent agent's spawn are judged before anything is made for it", () => {
  for (const words of [["--permanent", "a"], ["--permanent=a", "--harness", "codex"], ["--permanent", "a", "--runtime", "pi"], ["--permanent", "a", "--runtime=pi", "--harness", "pi"], ["--permanent", "a", "count the oats"]]) assert.equal(accepted(...words), true, words.join(" "));
  for (const words of [["--permanent", "a", "--help"], ["--permanent", "a", "-h"], ["--permanent", "a", "--no-launch"], ["--permanent", "a", "--name", "b"], ["--permanent", "a", "--purpose=b"],
    ["--permanent", "a", "--permanent", "b"], ["--permanent"], ["--permanent", "a", "--base"], ["--permanent", "a", "--harness", "none"], ["--permanent", "a", "--runtime", "none"], ["--permanent", "a", "--harness"], ["--permanent", "a", "--runtime", "pi", "--harness", "codex"], ["--permanent", "a", "--unknown"], ["--permanent", "a", "one", "two"], ["--permanent", "a", "one", "--task", "two"], ["--permanent", "a", "--server", "far"]]) assert.equal(accepted(...words), false, words.join(" "));
});
