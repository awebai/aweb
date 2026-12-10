import "../scripts/test-file-tmpdir.mjs";
// The kernel's own interpreter for every Node child it starts (release-maintainer 40c641b2, 379fc95b,
// 36811f1a): one answer, kernelNode(), which is process.execPath when the native pair's launcher
// started this kernel, the inherited OATS_NODE_BIN when it is the very file running this kernel, and
// otherwise the stable-path rule. A stored hook command keeps its `node '<abs>' …` form; the leading
// `node` is the kernel's interpreter when the command runs.
//
// The pair flag is module state, so the tests that need it unset run before the one that sets it.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { enterFrameworkPair, isFrameworkPair } from "../lib/framework-pair.mjs";
import { hookCommandLine, kernelNode, resetKernelNode } from "../lib/stable-node.mjs";

const REAL_NODE = process.execPath;
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** A node of the test's own at an unstable path, and a directory whose `node` is a link to that same
 *  file: the rule, outside the pair, answers the link. */
function world(t) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "oats-interp-")));
  const saved = { execPath: process.execPath, PATH: process.env.PATH, OATS_NODE_BIN: process.env.OATS_NODE_BIN, OATS_INSTANCE_HOME: process.env.OATS_INSTANCE_HOME };
  t.after(() => {
    process.execPath = saved.execPath;
    for (const k of ["PATH", "OATS_NODE_BIN", "OATS_INSTANCE_HOME"]) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    resetKernelNode();
    rmSync(base, { recursive: true, force: true });
  });
  const node = join(base, "versions", "22.1.0", "bin", "node");
  mkdirSync(join(base, "versions", "22.1.0", "bin"), { recursive: true });
  writeFileSync(node, `#!/bin/sh\nexec ${shq(REAL_NODE)} "$@"\n`);
  chmodSync(node, 0o755);
  const linkDir = join(base, "links");
  mkdirSync(linkDir);
  symlinkSync(node, join(linkDir, "node"));
  process.execPath = node;
  process.env.PATH = `${linkDir}:/usr/bin:/bin`;
  delete process.env.OATS_NODE_BIN;
  delete process.env.OATS_INSTANCE_HOME;
  resetKernelNode();
  return { node, link: join(linkDir, "node") };
}

test("a stored hook command keeps its form; only its leading node is the kernel's interpreter", (t) => {
  const w = world(t);
  assert.equal(hookCommandLine("node '/h/.oats/modules/x/bin/x.mjs' spawn"), `${shq(w.link)} '/h/.oats/modules/x/bin/x.mjs' spawn`);
  assert.equal(hookCommandLine("bin/x.sh spawn"), "bin/x.sh spawn", "a command that does not start with node runs as written");
  assert.equal(hookCommandLine("nodejs '/a' spawn"), "nodejs '/a' spawn");
  assert.equal(hookCommandLine(" node '/a'"), " node '/a'", "only a command that starts with the word node");
});

test("outside the pair, with no OATS_NODE_BIN: the rule as before, the same-file link on PATH", (t) => {
  const w = world(t);
  assert.equal(isFrameworkPair(), false);
  assert.deepEqual(kernelNode(), { node: w.link });
});

test("an inherited OATS_NODE_BIN that is the file running this kernel is kept: no swap, no warning", (t) => {
  const w = world(t);
  process.env.OATS_NODE_BIN = w.node;
  resetKernelNode();
  assert.deepEqual(kernelNode(), { node: w.node });
});

test("an inherited OATS_NODE_BIN that is another file changes nothing: the rule as before", (t) => {
  const w = world(t);
  process.env.OATS_NODE_BIN = w.link;
  resetKernelNode();
  assert.deepEqual(kernelNode(), { node: w.link });
  process.env.OATS_NODE_BIN = "/usr/bin/false";
  resetKernelNode();
  assert.deepEqual(kernelNode(), { node: w.link });
});

test("under the pair: process.execPath as given, no link from PATH and no warning", (t) => {
  const w = world(t);
  enterFrameworkPair();
  assert.equal(isFrameworkPair(), true);
  resetKernelNode();
  assert.deepEqual(kernelNode(), { node: w.node });
  assert.equal(hookCommandLine("node '/a' spawn"), `${shq(w.node)} '/a' spawn`);
});
