import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SUPPORTED_NODE, nodeVersionFailure } from "../lib/node-version.mjs";

const RANGE = "^22.13.0 || >=23.4.0";

test("the startup check's range is package.json's engines.node, the one npm checks at install", () => {
  const { engines } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(engines.node, RANGE);
  assert.equal(SUPPORTED_NODE, engines.node);
});

test("a Node outside the supported range gets the complete early dispatch failure envelope, at each patch boundary", () => {
  for (const found of ["18.19.0", "20.19.0", "22.0.0", "22.12.0", "22.12.9", "23.0.0", "23.3.0", "23.3.9", "24.0.0-nightly20250101", "22", "x.y.z"]) {
    assert.deepEqual(nodeVersionFailure(found), {
      schemaVersion: 1, ok: false,
      error: {
        code: "E_NODE_UNSUPPORTED",
        message: `oats needs Node.js ${RANGE}; this is Node.js ${found}`,
        details: { found, range: RANGE },
      },
    }, found);
  }
});

test("a Node inside the supported range passes the startup check", () => {
  for (const found of ["22.13.0", "22.13.1", "22.20.0", "23.4.0", "23.11.1", "24.0.0", "26.14.0"]) {
    assert.equal(nodeVersionFailure(found), null, found);
  }
});

test("bin/oats.mjs loads no framework module before the check: its static imports are Node's own and the check's", () => {
  const source = readFileSync(new URL("../bin/oats.mjs", import.meta.url), "utf8");
  const head = source.slice(0, source.indexOf("const unsupportedNode = nodeVersionFailure(process.versions.node);"));
  assert.ok(head.length > 0, "the check is in bin/oats.mjs");
  const staticImports = [...source.matchAll(/^import\s[^;]*?from\s+"([^"]+)";$/gm)].map((m) => m[1]);
  assert.deepEqual(staticImports.filter((s) => !s.startsWith("node:")), ["../lib/node-version.mjs"]);
  const gate = readFileSync(new URL("../lib/node-version.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(gate, /^\s*import\b|\bimport\s*\(/m, "the check imports nothing");
});
