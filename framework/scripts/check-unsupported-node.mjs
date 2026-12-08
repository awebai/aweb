// Run on a real Node in CI, without installing dependencies, at each side of each boundary of
// package.json's engines.node: `refuse` on a Node outside it, `accept` on one inside it.
//   refuse: every CLI path refuses before any command, compile-cache setup, install stamp or other
//           framework module can run; a module-load recorder shows that only bin/oats.mjs and its
//           Node check were loaded.
//   accept: the same check lets the normal entry answer `version --json`.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const expect = process.argv[2];
assert.ok(expect === "refuse" || expect === "accept", "usage: node scripts/check-unsupported-node.mjs refuse|accept");
const range = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).engines.node;
const cli = fileURLToPath(new URL("../bin/oats.mjs", import.meta.url));
const gate = fileURLToPath(new URL("../lib/node-version.mjs", import.meta.url));
const base = mkdtempSync(join(tmpdir(), "oats-unsupported-node-"));
const oatsHome = join(base, "oats-home");
const loaded = join(base, "loaded");
// Records the file of every module Node loads in the CLI's process, through a module hook registered
// before the CLI's first module (`--import`). It is outside the framework.
const recorder = join(base, "recorder.mjs");
// In-thread hooks (module.registerHooks) where the Node has them; module.register otherwise (Node 20,
// 22.12, 23.3), whose hooks run on their own thread.
const record = `(url) => { if (url.startsWith("file:")) appendFileSync(${JSON.stringify(loaded)}, url + "\\n"); }`;
writeFileSync(recorder, `import * as module from "node:module";
import { appendFileSync } from "node:fs";
const record = ${record};
if (typeof module.registerHooks === "function") module.registerHooks({ load(url, context, next) { record(url); return next(url, context); } });
else module.register("data:text/javascript," + encodeURIComponent(${JSON.stringify(`import { appendFileSync } from "node:fs";
const record = ${record};
export async function load(url, context, next) { record(url); return next(url, context); }`)}));
`);
const message = `oats needs Node.js ${range}; this is Node.js ${process.versions.node}`;
const run = (args) => {
  rmSync(loaded, { force: true });
  const child = spawnSync(process.execPath, ["--import", pathToFileURL(recorder).href, cli, ...args], {
    cwd: base, encoding: "utf8", timeout: 10000,
    env: { HOME: base, PATH: process.env.PATH, OATS_HOME_DIR: oatsHome },
  });
  const files = existsSync(loaded) ? readFileSync(loaded, "utf8").trim().split("\n").map((url) => fileURLToPath(url)) : [];
  return { ...child, files: [...new Set(files)].sort() };
};
try {
  if (expect === "refuse") {
    for (const args of [
      ["version", "--json"],
      ["status", "--json"], // The non-version hot-read form, before argv normalization.
      ["--json", "status"], // The flag also works anywhere in argv.
      ["reader", "--stdio", "--json"],
      ["fixture-capability", "ping", "--json"],
    ]) {
      const child = run(args);
      assert.equal(child.status, 1, JSON.stringify(child));
      assert.equal(child.stderr, "");
      // JSON.parse rejects multiple documents or any extra output on stdout.
      assert.deepEqual(JSON.parse(child.stdout), { schemaVersion: 1, ok: false, error: {
        code: "E_NODE_UNSUPPORTED", message,
        details: { found: process.versions.node, range },
      } });
      assert.deepEqual(child.files, [cli, gate].sort(), `no framework module but the check was loaded for ${args.join(" ")}`);
    }
    const plain = run(["version"]);
    assert.equal(plain.status, 1, JSON.stringify(plain));
    assert.equal(plain.stdout, "");
    assert.equal(plain.stderr, `${message}\n`);
    assert.deepEqual(plain.files, [cli, gate].sort());
    assert.equal(existsSync(oatsHome), false, "startup made no OATS home or compile cache");
    console.log(`Node ${process.versions.node}: version, hot read, reader, capability and plain refusals passed, with only the check loaded`);
  } else {
    const child = run(["version", "--json"]);
    assert.equal(child.status, 0, JSON.stringify(child));
    const answer = JSON.parse(child.stdout);
    assert.equal(answer.name, "@awebai/oats");
    assert.equal(answer.version, JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
    assert.ok(child.files.length > 2, "the accepted CLI goes on to load the framework");
    console.log(`Node ${process.versions.node}: inside ${range}, the normal entry answered version --json`);
  }
} finally {
  rmSync(base, { recursive: true, force: true });
}
