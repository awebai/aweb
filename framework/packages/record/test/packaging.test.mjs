import "../../../scripts/test-file-tmpdir.mjs";
import { fixtureEnv } from "./fixture-env.mjs";
// Shippability: the packed tarball must install and run standalone,
// outside the monorepo, with no dependencies and no network.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { processStartToken, thisBoot } from "../lib/process-identity.mjs";

const PKG = dirname(dirname(fileURLToPath(import.meta.url)));

test("npm pack tarball installs and runs in a clean room", { timeout: 120_000 }, (t) => {
  const room = mkdtempSync(join(tmpdir(), "turn-record-cleanroom-"));
  t.after(() => rmSync(room, { recursive: true, force: true }));

  const tarball = execFileSync("npm", ["pack", "--pack-destination", room, PKG], {
    encoding: "utf8",
  })
    .trim()
    .split("\n")
    .pop();
  execFileSync(
    "npm",
    ["install", "--no-audit", "--no-fund", "--prefix", room, join(room, tarball)],
    { encoding: "utf8" },
  );

  const bin = join(room, "node_modules", ".bin", "turn-record");
  const run = (args, extraEnv = {}) =>
    spawnSync(bin, args, {
      encoding: "utf8",
      env: { ...fixtureEnv(), HOME: room, TURN_RECORD_ROOT: join(room, "record"), ...extraEnv },
    });

  const help = run([]);
  assert.equal(help.status, 0);
  assert.match(help.stderr, /usage: turn-record/);

  const status = run(["capture", "--status", "--owner", "cleanroom"]);
  assert.equal(status.status, 0, status.stderr);
  assert.match(status.stdout, /owner: cleanroom/);

  const usage = run(["recall"]);
  assert.equal(usage.status, 2, "recall with no query exits 2 with usage");
  assert.match(usage.stderr, /usage: recall/);

  // --- the capture lock, judged as inside an oats install ------------------

  // A lock taken in another boot is its holder's no longer, though its pid (this test's) is alive
  // with the recorded start: the pass reclaims it and runs.
  const captureLock = join(room, "record", ".capture.lock");
  mkdirSync(captureLock, { recursive: true });
  mkdirSync(join(room, ".claude", "projects"), { recursive: true });
  writeFileSync(join(captureLock, "owner.json"), JSON.stringify({ pid: process.pid, nonce: "another-run", startedAt: "2026-10-01T00:00:00.000Z",
    host: hostname(), bootId: `another-boot-than-${thisBoot()}`, processStart: processStartToken(process.pid) }));
  const pass = run(["capture", "--sessions-only", "--owner", "cleanroom"]);
  assert.equal(pass.status, 0, pass.stderr + pass.stdout);
  assert.match(pass.stderr, new RegExp(`capture: reclaimed .*\\.capture\\.lock from pid ${process.pid}, which died`));
  assert.doesNotMatch(pass.stdout + pass.stderr, /another pass holds/);
  assert.equal(existsSync(captureLock), false, "the pass ran and released");
});
