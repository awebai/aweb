import "../scripts/test-file-tmpdir.mjs";
/** One selector for where the remote cache lives (lib/remote.mjs remoteCacheDirOf): OATS_REMOTE_CACHE, resolved
 *  against the working directory, when it is set and not empty; else undefined, which the remote takes as its
 *  default root. Startup (bin/oats.mjs) and the reader (lib/reader.mjs) both use it, and nothing else reads the
 *  variable. */
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { remoteCacheDirIsRelative, remoteCacheDirOf } from "../lib/remote.mjs";

test("remoteCacheDirOf: unset or empty is undefined (the default root); a set value is resolved, absolute or relative", () => {
  assert.equal(remoteCacheDirOf({}), undefined);
  assert.equal(remoteCacheDirOf({ OATS_REMOTE_CACHE: "" }), undefined);
  assert.equal(remoteCacheDirOf({ OATS_REMOTE_CACHE: "/var/cache/oats" }), "/var/cache/oats");
  assert.equal(remoteCacheDirOf({ OATS_REMOTE_CACHE: "/var/cache/oats/../oats2/" }), "/var/cache/oats2");
  assert.equal(remoteCacheDirOf({ OATS_REMOTE_CACHE: "rel/cache" }), resolve("rel/cache"));
});

test("remoteCacheDirIsRelative: only a set, non-empty value that is not absolute (the one remoteCacheDirOf resolves against the working directory)", () => {
  assert.equal(remoteCacheDirIsRelative({}), false);
  assert.equal(remoteCacheDirIsRelative({ OATS_REMOTE_CACHE: "" }), false);
  assert.equal(remoteCacheDirIsRelative({ OATS_REMOTE_CACHE: "/var/cache/oats" }), false);
  assert.equal(remoteCacheDirIsRelative({ OATS_REMOTE_CACHE: "rel/cache" }), true);
  assert.equal(remoteCacheDirIsRelative({ OATS_REMOTE_CACHE: "./cache" }), true);
});

test("remoteCacheDirOf is the only reader of OATS_REMOTE_CACHE in lib/ and bin/", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const files = [...readdirSync(join(root, "lib")).filter((n) => n.endsWith(".mjs")).map((n) => join("lib", n)), join("bin", "oats.mjs")];
  const readers = files.filter((f) => /process\.env\.OATS_REMOTE_CACHE|env\.OATS_REMOTE_CACHE/.test(readFileSync(join(root, f), "utf8")));
  assert.deepEqual(readers, [join("lib", "remote.mjs")]);
});
