import assert from "node:assert/strict";
import test from "node:test";
import { copyFileSync, mkdtempSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import awebPiExtension, { servesThisSeat } from "../src/index.ts";

// Pi loads the copy a seat's launcher names with --extension and every copy its
// own settings install. A seat has one stream, so only the copy the launcher
// chose (AWEB_STANDING_PI_EXTENSION) serves it; with none named, a copy serves.
test("only the copy of the extension the seat's launcher names serves the seat", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-standing-copy-"));
  const chosen = join(dir, "chosen.js"), installed = join(dir, "installed.js"), linked = join(dir, "linked.js");
  copyFileSync(fileURLToPath(new URL("../src/index.ts", import.meta.url)), chosen);
  copyFileSync(chosen, installed);
  symlinkSync(chosen, linked);
  const env = { AWEB_STANDING_PI_EXTENSION: chosen };
  assert.equal(servesThisSeat(env, pathToFileURL(chosen).href), true);
  assert.equal(servesThisSeat(env, pathToFileURL(linked).href), true, "the same file by another path");
  assert.equal(servesThisSeat(env, pathToFileURL(installed).href), false, "another copy, the same bytes");
  assert.equal(servesThisSeat({ AWEB_STANDING_PI_EXTENSION: join(dir, "gone.js") }, pathToFileURL(chosen).href), false);
  assert.equal(servesThisSeat({}, pathToFileURL(installed).href), true, "no launcher's choice: the copy serves");
});

test("a copy the launcher did not choose registers nothing with pi", () => {
  const saved = process.env.AWEB_STANDING_PI_EXTENSION;
  const events: string[] = [];
  const pi = { on: (event: string) => { events.push(event); }, sendMessage: () => {} };
  try {
    process.env.AWEB_STANDING_PI_EXTENSION = join(tmpdir(), "another-copy-of-pi-standing.js");
    awebPiExtension(pi as never);
    assert.deepEqual(events, []);
    process.env.AWEB_STANDING_PI_EXTENSION = fileURLToPath(new URL("../src/index.ts", import.meta.url));
    awebPiExtension(pi as never);
    assert.ok(events.includes("session_start"), events.join(","));
  } finally {
    if (saved === undefined) delete process.env.AWEB_STANDING_PI_EXTENSION;
    else process.env.AWEB_STANDING_PI_EXTENSION = saved;
  }
});
