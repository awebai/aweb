import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// A test must never reach the developer's real identity or trust store. Agent
// seats export AWEB_IDENTITY_HOME, and config resolution honours it. A store
// that a test gives no writer is written by the aw on PATH, at the home
// directory's path. So every test file starts with an empty home and no aw; a
// test that needs one sets its own.
delete process.env.AWEB_IDENTITY_HOME;
process.env.HOME = process.env.USERPROFILE = mkdtempSync(join(tmpdir(), "channel-core-test-home-"));
delete process.env.XDG_CONFIG_HOME;
process.env.AW_BIN = join(process.env.HOME, "no-aw");
