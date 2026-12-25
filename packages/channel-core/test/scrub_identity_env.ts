import { mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll } from "vitest";

// A test must never reach the developer's real identity or trust store. Agent
// seats export AWEB_IDENTITY_HOME, and config resolution honours it. A store
// that a test gives no writer is written by the aw on PATH, at the home
// directory's path. So every test file starts with an empty home and no aw; a
// test that needs one sets its own.
delete process.env.AWEB_IDENTITY_HOME;
// A test that starts go keeps the caches there are, and fills none in its home;
// one that starts docker finds its plugins.
process.env.GOPATH ||= join(homedir(), "go");
process.env.GOCACHE ||= process.platform === "darwin" ? join(homedir(), "Library", "Caches", "go-build")
  : join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "go-build");
process.env.DOCKER_CONFIG ||= join(homedir(), ".docker");
const home = mkdtempSync(join(tmpdir(), "channel-core-test-home-"));
process.env.HOME = process.env.USERPROFILE = home;
delete process.env.XDG_CONFIG_HOME;
process.env.AW_BIN = join(home, "no-aw");
afterAll(() => rmSync(home, { recursive: true, force: true }));
