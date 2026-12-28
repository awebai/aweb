import "../scripts/test-file-tmpdir.mjs";
// An agent made by this framework and started by a published one: what a person has after they go back to the
// release before. Its home keeps its own copy of aweb.messaging, so no later release mends what that copy answers.
// The older framework is the one that release 0.1.9 published, from its tag. The start is real, on a tmux server
// of the fixture's; the agent's program is a stand-in that records what it was started with.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as now from "../lib/core.mjs";
import { awebMessagingDeployment } from "./helpers/aweb-messaging-deployment.mjs";
import { leaveEnclosingInstance, waitUntil } from "./helpers/host-fixture.mjs";

const TAG = "aweb-v0.1.9";
const FRAMEWORK = fileURLToPath(new URL("..", import.meta.url));
const tagged = spawnSync("git", ["-C", FRAMEWORK, "rev-parse", "-q", "--verify", `${TAG}^{commit}`]).status === 0;

// The stand-in: it records its client, its home, its delivery and its arguments. Given aweb's channel as Claude is,
// it draws Claude's confirmation for it, which the framework answers.
const PROGRAM = String.raw`
const fs = require("node:fs"), at = process.env.OATS_INSTANCE_HOME + "/ran", args = process.argv.slice(2);
fs.writeFileSync(at + ".tmp", [process.env.AWEB_STANDING_CLIENT, process.env.AWEB_STANDING_IDENTITY_HOME, process.env.AWEB_DELIVERY, args.join(" ")].map((v) => v ?? "").join("\n"));
fs.renameSync(at + ".tmp", at);
setTimeout(() => {}, 600000);
const flag = args.indexOf("--dangerously-load-development-channels");
if (flag < 0) process.stdout.write("> ");
else {
  const cols = process.stdout.columns || 80;
  const wrap = (p) => { const rows = []; let row = ""; for (const w of p.split(" ")) { if (row && row.length + 1 + w.length > cols - 2) { rows.push("  " + row); row = w; } else row += (row ? " " : "") + w; } rows.push("  " + row); return rows; };
  const said = ["WARNING: Loading development channels",
    "--dangerously-load-development-channels is for local channel development only. Do not use this option to run channels you have downloaded off the internet.",
    "Please use --channels to run a list of approved channels.", "Channels: " + args[flag + 1],
    "\u276f 1. I am using this for local development", "  2. Exit", "Enter to confirm \u00b7 Esc to cancel"];
  process.stdout.write(["\u2500".repeat(cols), ...said.flatMap((p) => [...wrap(p), ""])].join("\n"));
  process.stdin.setRawMode(true); process.stdin.resume();
  process.stdin.on("data", (d) => { if (d.includes(13)) process.stdout.write("\x1b[2J\x1b[Hsession ready\n> "); });
}
`;

/** The framework at `TAG`, with this one's installed packages. */
async function published(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "aweb-0.1.9-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const archive = execFileSync("git", ["-C", join(FRAMEWORK, ".."), "archive", TAG, "framework"], { maxBuffer: 512 * 1024 * 1024 });
  execFileSync("tar", ["-x", "-C", dir], { input: archive });
  symlinkSync(join(FRAMEWORK, "node_modules"), join(dir, "framework", "node_modules"));
  return import(join(dir, "framework", "lib", "core.mjs"));
}

for (const harness of ["claude", "pi", "codex"]) {
  test(`a ${harness} agent made now keeps its client, its home and its way to hear under 0.1.9, and after`, { skip: tagged ? false : `needs the tag ${TAG}` }, async (t) => {
    const programs = realpathSync(mkdtempSync(join(tmpdir(), "aweb-program-")));
    t.after(() => rmSync(programs, { recursive: true, force: true }));
    const program = join(programs, harness);
    writeFileSync(program, `#!${process.execPath}\n${PROGRAM}`, { mode: 0o755 });
    const { fx, host, log } = awebMessagingDeployment(t, { "launch-configs": { quiet: { harness, executable: program } } });
    t.after(leaveEnclosingInstance(fx.base)); // this worker starts a tmux server: as no instance
    const made = fx.cli(["spawn", "dev", "--name", "dev-seat", "--launch-config", "quiet", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
    assert.equal(made.status, 0, made.stdout + made.stderr);
    const home = realpathSync(join(fx.root, "dev", "instances", "dev-seat"));
    const recorded = () => JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).launch.hooks;
    const { env, launch } = recorded();
    assert.deepEqual([env.AWEB_STANDING_CLIENT, env.AWEB_STANDING_IDENTITY_HOME], [join(host, "aweb"), join(home, ".aweb-standing-seat")]);
    assert.equal(Boolean(launch[harness]), harness !== "codex", "Claude and pi hear by aweb's own channel");

    const before = await published(t);
    for (const [release, core] of [["0.1.9", before], ["this one again", now], ["0.1.9 once more", before]]) {
      rmSync(join(home, "ran"), { force: true });
      rmSync(join(home, ".codex"), { recursive: true, force: true });
      await fx.inEnv(() => core.startInstanceSession(home));
      assert.ok(await waitUntil(() => existsSync(join(home, "ran")), `the agent's program runs under ${release}`));
      const [client, identity, delivery, args] = readFileSync(join(home, "ran"), "utf8").split("\n");
      assert.deepEqual([client, identity, delivery], [env.AWEB_STANDING_CLIENT, env.AWEB_STANDING_IDENTITY_HOME, env.AWEB_DELIVERY ?? ""], release);
      if (harness !== "codex") assert.match(args, harness === "claude" ? /aweb-channel-standing@inline/ : /--extension/, release);
      assert.deepEqual([recorded().env, recorded().launch], [env, launch], `recorded under ${release}`);
      // Codex gets its rules at every start, also where the hook runs under an earlier framework.
      if (harness === "codex") assert.match(readFileSync(join(home, ".codex/rules/aweb.rules"), "utf8"), new RegExp(`^prefix_rule\\(pattern = \\["${env.AWEB_STANDING_CLIENT.replaceAll(".", "\\.")}","mail","reply"\\]`, "m"), release);
      else assert.equal(existsSync(join(home, ".codex")), false, release);
      assert.equal((await fx.inEnv(() => core.stopInstanceSession(home, { graceMs: 5000 }))).stopped, true, release);
      await waitUntil(() => existsSync(join(home, ".oats-start-exited")), "its start wrapper to exit");
    }
  });
}
