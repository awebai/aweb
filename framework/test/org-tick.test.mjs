import "../scripts/test-file-tmpdir.mjs";
// Which organisation directories the host timer ticks (lib/org-tick.mjs, docs/schedules.md "An
// organisation's machine"): aweb machine add registers the organisation's directory whose aweb-local.yaml
// names this machine and installs the timer; a directory that names no machine any more leaves the registry at
// the next tick, unless one of its jobs holds a slot; the timer goes once no directory is registered. HOME and
// OATS_HOME_DIR are this file's own and the OS is a stub `exec`: the real timer is never touched.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const base = realpathSync(mkdtempSync(join(tmpdir(), "oats-org-tick-")));
process.env.OATS_HOME_DIR = join(base, "oats-home");
process.env.HOME = join(base, "home");
mkdirSync(process.env.HOME, { recursive: true });
delete process.env.OATS_INSTANCE_HOME;
const T = await import("../lib/org-tick.mjs");
const { namesNoMachine } = await import("../lib/org-machine.mjs");
const { readRegistry, registerWorkspace, unregisterWorkspace, tickHost } = await import("../lib/schedule.mjs");
const { hostUnitPaths } = await import("../lib/schedule-host.mjs");
const { enterFrameworkPair } = await import("../lib/framework-pair.mjs");
test.after(() => rmSync(base, { recursive: true, force: true }));

/** launchctl and systemctl as the timer asks them, loading and unloading one unit. */
function manager() {
  let loaded = false;
  const calls = [];
  const exec = (bin, args) => {
    calls.push([bin, ...args].join(" "));
    const [verb] = bin === "systemctl" ? args.slice(1) : args;
    if (verb === "print" || verb === "is-active") { if (loaded) return verb === "is-active" ? "active\n" : ""; throw Object.assign(new Error("not loaded"), { status: 113 }); }
    if (verb === "bootstrap" || verb === "enable") loaded = true;
    if (verb === "bootout" || verb === "disable") loaded = false;
    return "";
  };
  return { exec, calls, loaded: () => loaded };
}
// The unit that is installed: the plist on macOS, the timer under systemd.
const unitFile = () => { const p = hostUnitPaths(); return p.plist ?? p.timer; };
// The file that names the command the timer runs: the plist itself on macOS;
// under systemd the service the timer starts, whose ExecStart is the command
// (lib/schedule-host.mjs renderSystemdUnits).
const commandFile = () => { const p = hostUnitPaths(); return p.plist ?? p.service; };

let n = 0;
/** An organisation's checkout: its origin, aweb-org.yaml and, unless `local` is null, aweb-local.yaml. */
function organisation(local) {
  const dir = join(base, `org-${++n}`);
  mkdirSync(dir, { recursive: true });
  execFileSync("git", ["init", "-q", dir]);
  execFileSync("git", ["-C", dir, "remote", "add", "origin", "https://github.com/acme/org.git"]);
  writeFileSync(join(dir, "aweb-org.yaml"), "organization: acme.com\n");
  if (local !== null) writeFileSync(join(dir, "aweb-local.yaml"), local);
  return dir;
}
const NAMED = "organization: github.com/acme/org\nmachine: product/build-1\n";
const clear = () => { for (const w of readRegistry().workspaces) unregisterWorkspace(w); };

test("a directory says it is no machine only when its aweb-local.yaml is gone or has no machine:", () => {
  assert.equal(namesNoMachine(organisation(null)), true);
  assert.equal(namesNoMachine(organisation("organization: github.com/acme/org\n")), true);
  assert.equal(namesNoMachine(organisation(NAMED)), false);
  // What cannot be read says nothing either way: the directory stays until it is fixed.
  assert.equal(namesNoMachine(organisation("organization: [unclosed\n")), false);
  assert.equal(namesNoMachine(organisation("- a list\n")), false);
  const unreadable = organisation(null);
  mkdirSync(join(unreadable, "aweb-local.yaml"));
  assert.equal(namesNoMachine(unreadable), false);
});

test("machine add registers only an organisation's directory that names this machine, and installs the timer then", () => {
  clear();
  const m = manager();
  const elsewhere = T.tickOrganisation(join(base, "home"), { exec: m.exec });
  assert.deepEqual(elsewhere, { directory: null, machine: null, reason: T.ELSEWHERE });
  const unnamed = organisation("organization: github.com/acme/org\n");
  const said = T.tickOrganisation(unnamed, { exec: m.exec });
  assert.equal(said.machine, null);
  assert.match(said.reason, /machine: names this machine as <team>\/<machine>.*; run aweb machine add in your organisation's directory/);
  assert.deepEqual(m.calls, [], "nothing asked the OS");
  assert.equal(existsSync(unitFile()), false);
  assert.deepEqual(readRegistry().workspaces, []);

  const org = organisation(NAMED);
  mkdirSync(join(org, "agents"));
  const added = T.tickOrganisation(join(org, "agents"), { exec: m.exec });
  assert.equal(added.directory, org);
  assert.equal(added.machine, "product/build-1");
  assert.deepEqual(readRegistry().workspaces, [org]);
  assert.equal(m.loaded(), true);
  assert.match(readFileSync(commandFile(), "utf8"), /bin\/oats\.mjs/, "outside the native pair the unit runs bin/oats.mjs");

  // The timer stays while a directory is registered.
  assert.deepEqual(T.removeIdleTick({ exec: m.exec }), { removed: false, directories: [org] });
  assert.equal(existsSync(unitFile()), true);
  unregisterWorkspace(org);
  assert.deepEqual(T.removeIdleTick({ exec: m.exec }), { removed: true, directories: [] });
  assert.equal(existsSync(unitFile()), false);
  assert.equal(m.loaded(), false);
  assert.deepEqual(T.removeIdleTick({ exec: m.exec }), { removed: false, directories: [] }, "no timer: nothing to remove");
});

test("the tick drops a directory that names no machine, unless one of its jobs holds a slot", () => {
  clear();
  const gone = organisation("organization: github.com/acme/org\n");
  const held = organisation(null);
  mkdirSync(join(held, ".agents", "schedules", "locks", "nightly"), { recursive: true });
  const placed = organisation(NAMED);
  for (const w of [gone, held, placed]) registerWorkspace(w);

  const dry = tickHost({ dryRun: true });
  assert.deepEqual(dry.considered.filter((c) => c.action === "would-deregister").map((c) => c.workspace), [gone]);
  assert.deepEqual(readRegistry().workspaces, [gone, held, placed], "a dry run changes nothing");

  const ticked = tickHost({ io: { clock: Date.now } });
  assert.deepEqual(ticked.considered.filter((c) => c.action === "deregistered"), [{ workspace: gone, action: "deregistered", reason: "its aweb-local.yaml names no machine" }]);
  assert.deepEqual(readRegistry().workspaces, [held, placed]);

  rmSync(join(held, ".agents", "schedules", "locks", "nightly"), { recursive: true });
  tickHost({ io: { clock: Date.now } });
  assert.deepEqual(readRegistry().workspaces, [placed], "the slot freed, the next tick drops it");
});

// Last: entering the pair is for the whole process.
test("under the native pair the unit runs the pair's launcher", () => {
  clear();
  enterFrameworkPair();
  const m = manager();
  const org = organisation(NAMED);
  T.tickOrganisation(org, { exec: m.exec });
  const unit = readFileSync(commandFile(), "utf8");
  assert.match(unit, /aweb-framework/);
  assert.doesNotMatch(unit, /bin\/oats\.mjs/);
  unregisterWorkspace(org);
  T.removeIdleTick({ exec: m.exec });
});
