import "../scripts/test-file-tmpdir.mjs";
// Which organisation directories the host timer ticks (lib/org-tick.mjs, docs/schedules.md "An
// organisation's machine"): aweb machine add registers the organisation's directory whose aweb-local.yaml
// names this machine and installs the timer; a directory that names no machine any more leaves the registry at
// the next tick, unless one of its jobs holds a slot; the timer goes once no directory is registered. HOME and
// OATS_HOME_DIR are this file's own and the OS is a stub `exec`: the real timer is never touched.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
const { hostUnitPaths, renderLaunchdPlist, renderSystemdUnits, renewHostUnit } = await import("../lib/schedule-host.mjs");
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
  assert.match(said.reason, /machine: names this machine as <team>\/<machine>.*; run aweb machine add in your organization's directory/);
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

// From here on: entering the pair is for the whole process.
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

/** The timer's files as another version of aweb, or another program, wrote them. */
function writeUnit(values) {
  const p = hostUnitPaths();
  if (p.plist) return writeFileSync(p.plist, renderLaunchdPlist(values));
  const units = renderSystemdUnits(values);
  writeFileSync(p.service, units.service); writeFileSync(p.timer, units.timer);
}
const EARLIER = "/opt/aweb/0.1.10/framework/aweb-framework";
const command = () => readFileSync(commandFile(), "utf8");
/** `manager`, for a computer on which only the nodes in `works` start this version. */
function managerOf(works, more = () => undefined) {
  const m = manager();
  return { ...m, exec: (bin, args) => {
    if (args.at(-1) === "--version") { m.calls.push(`${bin} --version`); if (!works.includes(bin)) throw new Error("no such node"); return ""; }
    return more(bin, args) ?? m.exec(bin, args);
  } };
}
const changes = (m) => m.calls.filter((c) => /bootout|bootstrap|enable|disable|daemon-reload/.test(c));

test("an update's timer runs the new version, with the PATH and the node it had, and a second time nothing happens", () => {
  clear();
  const m = managerOf([process.execPath]);
  const org = organisation(NAMED);
  T.tickOrganisation(org, { exec: m.exec });
  // The operator's tools are on the timer's PATH, and not where the update runs.
  writeUnit({ node: process.execPath, oatsBin: EARLIER, path: "/Users/alex/tools/bin:/usr/bin:/bin", oatsHomeDir: process.env.OATS_HOME_DIR });
  const PATH = process.env.PATH;
  process.env.PATH = "/usr/bin:/bin";
  try {
    assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: true, active: true, warnings: [] });
    assert.doesNotMatch(command(), /0\.1\.10/);
    assert.match(command(), /aweb-framework/);
    assert.match(command(), /\/Users\/alex\/tools\/bin:\/usr\/bin:\/bin["<]/, "its PATH stays as it was");
    assert.ok(command().includes(process.execPath));
    assert.equal(m.loaded(), true);
    m.calls.length = 0;
    assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: false, active: true, warnings: [] });
    assert.deepEqual(changes(m), [], "the same timer is not loaded again");
  } finally { process.env.PATH = PATH; }
});

test("a timer that was turned off names the new version after an update, and stays off", () => {
  const m = managerOf([process.execPath]);
  const earlier = { node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin", oatsHomeDir: process.env.OATS_HOME_DIR };
  writeUnit(earlier);
  assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: true, active: false, warnings: [] });
  assert.doesNotMatch(command(), /0\.1\.10/);
  assert.equal(m.loaded(), false);
  // The same under systemd and launchd, whatever this computer has.
  for (const os of ["linux", "darwin"]) {
    const unitDir = join(base, `off-${os}`), off = manager(), p = hostUnitPaths(os, { unitDir });
    mkdirSync(unitDir);
    if (p.plist) writeFileSync(p.plist, renderLaunchdPlist(earlier));
    else { const units = renderSystemdUnits(earlier); writeFileSync(p.service, units.service); writeFileSync(p.timer, units.timer); }
    const exec = (bin, args) => (args.at(-1) === "--version" ? "" : off.exec(bin, args));
    assert.deepEqual(renewHostUnit({ exec, os, unitDir }), { renewed: true, active: false, warnings: [] }, os);
    assert.doesNotMatch(readFileSync(p.plist ?? p.service, "utf8"), /0\.1\.10/, os);
    assert.equal(off.loaded(), false, os);
    assert.deepEqual(off.calls.filter((c) => /bootstrap|enable|restart|start /.test(c)), [], os);
  }
});

test("a node that can't run the new version is replaced", () => {
  const m = managerOf([]);
  writeUnit({ node: "/gone/node/bin/node", oatsBin: EARLIER, path: "/ada/tools:/usr/bin:/bin", oatsHomeDir: process.env.OATS_HOME_DIR });
  const node = join(base, "new-node", "bin", "node"), PATH = process.env.PATH;
  mkdirSync(join(node, ".."), { recursive: true });
  symlinkSync(process.execPath, node);
  process.env.PATH = `${join(node, "..")}:${PATH}`;
  try { assert.equal(T.renewTick({ exec: m.exec }).renewed, true); } finally { process.env.PATH = PATH; }
  assert.doesNotMatch(command(), /\/gone\/node\/bin\/node/);
  // What the timer starts finds the new node by name; the entries that were there stay.
  const [, path] = /PATH(?:=|<\/key><string>)([^"<]*)/.exec(command()), entries = path.split(":");
  assert.ok(existsSync(join(entries[0], "node")), path);
  for (const entry of ["/ada/tools", "/usr/bin", "/bin"]) assert.ok(entries.includes(entry), path);
});

test("an update makes no timer, and leaves one alone that isn't aweb's or runs no directory", () => {
  const m = managerOf([process.execPath]);
  const theirs = { node: process.execPath, oatsBin: "/opt/oats/bin/oats.mjs", path: "/usr/bin:/bin", oatsHomeDir: process.env.OATS_HOME_DIR };
  writeUnit(theirs);
  assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: false, warnings: [] });
  assert.match(command(), /\/opt\/oats\/bin\/oats\.mjs/);
  writeUnit({ ...theirs, oatsBin: EARLIER });
  clear();
  assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: false, warnings: [] }, "no directory is registered");
  assert.match(command(), /0\.1\.10/);
  const org = organisation(NAMED);
  registerWorkspace(org);
  for (const f of new Set([unitFile(), commandFile()])) rmSync(f);
  assert.deepEqual(T.renewTick({ exec: m.exec }), { renewed: false, warnings: [] });
  assert.equal(existsSync(unitFile()), false, "a timer that was taken away stays away");
  assert.deepEqual(m.calls, []);
});

test("a timer that can't be renewed says why, and in which directory machine add installs it", () => {
  const [org] = readRegistry().workspaces;
  let refuses = false;
  const refusing = managerOf([process.execPath], (bin, args) => { if (refuses && (args.includes("daemon-reload") || args[0] === "bootstrap")) throw Object.assign(new Error("refused"), { stderr: "not today" }); });
  // The timer is on.
  if (hostUnitPaths().plist) refusing.exec("launchctl", ["bootstrap"]); else refusing.exec("systemctl", ["--user", "enable"]);
  refuses = true;
  writeUnit({ node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin", oatsHomeDir: process.env.OATS_HOME_DIR });
  const said = T.renewTick({ exec: refusing.exec });
  assert.equal(said.renewed, false);
  assert.match(said.failed, /not today/);
  assert.deepEqual(said.organisations, [org]);
  // Another list of directories than this terminal's.
  writeUnit({ node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin", oatsHomeDir: "/elsewhere" });
  assert.match(T.renewTick({ exec: refusing.exec }).failed, /the timer runs with OATS_HOME_DIR=\/elsewhere/);
  assert.match(command(), /0\.1\.10/);
});

test("on a Mac the timer is loaded again once launchd has let the running tick go", () => {
  const os = "darwin", unitDir = join(base, "agents");
  mkdirSync(unitDir);
  const { plist } = hostUnitPaths(os, { unitDir });
  writeFileSync(plist, renderLaunchdPlist({ node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin" }));
  const m = manager();
  m.exec("launchctl", ["bootstrap"]);
  let busy = 2;
  const exec = (bin, args) => { if (args[0] === "bootstrap" && busy-- > 0) throw Object.assign(new Error("5"), { stderr: "Bootstrap failed: 5: Input/output error" }); return args.at(-1) === "--version" ? "" : m.exec(bin, args); };
  assert.equal(renewHostUnit({ exec, os, unitDir }).renewed, true);
  assert.equal(m.loaded(), true);
});

test("a timer that launchd refused after the update let it go is on again with the next install", () => {
  const os = "darwin", unitDir = join(base, "refused"), m = manager();
  mkdirSync(unitDir);
  const { plist } = hostUnitPaths(os, { unitDir });
  writeFileSync(plist, renderLaunchdPlist({ node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin" }));
  m.exec("launchctl", ["bootstrap"]);
  let refuses = true;
  const exec = (bin, args) => { if (args[0] === "bootstrap" && refuses) throw Object.assign(new Error("5"), { stderr: "Input/output error" }); return args.at(-1) === "--version" ? "" : m.exec(bin, args); };
  assert.throws(() => renewHostUnit({ exec, os, unitDir }), /launchctl bootstrap failed/);
  assert.equal(m.loaded(), false);
  refuses = false;
  assert.equal(renewHostUnit({ exec, os, unitDir }).active, true);
  assert.equal(m.loaded(), true);
  // From here on, off is the operator's; also where the login after a restart loaded it, and not an install.
  const operators = () => {
    m.exec("launchctl", ["bootout"]);
    assert.deepEqual(renewHostUnit({ exec, os, unitDir }), { renewed: false, active: false, warnings: [] });
    assert.equal(m.loaded(), false);
  };
  operators();
  writeFileSync(plist, renderLaunchdPlist({ node: process.execPath, oatsBin: EARLIER, path: "/usr/bin:/bin" }));
  m.exec("launchctl", ["bootstrap"]);
  refuses = true;
  assert.throws(() => renewHostUnit({ exec, os, unitDir }), /launchctl bootstrap failed/);
  m.exec("launchctl", ["bootstrap"]);
  assert.deepEqual(renewHostUnit({ exec, os, unitDir }), { renewed: false, active: true, warnings: [] });
  operators();
});
