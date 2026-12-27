import "../scripts/test-file-tmpdir.mjs";
// lib/programs.mjs, the seats of programs that are no agents (the repository's docs/program-seats.md): what `aweb
// program add|list|remove` refuse, and what a run that was killed before the seat's first step leaves. What needs
// the services is in cli/go/aweb/cmd/aweb/program_seat_stack_test.go.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquireDirLock } from "../lib/dir-lock.mjs";
import { addProgram, listPrograms, removeProgram } from "../lib/programs.mjs";

function organisation(t, teams = ["main"]) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "aweb-programs-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nteams:\n${["admin", ...teams].map((name) => `  ${name}:\n    souls: []\n`).join("")}`);
  return { dir, programs: join(dir, "programs") };
}
const refuses = (code, says) => (e) => { assert.equal(e.code, code, e.message); assert.match(e.message, says); return true; };
/** The file by which aweb knows the folder as its own. */
const ours = (programs) => writeFileSync(join(programs, ".gitignore"), "# aweb keeps the seats of programs here (aweb program add). Their keys never go into Git.\n*\n");
const put = (path, value) => writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value), { mode: 0o600 });
/** A program's folder as a run left it: its record, and the mark `state` when it got that far. */
function left(programs, name, { state, receipt = {} } = {}) {
  const home = join(programs, name);
  mkdirSync(join(home, ".aweb-standing-seat"), { recursive: true, mode: 0o700 });
  put(join(home, "seat.json"), { v: 1, name, team: { name: "main", id: "main:acme.example" }, person: "did:aw:person", settings: {}, receipt });
  if (state) put(join(home, ".aweb-standing-seat", "program.json"), { v: 1, name, team: "main:acme.example", person: "did:aw:person", state });
  return home;
}

test("a command that cannot say which team refuses before it writes anything", (t) => {
  const { dir, programs } = organisation(t, ["main", "other"]);
  assert.throws(() => addProgram({ dir, name: "reminders" }), refuses("E_BAD_ARGS", /--team: main, other/));
  assert.throws(() => addProgram({ dir, name: "reminders", team: "admin" }), refuses("E_TEAM_NOT_ELIGIBLE", /admin/));
  assert.throws(() => addProgram({ dir, name: "reminders", team: "third" }), refuses("E_TEAM_UNKNOWN", /third/));
  assert.throws(() => addProgram({ dir, name: "../reminders", team: "main" }), (e) => /^E_/.test(e.code));
  assert.throws(() => removeProgram({ dir, name: "../programs" }), (e) => /^E_/.test(e.code));
  assert.throws(() => removeProgram({ dir, name: "reminders" }), refuses("E_PROGRAM_UNKNOWN", /reminders/));
  assert.deepEqual(listPrograms({ dir }), { programs: [] });
  assert.equal(existsSync(programs), false);
});

test("a folder programs/ with somebody's own files is left as it is", (t) => {
  for (const [name, text] of [["backup.sh", "#!/bin/sh\n"], [".gitignore", "*.log\n"]]) {
    const { dir, programs } = organisation(t);
    mkdirSync(programs);
    writeFileSync(join(programs, name), text);
    assert.throws(() => addProgram({ dir, name: "reminders", team: "main" }), refuses("E_PROGRAMS_FOLDER", /aweb keeps the seats of programs there/));
    assert.deepEqual(readdirSync(programs), [name]);
    assert.equal(readFileSync(join(programs, name), "utf8"), text);
  }
  const { dir, programs } = organisation(t);
  writeFileSync(programs, "a file\n");
  assert.throws(() => addProgram({ dir, name: "reminders", team: "main" }), refuses("E_PROGRAMS_FOLDER", /not a directory/));
});

test("the list says how far each seat is, and what it cannot read", (t) => {
  const { dir, programs } = organisation(t);
  for (const state of ["ready", "making", "removing"]) left(programs, state, { state });
  left(programs, "unmarked");
  mkdirSync(join(programs, "empty"));
  mkdirSync(join(programs, "strange"));
  writeFileSync(join(programs, "strange", "notes.txt"), "mine\n");
  const { programs: rows } = listPrograms({ dir });
  assert.deepEqual(rows.map(({ name, state }) => [name, state]), [["empty", "making"], ["making", "making"], ["ready", "ready"], ["removing", "removing"], ["strange", "unreadable"], ["unmarked", "making"]]);
  assert.deepEqual(rows[2], { name: "ready", team: "main", team_id: "main:acme.example", person: "did:aw:person", added_by_agent: null, state: "ready", home: join(programs, "ready") });
  // A folder that aweb did not make is never deleted.
  assert.throws(() => removeProgram({ dir, name: "strange" }), refuses("E_PROGRAM_HALF_MADE", /strange/));
  ours(programs);
  assert.throws(() => addProgram({ dir, name: "strange", team: "main" }), refuses("E_PROGRAM_HALF_MADE", /strange/));
  assert.equal(readFileSync(join(programs, "strange", "notes.txt"), "utf8"), "mine\n");
});

test("what a run left before its first step is removed, with no service to ask", (t) => {
  const { dir, programs } = organisation(t);
  mkdirSync(join(programs, "empty"), { recursive: true });
  writeFileSync(join(programs, "empty", ".tmp.123"), "half a record");
  assert.deepEqual(removeProgram({ dir, name: "empty" }), { status: "removed", name: "empty", home: join(programs, "empty") });
  const home = left(programs, "recorded");
  rmSync(join(home, ".aweb-standing-seat"), { recursive: true });
  assert.equal(removeProgram({ dir, name: "recorded" }).status, "removed");
  assert.deepEqual(readdirSync(programs), []);
});

test("what a killed run left while it deleted a folder is no program, and goes with the next command of the name", (t) => {
  const { dir, programs } = organisation(t);
  const rest = join(programs, ".reminders.deleted");
  const leave = () => { mkdirSync(join(rest, ".aweb-standing-seat"), { recursive: true }); put(join(rest, ".aweb-standing-seat", "signing.key"), "invented"); };
  mkdirSync(programs, { mode: 0o700 });
  ours(programs);
  leave();
  assert.deepEqual(listPrograms({ dir }), { programs: [] });
  assert.equal(removeProgram({ dir, name: "reminders" }).status, "removed");
  assert.equal(existsSync(rest), false);
  assert.throws(() => removeProgram({ dir, name: "reminders" }), refuses("E_PROGRAM_UNKNOWN", /reminders/));
  leave();
  // This add goes on to ask the client, which a test of the framework alone has not.
  assert.throws(() => addProgram({ dir, name: "reminders" }), refuses("E_BAD_ARGS", /through aweb/));
  assert.deepEqual(readdirSync(programs), [".gitignore"]);
});

test("a name that reads as an agent's is refused", (t) => {
  const { dir, programs } = organisation(t);
  writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example
teams:
  admin: {}
  main:
    souls: [reviewer, acme/Planner]
    permanent-agents:
      helpdesk: { soul: reviewer, owner: did:aw:3tNGh9acNPHu9fAuNPCJQbFmDb6T }
  other:
    souls: [night-watch]
`);
  for (const [name, agent] of [["reviewer", "reviewer"], ["reviewer-daily", "reviewer"], ["planner", "Planner"], ["planner-2", "Planner"], ["helpdesk", "helpdesk"], ["helpdesk-mail", "helpdesk"], ["night-watch-1", "night-watch"]]) {
    assert.throws(() => addProgram({ dir, name, team: "main" }), refuses("E_INSTANCE_NAME_TAKEN", new RegExp(`${name} reads as the name of an agent: (main|other) lists ${agent} in aweb-org.yaml`)));
  }
  // The start of a word is not the name.
  for (const name of ["reviewers", "night", "night-reviewer"]) assert.throws(() => addProgram({ dir, name, team: "main" }), refuses("E_BAD_ARGS", /through aweb/));
  assert.deepEqual(readdirSync(programs), [".gitignore"]);
});

test("a seat that is there is answered as it is, and only in its own team", (t) => {
  const { dir, programs } = organisation(t, ["main", "other"]);
  mkdirSync(programs, { mode: 0o700 });
  ours(programs);
  const home = left(programs, "reminders", { state: "ready" });
  const seat = addProgram({ dir, name: "reminders" });
  assert.deepEqual(seat, { status: "exists", name: "reminders", team: "main", team_id: "main:acme.example", person: "did:aw:person", agent_type: "program", added_by_agent: null,
    home, identity_home: join(home, ".aweb-standing-seat"), key: join(home, ".aweb-standing-seat", "signing.key") });
  assert.throws(() => addProgram({ dir, name: "reminders", team: "other" }), refuses("E_INSTANCE_NAME_TAKEN", /main/));
  assert.equal(statSync(programs).mode & 0o777, 0o700);
});

test("two commands on one program do not run at once", (t) => {
  const { dir, programs } = organisation(t);
  left(programs, "reminders", { state: "ready" });
  ours(programs);
  const release = acquireDirLock(join(programs, ".reminders.lock"), { what: "aweb program remove reminders" });
  try {
    assert.throws(() => removeProgram({ dir, name: "reminders" }), refuses("E_PROGRAM_BUSY", /reminders/));
    assert.throws(() => addProgram({ dir, name: "reminders" }), refuses("E_PROGRAM_BUSY", /reminders/));
    assert.deepEqual(listPrograms({ dir }).programs.map(({ state }) => state), ["ready"]);
  } finally { release(); }
  assert.equal(addProgram({ dir, name: "reminders" }).status, "exists");
});
