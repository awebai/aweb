import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's host settings: every key the seat binding reads from the machine, set only in
// the deployment's own oats-local.yaml, all present or none used (seat-binding r4 §2).
import test from "node:test";
import assert from "node:assert/strict";
import { HOST_SETTINGS, readHostSettings } from "../oats-package/capabilities/aweb-messaging/lib/settings.mjs";

const HASH = "a".repeat(64);
const complete = {
  enrollment_identity_home: "/srv/machine/.aweb-standing",
  enrollment_id: "did:aw:machine",
  enrollment_domain: "acme.com",
  enrollment_registry_url: "https://registry.acme.com",
  enrollment_person: "did:aw:person",
  enrollment_result: "/srv/machine/enrollment.json",
  enrollment_result_sha256: HASH,
  client_path: "/opt/aweb/bin/aweb",
  client_sha256: HASH,
  team_reader_home: "/srv/reader/.aweb-standing",
  team_admission_home: "/srv/owner/.aweb-standing",
  membership_handback: "/srv/machine/membership.json",
  membership_handback_sha256: HASH,
};
const hostOrigins = (settings) => Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));

// A hosted team admits through the service: the invitation file names the route in place of the
// team key owner's home.
const { team_admission_home: _owner, ...hosted0 } = complete;
const hosted = { ...hosted0, hosted_invitation_file: "/srv/machine/invitation" };

test("the host settings are exactly the binding's machine facts, with any one admission route and the owner's act", () => {
  assert.deepEqual([...HOST_SETTINGS].sort(), [...Object.keys(complete), "hosted_invitation_file", "team_admission_handoff", "team_founder_home", "team_key_holder", "owner_act_file", "requested_by"].sort());
});

test("a helper's starting agent is its seat home, which also reads its team", () => {
  const helper = { ...complete, team_reader_home: "/srv/agent/.aweb-standing-seat", requested_by: "/srv/agent/.aweb-standing-seat" };
  assert.deepEqual(readHostSettings(helper, hostOrigins(helper)), { ok: true, settings: helper });
  const elsewhere = { ...helper, team_reader_home: "/srv/reader/.aweb-standing" };
  assert.equal(readHostSettings(elsewhere, hostOrigins(elsewhere)).code, "seat_settings_invalid");
  const { team_reader_home: _reader, ...unread } = helper;
  assert.equal(readHostSettings(unread, hostOrigins(unread)).code, "seat_settings_invalid");
  const relative = { ...helper, team_reader_home: "agent/seat", requested_by: "agent/seat" };
  assert.equal(readHostSettings(relative, hostOrigins(relative)).code, "seat_settings_invalid");
});

test("a team whose key is held elsewhere admits by its hand-off directory, as the one route", () => {
  const handoff = { ...hosted0, team_admission_handoff: "/srv/machine/handoff" };
  assert.deepEqual(readHostSettings(handoff, hostOrigins(handoff)), { ok: true, settings: handoff });
  for (const other of [{ team_admission_home: "/srv/owner" }, { hosted_invitation_file: "/srv/machine/invitation" }]) {
    const both = { ...handoff, ...other };
    assert.equal(readHostSettings(both, hostOrigins(both)).code, "seat_settings_invalid");
  }
});

test("a founder home is the one route, and only the host may name it", () => {
  const founder = { ...hosted0, team_founder_home: "/srv/founder" };
  assert.deepEqual(readHostSettings(founder, hostOrigins(founder)), { ok: true, settings: founder });
  const both = { ...founder, team_admission_handoff: "/srv/machine/handoff" };
  assert.equal(readHostSettings(both, hostOrigins(both)).code, "seat_settings_invalid");
  for (const kind of ["workspace", "soul", "spawn"]) {
    assert.equal(readHostSettings(founder, { ...hostOrigins(founder), "/team_founder_home": { kind, at: "x" } }).code, "seat_settings_not_host");
  }
});

test("the key holder is the one route, and is only ever true", () => {
  const holder = { ...hosted0, team_key_holder: true };
  assert.deepEqual(readHostSettings(holder, hostOrigins(holder)), { ok: true, settings: holder });
  for (const wrong of [{ ...holder, team_founder_home: "/srv/founder" }, { ...holder, team_key_holder: "yes" }]) {
    assert.equal(readHostSettings(wrong, hostOrigins(wrong)).code, "seat_settings_invalid");
  }
});

test("a complete set from the host is read as it is", () => {
  assert.deepEqual(readHostSettings(complete, hostOrigins(complete)), { ok: true, settings: complete });
});

test("a partial set refuses and names every missing key", () => {
  const { enrollment_person, client_sha256, ...partial } = complete;
  const answer = readHostSettings(partial, hostOrigins(partial));
  assert.equal(answer.ok, false);
  assert.equal(answer.code, "seat_settings_incomplete");
  assert.match(answer.message, /client_sha256/);
  assert.match(answer.message, /enrollment_person/);
});

test("a key that did not come from the host refuses, whatever its value", () => {
  for (const kind of ["workspace", "soul", "spawn", "manifest-default", "anchor"]) {
    const origins = { ...hostOrigins(complete), "/team_admission_home": { kind, at: "x" } };
    const answer = readHostSettings(complete, origins);
    assert.equal(answer.ok, false, kind);
    assert.equal(answer.code, "seat_settings_not_host", kind);
    assert.match(answer.message, /team_admission_home/);
  }
});

test("a key with no recorded origin refuses", () => {
  const { "/client_path": _, ...origins } = hostOrigins(complete);
  assert.equal(readHostSettings(complete, origins).code, "seat_settings_not_host");
});

test("a path that is not absolute and clean refuses", () => {
  for (const bad of ["relative/aweb", "/opt/../aweb", "/opt/aweb/", ""]) {
    const settings = { ...complete, client_path: bad };
    const answer = readHostSettings(settings, hostOrigins(settings));
    assert.equal(answer.code, "seat_settings_invalid", bad);
    assert.match(answer.message, /client_path/);
  }
});

test("a digest that is not 64 lowercase hex refuses", () => {
  for (const bad of ["A".repeat(64), "a".repeat(63), `sha256-${HASH}`]) {
    const settings = { ...complete, enrollment_result_sha256: bad };
    assert.equal(readHostSettings(settings, hostOrigins(settings)).code, "seat_settings_invalid", bad);
  }
});

test("a setting that is not a key of the binding refuses", () => {
  const settings = { ...complete, seat_home: "/elsewhere" };
  const answer = readHostSettings(settings, hostOrigins(settings));
  assert.equal(answer.code, "seat_settings_invalid");
  assert.match(answer.message, /seat_home/);
});

test("a hosted set, with the invitation file and no admission home, is read as it is", () => {
  assert.deepEqual(readHostSettings(hosted, hostOrigins(hosted)), { ok: true, settings: hosted });
});

test("a set with no reader home is read as it is: the bound person reads the team", () => {
  const { team_reader_home: _reader, ...personRead } = hosted;
  assert.deepEqual(readHostSettings(personRead, hostOrigins(personRead)), { ok: true, settings: personRead });
});

test("a set that names both admission routes refuses", () => {
  const both = { ...complete, hosted_invitation_file: hosted.hosted_invitation_file };
  const answer = readHostSettings(both, hostOrigins(both));
  assert.equal(answer.code, "seat_settings_invalid");
  assert.match(answer.message, /team_admission_home/);
  assert.match(answer.message, /hosted_invitation_file/);
});

test("a set that names neither admission route refuses and names both", () => {
  const answer = readHostSettings(hosted0, hostOrigins(hosted0));
  assert.equal(answer.code, "seat_settings_incomplete");
  assert.match(answer.message, /team_admission_home/);
  assert.match(answer.message, /hosted_invitation_file/);
});

test("the invitation file must be an absolute, clean path from the host", () => {
  for (const bad of ["invitation", "/srv/../invitation", "/srv/invitation/"]) {
    const settings = { ...hosted, hosted_invitation_file: bad };
    const answer = readHostSettings(settings, hostOrigins(settings));
    assert.equal(answer.code, "seat_settings_invalid", bad);
    assert.match(answer.message, /hosted_invitation_file/);
  }
  const origins = { ...hostOrigins(hosted), "/hosted_invitation_file": { kind: "workspace", at: "x" } };
  assert.equal(readHostSettings(hosted, origins).code, "seat_settings_not_host");
});
