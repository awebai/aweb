// aweb.messaging's readiness check: from configuration and local state only. Missing or wrong host
// settings, and a client whose bytes are not the pinned digest, are their own problems; while the
// native client offers no guarded connect, a complete configuration still reports that a seat
// cannot finish its start, as unavailable (no setting fixes it), so an operator learns before
// spawning that a spawn leaves a partial seat.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkReadiness } from "../oats-package/capabilities/aweb-messaging/lib/readiness.mjs";

const sha = (b) => createHash("sha256").update(b).digest("hex");
const request = (settings) => ({ schemaVersion: 1, phase: "check", slot: "messaging", capability: "aweb.messaging", settings, input: { context: { kind: "workspace" }, action: { kind: "readiness" } } });

function configured(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aweb-ready-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = (n, text) => { const p = join(root, n); writeFileSync(p, text); return [p, sha(text)]; };
  const [client, clientSha] = file("aweb", "#!/bin/sh\n");
  const [enr, enrSha] = file("enrollment.json", "{}\n");
  const [mem, memSha] = file("membership.json", "{}\n");
  const settings = {
    enrollment_identity_home: join(root, "m"), enrollment_id: "did:aw:m", enrollment_domain: "acme.com",
    enrollment_registry_url: "https://r.acme.com", enrollment_person: "did:aw:p", enrollment_result: enr, enrollment_result_sha256: enrSha,
    client_path: client, client_sha256: clientSha, team_reader_home: join(root, "r"), team_admission_home: join(root, "o"),
    membership_handback: mem, membership_handback_sha256: memSha,
  };
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  return { settings, env: { OATS_SETTINGS_ORIGINS: JSON.stringify(origins), OATS_DEFAULT_TEAM_ID: "crew:acme.com" }, client };
}

const envelope = (answer) => {
  assert.deepEqual(Object.keys(answer).sort(), ["capability", "ok", "phase", "result", "schemaVersion", "slot"]);
  assert.equal(answer.ok, true);
  return answer.result;
};

test("a complete configuration still cannot start a seat, and says why", (t) => {
  const c = configured(t);
  const result = envelope(checkReadiness(request(c.settings), c.env));
  assert.equal(result.status, "unavailable");
  assert.deepEqual(result.problems.map((p) => p.code), ["seat_effect_guard_unavailable"]);
  assert.match(result.problems[0].message, /^the seat stops before connect/);
  assert.match(result.problems[0].message, /has the machine issue its certificate/);
  assert.match(result.problems[0].message, /admits it to the team/);
  assert.match(result.problems[0].message, /installs its team certificate/);
  assert.match(result.problems[0].message, /partial/);
  assert.match(result.problems[0].message, /no setting changes this/i);
});

test("missing host settings are the problem, named", (t) => {
  const c = configured(t);
  delete c.settings.client_path;
  const result = envelope(checkReadiness(request(c.settings), c.env));
  assert.equal(result.status, "needs-configuration");
  assert.equal(result.problems[0].code, "seat_settings_incomplete");
  assert.match(result.problems[0].message, /client_path/);
});

test("a client that is not the pinned bytes is the problem", (t) => {
  const c = configured(t);
  writeFileSync(c.client, "swapped\n");
  const result = envelope(checkReadiness(request(c.settings), c.env));
  assert.equal(result.problems[0].code, "seat_client_mismatch");
});

test("an unmapped team is the problem", (t) => {
  const c = configured(t);
  const result = envelope(checkReadiness(request(c.settings), { ...c.env, OATS_DEFAULT_TEAM_ID: "" }));
  assert.equal(result.problems[0].code, "seat_team_unmapped");
});

test("a request that is not a readiness check is refused", (t) => {
  const c = configured(t);
  const answer = checkReadiness({ ...request(c.settings), phase: "bind" }, c.env);
  assert.equal(answer.ok, false);
  assert.equal(answer.error.code, "phase-not-supported");
});
