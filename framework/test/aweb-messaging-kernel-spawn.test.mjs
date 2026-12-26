import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging through the kernel's own spawn: the shipped capability directory, host settings in
// oats-local.yaml, the soul's default team mapped, and a stand-in client that answers the reads, the
// checks and every guarded effect. The spawn runs create, issuance, admission, activation, connect and,
// for a harness that loads no channel of aweb's, the wake registration, with their checks, and
// succeeds: the home holds the seat's whole start. A pi agent's launch loads aweb's pi extension instead.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { awebMessagingDeployment as deployment } from "./helpers/aweb-messaging-deployment.mjs";

test("the kernel's spawn of a Codex agent with aweb.messaging runs create, issuance, admission, activation, connect and the wake registration with their checks, and succeeds", (t) => {
  const { fx, host, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--harness", "codex", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const home = join(fx.root, "dev", "instances", "dev-seat");
  assert.ok(!existsSync(join(home, ".oats-rollback-incomplete.json")), "nothing is rolled back");

  // Every read, check and effect ran through the pinned client, in order; create, connect and the
  // wake registration name the seat home.
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.map((a) => { const at = a.findIndex((x) => ["id", "team", "wake"].includes(x)); return a.slice(at, at + 3).join(" "); }), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id team add-member", "id team fetch-cert", "team connect --team", "wake register --registration-json"]);
  const seatHome = join(realpathSync(home), ".aweb-standing-seat");
  assert.deepEqual(calls[3].slice(0, 2), ["--identity-home", seatHome]);
  assert.deepEqual(calls[11].slice(0, 2), ["--identity-home", seatHome]);
  const W = join(realpathSync(home), ".aweb-seat-binding-v1", "10-registration.json");
  assert.deepEqual(calls[12].slice(0, 4), ["wake", "register", "--registration-json", W]);
  assert.deepEqual(JSON.parse(readFileSync(W, "utf8")), { home: realpathSync(home), identity_home: seatHome, delivery: "session", runtime_delivery: "external-session", primary_identity_home: seatHome });

  // The home holds the seat's binding artifacts and every step's intent and result.
  const steps = ["01", "02", "03", "04", "05", "06", "07", "08", "09", "10"].flatMap((n) => [`${n}-intent.json`, `${n}-result.json`]);
  assert.deepEqual(readdirSync(join(home, ".aweb-seat-binding-v1")).sort(), [...steps, "03-request.json", "10-registration.json", "binding-before_create.json", "binding-resolve.json"].sort());
  const effect = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-intent.json"), "utf8"));
  const created = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-result.json"), "utf8"));
  assert.equal(created.attempt_key, effect.call.attempt_key);
  assert.deepEqual(created.seat, { did_key: "did:key:z6MkS" });
  assert.equal(JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "10-result.json"), "utf8")).status, "registered");

  // Its launch gives the agent what its instructions run the client with.
  assert.deepEqual(JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).launch.hooks.env, { AWEB_STANDING_CLIENT: join(host, "aweb"), AWEB_STANDING_IDENTITY_HOME: seatHome });

  // A later launch of it is the recorded one: the hook of every start changes nothing for it.
  const preview = fx.cli(["launch-config", "preview", "--home", home, "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(preview.status, 0, preview.stdout + preview.stderr);
  assert.match(preview.stdout, /AWEB_STANDING_IDENTITY_HOME/);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, calls.length, "it asked the client nothing");
});

test("the kernel's spawn of a pi agent with aweb.messaging ends its start at the connect, and its launch loads aweb's pi extension", (t) => {
  const { fx, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--harness", "pi", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const home = join(fx.root, "dev", "instances", "dev-seat");
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.filter((a) => a.includes("wake")), []);
  assert.equal(calls.at(-1).includes("connect"), true, JSON.stringify(calls.at(-1)));
  const { launch } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(launch.hooks.env.AWEB_DELIVERY, "channel");
  // The extension the launch names is the capability's copy, which the home carries.
  const [, extension] = /^--extension '(.+)'$/.exec(launch.hooks.launch.pi) || [];
  assert.ok(extension?.startsWith(realpathSync(home)) && existsSync(extension), launch.hooks.launch.pi);
});
