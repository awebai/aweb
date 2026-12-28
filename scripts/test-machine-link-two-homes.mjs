#!/usr/bin/env node
// `aweb machine app-link` as two machines run it (docs/machine-link.md), with a
// built release and nothing of this machine's own:
//
//   scripts/build-aweb-dev-pair.sh --version 0.0.0-dev.link --out <new folder>
//   node scripts/test-machine-link-two-homes.mjs <new folder>/stage/aweb
//
// Two homes stand for two machines. Each has a machine identity of invented
// keys, an organization's directory, and one agent that the release's own
// framework starts in tmux, with a program that only waits in the place of
// Claude. A server on this computer stands for the app's: it checks each
// report's signature and notes when it came. The run shows how long a change of
// an agent takes to arrive, and that a stopped service sends nothing.
//
// It asks no registry and no hosted service, and it ends all that it started.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { fixtureBase, fixtureEnv, noLoginShell, privateTmuxTmpdir, removeTmuxTmpdir } from "../framework/test/helpers/host-fixture.mjs";

assert.equal(process.argv.length, 3, "give the release's aweb: node scripts/test-machine-link-two-homes.mjs <folder>/stage/aweb");
const AWEB = realpathSync(resolve(process.argv[2]));
const OATS_PACKAGE = fileURLToPath(new URL("../framework/oats-package", import.meta.url));
const PATH_OF_REPORTS = "/machines/v1/agent-states";
const PREFIX = "aweb.machine-link.agent-states/1\n";

// ---- keys, as aweb writes them ------------------------------------------------------------------
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let number = BigInt(`0x${bytes.toString("hex")}`), text = "";
  for (; number > 0n; number /= 58n) text = ALPHABET[Number(number % 58n)] + text;
  for (const byte of bytes) { if (byte !== 0) break; text = `1${text}`; }
  return text;
}
function unbase58(text) {
  const number = [...text].reduce((sum, letter) => sum * 58n + BigInt(ALPHABET.indexOf(letter)), 0n).toString(16);
  return Buffer.from(number.padStart(number.length + (number.length % 2), "0"), "hex");
}
function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  return { privateKey, seed: privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32),
    did: `did:key:z${base58(Buffer.concat([Buffer.from([0xed, 0x01]), raw]))}`,
    id: `did:aw:${base58(createHash("sha256").update(raw).digest().subarray(0, 20))}` };
}
const publicKeyOf = (did) => createPublicKey({ format: "der", type: "spki",
  key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), unbase58(did.slice("did:key:z".length)).subarray(2)]) });
const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value !== null && typeof value === "object"
  ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}` : JSON.stringify(value);

const identity = (key, more = "") => `did: ${key.did}\n${more}custody: self\ncreated_at: "2026-12-12T09:27:36Z"\nregistry_operator_origin: ""\n`;
function privateFile(file, text) { mkdirSync(dirname(file), { recursive: true, mode: 0o700 }); writeFileSync(file, text, { mode: 0o600 }); }

/** The home of an added machine: its key and its chain, up to a person of acme.example. */
function machineIdentity(root) {
  const person = newKey(), machine = newKey();
  const certificate = (key, fields) => {
    const signed = { v: 1, type: "aweb.id-certificate", id: key.id, domain: "acme.example", issuer_key: person.did, issued_at: "2026-12-12T09:27:36Z", ...fields };
    return { certificate: signed, signature: sign(null, Buffer.from(`aweb.id-certificate/1\n${canonical(signed)}`), person.privateKey).toString("base64url") };
  };
  privateFile(join(root, "standing-home.json"), '{"type":"aweb-standing-home","version":1}\n');
  privateFile(join(root, "signing.key"), `-----BEGIN ED25519 PRIVATE KEY-----\n${machine.seed.toString("base64")}\n-----END ED25519 PRIVATE KEY-----\n`);
  privateFile(join(root, "identity.yaml"), identity(machine, `stable_id: ${machine.id}\nidentity_scope: global\nregistry_url: https://registry.example.com\n`));
  privateFile(join(root, "id-chain.json"), canonical({ v: 1, type: "aweb.id-chain", certificates: [
    certificate(person, { kind: "human", parent: { kind: "namespace", id: "acme.example" } }),
    certificate(machine, { kind: "agent", parent: { kind: "identity", id: person.id } })] }));
  return machine;
}

// ---- the stand-in for the app's server ----------------------------------------------------------
const reports = [];
const server = createServer((request, response) => {
  const chunks = [];
  request.on("data", (chunk) => chunks.push(chunk));
  request.on("end", () => {
    const at = Date.now();
    const { report, signature } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    const said = JSON.parse(report);
    const signed = verify(null, Buffer.from(PREFIX + report), publicKeyOf(said.machine.did_key), Buffer.from(signature, "base64"));
    reports.push({ at, signed: signed && request.method === "POST" && request.url === PATH_OF_REPORTS, ...said });
    // The shortest sign of life that a machine takes, so that this run is short.
    response.end('{"next_within": 5}');
  });
});
const of = (machine) => reports.filter((report) => report.machine.id === machine.key.id);
const states = (report) => report.agents.map((agent) => `${agent.name} ${agent.state}`).join(", ") || "no agent";

const started = Date.now();
const say = (text) => console.log(`${((Date.now() - started) / 1000).toFixed(1).padStart(6)} s  ${text}`);
async function until(done, what, seconds = 20) {
  const end = Date.now() + seconds * 1000;
  while (!done()) {
    assert.ok(Date.now() < end, `${what}: not within ${seconds} s`);
    await sleep(20);
  }
}

// ---- a machine ----------------------------------------------------------------------------------
const base = fixtureBase("link-");
const quietly = { env: { ...fixtureEnv(base), GIT_AUTHOR_NAME: "Test", GIT_AUTHOR_EMAIL: "test@acme.example", GIT_COMMITTER_NAME: "Test", GIT_COMMITTER_EMAIL: "test@acme.example" }, encoding: "utf8" };
const git = (cwd, ...args) => execFileSync("git", ["-c", "init.defaultBranch=main", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { cwd, ...quietly }).trim();
/** A bare repository of what `fill` writes. */
function repository(name, fill) {
  const bare = join(base, `${name}.git`), seed = join(base, name);
  mkdirSync(seed);
  git(base, "init", "-q", "--bare", bare);
  git(base, "init", "-q", seed);
  fill(seed);
  git(seed, "add", "-A"); git(seed, "commit", "-qm", name); git(seed, "push", "-q", bare, "HEAD:main");
  return { url: pathToFileURL(bare).href, commit: git(seed, "rev-parse", "HEAD") };
}
const souls = repository("souls", (seed) => {
  mkdirSync(join(seed, "souls", "helper"), { recursive: true });
  writeFileSync(join(seed, "souls", "helper", "soul.yaml"), "schemaVersion: 2\nname: helper\ndescription: Waits.\nwork: directory\nmessaging: none\nlaunch:\n  harness: claude\n  model: claude-test-1\n");
  writeFileSync(join(seed, "souls", "helper", "AGENTS.md"), "# helper\n");
});
const pack = repository("pack", (seed) => cpSync(OATS_PACKAGE, join(seed, "framework", "oats-package"), { recursive: true, verbatimSymlinks: true }));
writeFileSync(join(base, "catalog.json"), JSON.stringify({ packages: { "oats.framework": { url: pack.url, ref: "framework/v1.32.0", path: "framework/oats-package",
  pair: { version: `1.32.0+${pack.commit.slice(0, 12)}`, commit: pack.commit } } } }));

const machines = [];
function machineOf(name) {
  const root = join(base, name.toLowerCase()), home = join(root, "home"), dir = join(root, "acme"), bin = join(root, "bin");
  mkdirSync(dir, { recursive: true }); mkdirSync(bin);
  writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.url}]\nteams:\n  product: { souls: [helper] }\n`);
  writeFileSync(join(bin, "claude"), "#!/bin/sh\necho waiting\nexec sleep 600\n");
  chmodSync(join(bin, "claude"), 0o755);
  const machine = { name, dir, key: machineIdentity(join(home, ".config", "aw", "machine")), tmux: privateTmuxTmpdir() };
  machines.push(machine);
  machine.env = fixtureEnv(root, { extra: { OATS_HOME_DIR: join(root, "oats"), OATS_REMOTE_CACHE: join(root, "cache"), OATS_PACKAGE_CATALOG: join(base, "catalog.json"),
    TMUX_TMPDIR: machine.tmux, OATS_TEST_LOGIN_SHELL: noLoginShell(root) } });
  machine.env.PATH = `${bin}:${machine.env.PATH}`;
  return machine;
}
const aweb = (machine, ...args) => execFileSync(AWEB, args, { cwd: machine.dir, env: machine.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 });
function startAgent(machine, name) {
  aweb(machine, "spawn", "helper", "--team", "product", "--name", name);
  machine.agent = join(machine.dir, "agents", "helper", "instances", name);
  // The seat of an agent that is in no team here: only the public key is read.
  machine.agentKey = newKey();
  privateFile(join(machine.agent, ".aweb-standing-seat", "identity.yaml"), identity(machine.agentKey));
}
/** What the harness's own hook writes when a turn starts or ends. */
function turn(machine, event) {
  const file = join(machine.agent, ".oats", "turn.json");
  writeFileSync(`${file}.next`, JSON.stringify({ event, at: new Date().toISOString() }));
  renameSync(`${file}.next`, file);
}
function startLink(machine, app) {
  machine.said = "";
  machine.link = spawn(AWEB, ["machine", "app-link", "--app", app, "--name", machine.name], { cwd: machine.dir, env: machine.env, stdio: ["ignore", "pipe", "pipe"] });
  machine.ended = new Promise((resolve) => machine.link.once("exit", (code, signal) => resolve(code ?? signal)));
  for (const out of [machine.link.stdout, machine.link.stderr]) out.on("data", (chunk) => { machine.said += chunk; });
}
async function stopLink(machine) {
  machine.link.kill("SIGTERM");
  return await machine.ended;
}
const delays = [];
/** Makes a change on the machine and says how long its report took. */
async function change(machine, what, make, want) {
  const from = reports.length, at = Date.now();
  make();
  const made = Date.now();
  let arrived;
  await until(() => (arrived = reports.slice(from).find((report) => report.machine.id === machine.key.id && states(report) === want)), `${machine.name}: ${want}`);
  delays.push(arrived.at - at);
  say(`${machine.name}: ${what}: the server has "${want}" ${((arrived.at - at) / 1000).toFixed(1)} s after${made - at > 500 ? ` it began (${((made - at) / 1000).toFixed(1)} s are the command's own)` : ""}`);
}

let failed;
try {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const app = `http://127.0.0.1:${server.address().port}`;
  const office = machineOf("office"), laptop = machineOf("laptop");
  say(`release: ${aweb(office, "version").trim().split("\n")[0]}`);
  startAgent(office, "helper-one");
  startAgent(laptop, "helper-two");
  say("each machine has one agent; no service runs, and the server has no report");
  assert.equal(reports.length, 0);

  startLink(office, app); startLink(laptop, app);
  await until(() => of(office).length && of(laptop).length, "a first report of each machine");
  for (const machine of [office, laptop]) {
    const first = of(machine)[0];
    assert.deepEqual(first.machine, { id: machine.key.id, did_key: machine.key.did, domain: "acme.example", name: machine.name });
    assert.deepEqual(first.agents.map(({ name, agent, soul, harness, model }) => ({ name, agent, soul, harness, model })),
      [{ name: machine === office ? "helper-one" : "helper-two", agent: machine.agentKey.did, soul: "helper", harness: "claude", model: "claude-test-1" }]);
    say(`${machine.name}: the first report: "${states(first)}"`);
  }

  await change(office, "a turn starts", () => turn(office, "turn-start"), "helper-one working");
  await change(laptop, "a turn starts", () => turn(laptop, "turn-start"), "helper-two working");
  await change(office, "the turn ends", () => turn(office, "turn-end"), "helper-one idle");
  await change(laptop, "the agent is stopped", () => aweb(laptop, "stop", "helper-two"), "helper-two stopped");
  assert.equal(states(of(office).at(-1)), "helper-one idle", "a change on one machine is not one of the other");

  const quiet = of(office).length;
  await until(() => of(office).length >= quiet + 2, "two signs of life");
  const [last, before] = of(office).slice(-2).reverse();
  say(`office: with no change, a sign of life ${((last.at - before.at) / 1000).toFixed(1)} s after the one before (the server asked for 5 s)`);

  const end = await stopLink(office);
  await sleep(500); // for a report that was on its way
  const [stopped, other] = [of(office).length, of(laptop).length];
  turn(office, "turn-start");
  say(`office: the service is stopped (it ended with ${end}), and then a turn starts`);
  await sleep(12_000);
  assert.equal(of(office).length, stopped, "a stopped service sends nothing");
  assert.ok(of(laptop).length > other, "the other machine goes on");
  say(`office: ${of(office).length - stopped} reports in 12 s after the stop; laptop: ${of(laptop).length - other}`);

  startLink(office, app);
  await until(() => of(office).length > stopped, "a report of the service that runs again");
  assert.equal(states(of(office).at(-1)), "helper-one working");
  say('office: the service runs again, and its first report says "helper-one working"');

  assert.ok(reports.every((report) => report.signed), "each report is signed by the machine that it names");
  assert.ok(!JSON.stringify(reports).includes(base), "no report holds a path of the machine");
  say(`${reports.length} reports, each one signed by its machine; a change took ${(Math.min(...delays) / 1000).toFixed(1)} to ${(Math.max(...delays) / 1000).toFixed(1)} s`);
} catch (error) {
  failed = error;
} finally {
  for (const machine of machines) {
    if (machine.link && machine.link.exitCode === null && machine.link.signalCode === null) await stopLink(machine);
    if (failed) console.error(`${machine.name} said:\n${machine.said ?? "(nothing)"}`);
    removeTmuxTmpdir(machine.tmux);
  }
  server.close();
  server.closeAllConnections();
  rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
if (failed) {
  console.error(failed.stderr ? `${failed.message}\n${failed.stderr}` : failed);
  process.exitCode = 1;
}
