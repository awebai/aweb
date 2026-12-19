import "../scripts/test-file-tmpdir.mjs";
// `--max-age <seconds>` (feature observe-max-age; docs/desktop-cli-api.md "Observation reuse") over the
// Northwind fixture and the real CLI: which forms take it (one allow-list at dispatch, every other form
// refused with an exact E_BAD_ARGS message before anything is read or written), the values it takes, the
// `observation` block it adds (absent without the flag; `--max-age 0` is live; the OLDEST head used
// wins), the boundary, and the feature/help surface.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import YAML from "yaml";
import { buildNorthwind, moveMember } from "./fixtures/northwind/build.mjs";
import { privateTmuxTmpdir, removeTmuxTmpdir } from "./helpers/host-fixture.mjs";
import { inertHarnessPath } from "./helpers/runtime-stub.mjs";

const CLI = resolve(new URL("../bin/oats.mjs", import.meta.url).pathname);
const READS = "status, workspace status, souls, capabilities, capabilities show, inspect --soul|--home, spawn --preview, spawn --expect-decision <revision>, trigger poll, and the read forms of teams and soul teams";
const refusedBy = (form) => `--max-age is not accepted by \`oats ${form}\`: only the read verbs and a preview-bound spawn apply reuse observations (${READS})`;
const SPAWN_APPLY_REFUSAL = "--max-age is not accepted by `oats spawn` without --expect-decision: a spawn apply reuses observations only with --expect-decision <revision>, which binds it to the decision a preview showed";

let base, fx, dep, env, home, tmuxTmpdir;
const cache = () => join(base, "cache");
const observed = () => join(cache(), ".observed");
function oats(args, { cwd = dep } = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env, maxBuffer: 64 * 1024 * 1024 });
}
const json = (r) => { assert.equal(r.status, 0, `exit 0\n${r.stdout.slice(0, 2000)}\n${r.stderr.slice(0, 2000)}`); return JSON.parse(r.stdout); };
const observationOf = (doc) => doc.observation ?? doc.result?.observation;
const records = () => readdirSync(observed()).map((f) => ({ file: join(observed(), f), ...JSON.parse(readFileSync(join(observed(), f), "utf8")) }));
const recordFor = (key) => { const r = records().find((x) => x.key === key && x.args.length === 1 && x.args[0] === "HEAD"); assert.ok(r, `a HEAD record for ${key}`); return r; };
const setObservedAt = (rec, iso) => { const { file, ...body } = rec; writeFileSync(file, JSON.stringify({ ...body, observedAt: iso })); };
const ago = (ms) => new Date(Date.now() - ms).toISOString();
/** The heads' part of an observation block (localRevision aside). */
const heads = ({ observedAt, reused }) => ({ observedAt, reused });

test.before(async () => {
  base = mkdtempSync(join(tmpdir(), "oats-max-age-"));
  // The CLI asks tmux for its sessions (status, spawn): in a directory of this file, never at tmux's
  // default place, where a host's live deployment has its server.
  tmuxTmpdir = privateTmuxTmpdir();
  if (/[\s@]/.test(base)) throw new Error(`tmpdir ${base} contains whitespace or @`);
  fx = await buildNorthwind(join(base, "fx"));
  // Team model 3: these tests edit this deployment's local teams, which the workspace must allow.
  await moveMember(fx, "agents", async (work, { fs, path }) => {
    const file = path.join(work, "oats-workspace.yaml");
    await fs.writeFile(file, `${await fs.readFile(file, "utf8")}localTeams: true\n`);
  }, { message: "agents: allow local teams" });
  const catalogFile = join(base, "catalog.json");
  writeFileSync(catalogFile, JSON.stringify({ packages: fx.catalog }, null, 2));
  mkdirSync(join(base, "home"));
  dep = join(base, "northwind-workspace");
  mkdirSync(join(dep, "agents"), { recursive: true });
  writeFileSync(join(dep, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${fx.refs.agents}\n`);
  env = { ...process.env, PATH: inertHarnessPath(base), PI_AGENT_HOME: "", OATS_HOME: "", PI_AGENTS_ROOT: "", OATS_INSTANCE: "", OATS_INSTANCE_HOME: "",
    OATS_REMOTE_CACHE: cache(), HOME: join(base, "home"), OATS_PACKAGE_CATALOG: catalogFile, OATS_TMUX_SESSION: `none-${process.pid}`, PI_AGENTS_TMUX_SESSION: `none-${process.pid}`, TMUX_TMPDIR: tmuxTmpdir };
  json(oats(["sync", "--json"]));
  home = json(oats(["spawn", "release-manager", "--purpose", "rc", "--work", "directory", "--no-launch", "--provider", "oats.okf", "state-dir=/tmp/x", "--json"])).result.home;
});
test.after(() => { try { if (tmuxTmpdir) removeTmuxTmpdir(tmuxTmpdir); } finally { if (base) rmSync(base, { recursive: true, force: true }); } });
const catalogFile = () => env.OATS_PACKAGE_CATALOG;

test("the read verbs take --max-age and add observation { observedAt, reused }; without the flag the key is absent", { timeout: 300_000 }, () => {
  const forms = { status: ["status"], workspaceStatus: ["workspace", "status"], souls: ["souls"], capabilities: ["capabilities"], inspectSoul: ["inspect", "--soul", "release-manager"],
    inspectHome: ["inspect", "--home", home], teams: ["teams"], soulTeams: ["soul", "teams", "release-manager"], capabilityShow: ["capabilities", "show", "oats.okf"] };
  for (const [name, args] of Object.entries(forms)) {
    const plain = json(oats([...args, "--json"]));
    assert.equal(observationOf(plain), undefined, `${name}: no observation without --max-age`);
    assert.ok(!JSON.stringify(plain).includes('"reused"'), `${name}: nothing else added`);
    const aged = json(oats([...args, "--max-age", "60", "--json"]));
    const obs = observationOf(aged);
    assert.deepEqual(Object.keys(obs), ["observedAt", "reused", "localRevision"], name);
    assert.ok(!Number.isNaN(Date.parse(obs.observedAt)) && typeof obs.reused === "boolean", name);
    assert.match(obs.localRevision, /^[0-9a-f]{24}$/, name);
    // The inline spelling is the same flag.
    assert.ok(observationOf(json(oats([...args, "--max-age=60", "--json"]))), `${name}: --max-age=60`);
  }
  // status carries it at the top level (its document has no result envelope), right after agents.
  const keys = Object.keys(json(oats(["status", "--max-age", "60", "--json"])));
  assert.equal(keys[keys.indexOf("agents") + 1], "observation");
});

test("--max-age values: whole seconds 0–86400, each refusal exact (E_BAD_ARGS), before anything is read", () => {
  for (const [argv, message] of [
    [["--max-age"], "--max-age needs a value: whole seconds from 0 to 86400"],
    [["--max-age", "--json"], "--max-age needs a value: whole seconds from 0 to 86400"],
    [["--max-age="], "--max-age= needs a value"],
    [["--max-age", "-1"], '--max-age takes whole seconds from 0 to 86400, got "-1"'],
    [["--max-age", "1.5"], '--max-age takes whole seconds from 0 to 86400, got "1.5"'],
    [["--max-age", "abc"], '--max-age takes whole seconds from 0 to 86400, got "abc"'],
    [["--max-age", "86401"], '--max-age takes whole seconds from 0 to 86400, got "86401"'],
    [["--max-age", "123456"], '--max-age takes whole seconds from 0 to 86400, got "123456"'],
  ]) {
    const r = oats(["souls", ...argv, "--json"], { cwd: base });
    assert.equal(r.status, 1, argv.join(" "));
    assert.deepEqual(JSON.parse(r.stdout).error, { code: "E_BAD_ARGS", message }, argv.join(" "));
  }
  for (const ok of ["0", "86400", "00060"]) assert.ok(observationOf(json(oats(["souls", "--max-age", ok, "--json"]))), ok);
});

test("structural refusal: every other command, every edit form and --server refuse --max-age with the exact message, changing nothing", { timeout: 120_000 }, () => {
  const localBefore = readFileSync(join(dep, "oats-local.yaml"), "utf8"), lockBefore = readFileSync(join(dep, "oats-lock.json"), "utf8");
  const instancesBefore = readdirSync(join(dep, "agents")).sort();
  const cases = [
    [["sync"], refusedBy("sync")],
    [["spawn", "release-manager", "--purpose", "x", "--no-launch"], SPAWN_APPLY_REFUSAL],
    [["retire", "release-manager-rc"], refusedBy("retire")],
    [["onboard", fx.refs.agents], refusedBy("onboard")],
    [["package", "add", "oats.okf"], refusedBy("package add")],
    [["update"], refusedBy("update")],
    [["readiness", "--soul", "release-manager"], refusedBy("readiness")],
    [["operation", "run", "x", "--soul", "release-manager"], refusedBy("operation run")],
    [["teams", "add", "desk", "--team", "local:desk.example"], refusedBy("teams add")],
    [["teams", "remove", "desk"], refusedBy("teams remove")],
    [["teams", "default", "desk"], refusedBy("teams default")],
    [["workspace", "validate"], refusedBy("workspace validate")],
    [["doctor"], refusedBy("doctor")],
    [["status", "--server", "http://127.0.0.1:9"], "--max-age cannot be combined with --server: observation reuse is local to this machine"],
    [["capabilities", "show", "oats.okf", "--server", "http://127.0.0.1:9"], "--max-age cannot be combined with --server: observation reuse is local to this machine"],
    [["inspect", "--soul", "release-manager", "--server", "http://127.0.0.1:9"], "--max-age cannot be combined with --server: observation reuse is local to this machine"],
  ];
  for (const [argv, message] of cases) {
    for (const flagArgs of [["--max-age", "60"], ["--max-age", "nope"]]) {
      const r = oats([...argv, ...flagArgs, "--json"]);
      assert.equal(r.status, 1, `${argv.join(" ")}: ${r.stdout}${r.stderr}`);
      assert.deepEqual(JSON.parse(r.stdout).error, { code: "E_BAD_ARGS", message }, `${argv.join(" ")} ${flagArgs.join(" ")}`);
    }
  }
  // The removed `soul teams` edit flags (0.38.0) answer their own refusal, before --max-age is judged.
  const removedFlags = [
    [["soul", "teams", "release-manager", "--add", "desk"], { code: "E_BAD_ARGS", message: `oats soul teams --add was removed in 0.38.0 (team model 3): which teams a soul may join, and its default, are souls: in oats-workspace.yaml (a PR to the workspace file)`, details: { flag: "--add", replacement: "souls: in oats-workspace.yaml (a PR to the workspace file)" } }],
    [["soul", "teams", "release-manager", "--remove", "desk"], { code: "E_BAD_ARGS", message: `oats soul teams --remove was removed in 0.38.0 (team model 3): which teams a soul may join, and its default, are souls: in oats-workspace.yaml (a PR to the workspace file)`, details: { flag: "--remove", replacement: "souls: in oats-workspace.yaml (a PR to the workspace file)" } }],
    [["soul", "teams", "release-manager", "--default", "desk"], { code: "E_BAD_ARGS", message: `oats soul teams --default was removed in 0.38.0 (team model 3): which teams a soul may join, and its default, are souls: in oats-workspace.yaml (a PR to the workspace file)`, details: { flag: "--default", replacement: "souls: in oats-workspace.yaml (a PR to the workspace file)" } }],
    [["soul", "teams", "release-manager", "--clear-default"], { code: "E_BAD_ARGS", message: `oats soul teams --clear-default was removed in 0.38.0 (team model 3): which teams a soul may join, and its default, are souls: in oats-workspace.yaml (a PR to the workspace file)`, details: { flag: "--clear-default", replacement: "souls: in oats-workspace.yaml (a PR to the workspace file)" } }],
  ];
  for (const [argv, error] of removedFlags) {
    const r = oats([...argv, "--max-age", "60", "--json"]);
    assert.equal(r.status, 1, `${argv.join(" ")}: ${r.stdout}${r.stderr}`);
    assert.deepEqual(JSON.parse(r.stdout).error, error, argv.join(" "));
  }
  // Text mode refuses the same way.
  const text = oats(["sync", "--max-age", "60"]);
  assert.equal(text.status, 1);
  assert.match(text.stderr, /--max-age is not accepted by `oats sync`/);
  assert.equal(readFileSync(join(dep, "oats-local.yaml"), "utf8"), localBefore);
  assert.equal(readFileSync(join(dep, "oats-lock.json"), "utf8"), lockBefore);
  assert.deepEqual(readdirSync(join(dep, "agents")).sort(), instancesBefore);
});

test("--max-age 0 is live: nothing reused, observedAt from this run, and the run records what it observed", { timeout: 120_000 }, () => {
  json(oats(["souls", "--json"])); // a record exists…
  const started = Date.now() - 1000;
  const doc = json(oats(["souls", "--max-age", "0", "--json"]));
  assert.equal(doc.result.observation.reused, false);
  assert.ok(Date.parse(doc.result.observation.observedAt) >= started, "…but it is not used");
  assert.ok(Date.parse(recordFor(fx.keys.agents).observedAt) >= started, "the live observation was recorded");
});

test("oldest wins: one head reused (its recorded time) and one observed live → observation is the reused, older time with reused: true", { timeout: 120_000 }, () => {
  json(oats(["workspace", "status", "--json"]));
  const old = ago(30_000);
  setObservedAt(recordFor(fx.keys.agents), old);       // the host: fresh enough for 60 s
  setObservedAt(recordFor(fx.keys.platform), ago(600_000)); // a member: expired, observed live
  const started = Date.now() - 1000;
  const doc = json(oats(["workspace", "status", "--max-age", "60", "--json"]));
  assert.deepEqual(heads(doc.result.observation), { observedAt: old, reused: true });
  assert.equal(doc.result.workspace.observedAt, old, "the workspace's own observedAt is the recorded time");
  assert.ok(Date.parse(recordFor(fx.keys.platform).observedAt) >= started, "the expired member was observed live and recorded");
  assert.equal(recordFor(fx.keys.agents).observedAt, old, "a reused record is not rewritten");
});

test("the boundary: a head recorded 61 s ago is observed again under --max-age 60, one recorded 30 s ago is reused", { timeout: 120_000 }, () => {
  json(oats(["souls", "--json"]));
  const every = (iso) => { for (const r of records()) setObservedAt(r, iso); };
  every(ago(61_000));
  const started = Date.now() - 1000;
  const stale = json(oats(["souls", "--max-age", "60", "--json"])).result.observation;
  assert.equal(stale.reused, false);
  assert.ok(Date.parse(stale.observedAt) >= started);
  const at = ago(30_000);
  every(at);
  assert.deepEqual(heads(json(oats(["souls", "--max-age", "60", "--json"])).result.observation), { observedAt: at, reused: true });
  // A record from the future (clock skew beyond 5 s) is never trusted.
  every(new Date(Date.now() + 3_600_000).toISOString());
  assert.equal(json(oats(["souls", "--max-age", "60", "--json"])).result.observation.reused, false);
});

test("the observation store names no url: records carry a sha256 url digest, never the fetch url", () => {
  json(oats(["souls", "--json"]));
  // A local remote's ref is its path, which is also its fetch url.
  assert.equal(recordFor(fx.keys.agents).urlDigest, createHash("sha256").update(fx.refs.agents).digest("hex"));
  for (const r of records()) {
    assert.deepEqual(Object.keys(r).filter((k) => k !== "file"), ["v", "key", "args", "urlDigest", "commit", "ref", "observedAt"]);
    assert.ok(!readFileSync(r.file, "utf8").includes("file://"), `${r.file} carries no url`);
  }
});

test("observation.localRevision (Addendum 4): a digest of the local configuration read — stable, moved by every input kind, by a file appearing or disappearing, and naming no path", { timeout: 300_000 }, () => {
  const localFile = join(dep, "oats-local.yaml"), lockFile = join(dep, "oats-lock.json");
  const saved = { local: readFileSync(localFile, "utf8"), lock: readFileSync(lockFile, "utf8"), catalog: readFileSync(catalogFile(), "utf8") };
  const rev = (args = ["souls"]) => { const d = json(oats([...args, "--max-age", "60", "--json"])); return (d.observation ?? d.result.observation).localRevision; };
  const editLocal = (change) => { const doc = YAML.parse(readFileSync(localFile, "utf8")); change(doc); writeFileSync(localFile, YAML.stringify(doc)); };
  try {
    editLocal(() => {}); // normalised once, so each edit below changes only its own key
    const base0 = rev();
    assert.equal(rev(), base0, "unchanged inputs: the same revision");
    assert.equal(rev(), base0);
    const seen = new Set([base0]);
    const moved = (label, args) => { const r = rev(args); assert.ok(!seen.has(r), `${label}: a new revision`); seen.add(r); return r; };
    // Each input kind.
    json(oats(["teams", "add", "rev-a", "--team", "local:rev-a.example", "--json"]));
    moved("oats teams add");
    json(oats(["teams", "default", "global", "--json"]));
    moved("oats teams default");
    editLocal((d) => { d.souls = { ...(d.souls ?? {}), launch: { "release-manager": { harness: "claude" } } }; });
    moved("souls.launch edit");
    editLocal((d) => { d.automations = { ...(d.automations ?? {}), trust: ["agents/nightly-report"] }; });
    moved("automations.trust edit");
    const lock = JSON.parse(readFileSync(lockFile, "utf8"));
    delete lock.packages["oats.okf"];
    writeFileSync(lockFile, JSON.stringify(lock, null, 2) + "\n");
    const edited = moved("the lock rewritten by hand");
    json(oats(["sync", "--json"])); // rewrites the lock
    assert.notEqual(rev(), edited, "a sync that rewrites the lock: a new revision");
    // The catalog override (read by capabilities and workspace status).
    const capsBefore = rev(["capabilities"]);
    writeFileSync(catalogFile(), saved.catalog + "\n");
    assert.notEqual(rev(["capabilities"]), capsBefore, "the OATS_PACKAGE_CATALOG file changed");
    // A file disappearing and appearing again: the revision follows the bytes, not the history.
    const withLock = rev();
    renameSync(lockFile, `${lockFile}.away`);
    const noLock = rev();
    assert.notEqual(noLock, withLock, "the lock disappearing");
    renameSync(`${lockFile}.away`, lockFile);
    assert.equal(rev(), withLock, "the lock back, byte for byte: the same revision again");
    // A walk-up candidate appearing: a closer oats-local.yaml changes the answer, and the revision.
    const sub = join(dep, "agents");
    const fromSub = (() => { const d = JSON.parse(spawnSync(process.execPath, [CLI, "souls", "--max-age", "60", "--json"], { cwd: sub, encoding: "utf8", env, maxBuffer: 64 << 20 }).stdout); return d.result?.observation?.localRevision ?? null; })();
    assert.match(fromSub, /^[0-9a-f]{24}$/);
    writeFileSync(join(sub, "oats-local.yaml"), readFileSync(localFile, "utf8"));
    const closer = JSON.parse(spawnSync(process.execPath, [CLI, "souls", "--max-age", "60", "--json"], { cwd: sub, encoding: "utf8", env, maxBuffer: 64 << 20 }).stdout);
    rmSync(join(sub, "oats-local.yaml"));
    assert.equal(closer.ok, true, `souls from the closer oats-local.yaml: ${JSON.stringify(closer.error)}`);
    assert.match(closer.result.observation.localRevision, /^[0-9a-f]{24}$/);
    assert.notEqual(closer.result.observation.localRevision, fromSub, "a closer oats-local.yaml appearing");
    // The automations snapshot (read by workspace status): appearing, and changing, each move the revision.
    const snapshot = join(dep, ".agents", "automations", "snapshot.json");
    const hadSnapshot = existsSync(snapshot) ? readFileSync(snapshot) : null;
    try {
      const wsRev = () => rev(["workspace", "status"]);
      rmSync(snapshot, { force: true });
      const none = wsRev();
      mkdirSync(dirname(snapshot), { recursive: true });
      writeFileSync(snapshot, JSON.stringify({ takenAt: "2026-01-01T00:00:00.000Z" }) + "\n");
      const one = wsRev();
      assert.notEqual(one, none, "an automations snapshot appearing");
      writeFileSync(snapshot, JSON.stringify({ takenAt: "2026-01-02T00:00:00.000Z" }) + "\n");
      assert.notEqual(wsRev(), one, "the automations snapshot rewritten");
    } finally {
      if (hadSnapshot) writeFileSync(snapshot, hadSnapshot); else rmSync(snapshot, { force: true });
    }
    // No path, no content: the observation block is three fields, and the revision is 24 hex.
    for (const args of [["status"], ["workspace", "status"], ["souls"], ["capabilities"], ["teams"]]) {
      const d = json(oats([...args, "--max-age", "60", "--json"]));
      const block = JSON.stringify(d.observation ?? d.result.observation);
      assert.ok(!block.includes(dep) && !block.includes(base) && !block.includes("oats-local"), `${args.join(" ")}: ${block}`);
    }
  } finally {
    writeFileSync(localFile, saved.local);
    writeFileSync(lockFile, saved.lock);
    writeFileSync(catalogFile(), saved.catalog);
    json(oats(["sync", "--json"]));
  }
});

/** Help as a consumer reads it: through a pipe (the full ~20 KB, not the first 8 KB). */
function helpText(args) {
  const r = oats(args, { cwd: base });
  assert.equal(r.status, 0, `${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
}

test("feature and help surface: observe-max-age in `oats version --json` features; `oats --help` and each read verb's help name the flag", () => {
  assert.ok(json(oats(["version", "--json"], { cwd: base })).features.includes("observe-max-age"));
  for (const top of [["--help"], ["help"], []]) {
    const text = helpText(top);
    assert.match(text, /Observation reuse \(feature observe-max-age\):\n  --max-age <seconds> /, `oats ${top.join(" ")} through a pipe`);
    assert.match(text, /\nLayers: .*\n$/, `oats ${top.join(" ")}: the usage's last line arrives`);
  }
  for (const [command, verb] of [["status", "status"], ["workspace", "workspace status"], ["souls", "souls"], ["capabilities", "capabilities"], ["inspect", "inspect"], ["teams", "teams"], ["soul", "soul teams"]]) {
    const lines = helpText([command, "--help"]).split("\n");
    const at = lines.findIndex((l) => l.startsWith(`  oats ${verb} `));
    assert.ok(at >= 0, `oats ${command} --help: the \`oats ${verb}\` usage`);
    const end = lines.findIndex((l, i) => i > at && !/^ {6}/.test(l));
    assert.ok(lines.slice(at, end).some((l) => l.includes("[--max-age <s>]")), `oats ${command} --help names [--max-age <s>] for oats ${verb}`);
  }
});

// Feature spawn-preview-max-age: the preview reads with observation reuse; an apply without --max-age observes live.
test("spawn --preview takes --max-age: the observation block, a reused head bound by the decision, and a re-preview that sees the head apply saw", { timeout: 300_000 }, async () => {
  const spawnArgs = ["spawn", "release-manager", "--purpose", "pv", "--work", "directory", "--provider", "oats.okf", "state-dir=/tmp/x"];
  const preview = (...flags) => json(oats([...spawnArgs, "--preview", ...flags, "--json"])).result;
  const plain = preview();
  assert.equal(plain.observation, undefined, "no observation without --max-age");
  const live = preview("--max-age", "0");
  const { observation, ...rest } = live;
  assert.deepEqual(Object.keys(observation), ["observedAt", "reused", "localRevision"], "the read verbs' block, as they shape it");
  assert.equal(observation.reused, false, "--max-age 0 is live");
  assert.match(observation.localRevision, /^[0-9a-f]{24}$/);
  const steady = (doc) => JSON.parse(JSON.stringify(doc, (k, v) => (k === "elapsedMs" ? undefined : v))); // a probe's timing
  assert.deepStrictEqual(steady(rest), steady(plain), "the flag adds the observation key and changes nothing else");
  const warm = preview("--max-age", "120");
  assert.equal(warm.observation.reused, true, "a warm preview reuses the recorded heads");
  assert.equal(warm.decision.revision, plain.decision.revision);
  // The soul's member moves. A warm preview still answers from the reused head, and its decision says so.
  const moved = await moveMember(fx, "agents", async (_work, { writeTree }) => writeTree({ "souls/release-manager/AGENTS.md": "# release-manager\n\nMoved.\n" }));
  const reused = preview("--max-age", "120");
  assert.equal(reused.observation.reused, true);
  assert.equal(reused.decision.revision, warm.decision.revision, "the decision covers the (reused) heads the preview used");
  // The apply observes live: the confirmed decision is stale, nothing is created.
  const before = readdirSync(join(dep, "agents")).sort();
  const stale = oats([...spawnArgs, "--no-launch", "--expect-decision", reused.decision.revision, "--json"]);
  assert.equal(stale.status, 1, stale.stdout + stale.stderr);
  const refusal = JSON.parse(stale.stdout).error;
  assert.equal(refusal.code, "E_DECISION_STALE");
  assert.deepEqual(readdirSync(join(dep, "agents")).sort(), before, "nothing created");
  // The apply recorded what it observed: a re-preview under --max-age shows the new head and a new revision.
  const fresh = preview("--max-age", "120");
  assert.equal(fresh.observation.reused, true, "the head the apply observed, reused");
  assert.notEqual(fresh.decision.revision, reused.decision.revision, "a new revision");
  assert.equal(fresh.decision.revision, refusal.details.decision.revision, "the revision the apply refused with");
  assert.ok(JSON.stringify(fresh).includes(moved.commit), "the moved head");
  assert.ok(!JSON.stringify(reused).includes(moved.commit), "(the reused preview did not show it)");
});

test("spawn --max-age: refused on an apply without --expect-decision (or with no value after it), text mode too, and with --server; a refused preview is the usual envelope, as inspect --soul's", { timeout: 120_000 }, () => {
  const before = readdirSync(join(dep, "agents")).sort();
  for (const extra of [[], ["--expect-decision"]]) {
    const r = oats(["spawn", "release-manager", "--purpose", "ap", "--no-launch", ...extra, "--max-age", "60", "--json"]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.deepEqual(JSON.parse(r.stdout).error, { code: "E_BAD_ARGS", message: SPAWN_APPLY_REFUSAL }, extra.join(" ") || "no --expect-decision");
  }
  const text = oats(["spawn", "release-manager", "--purpose", "ap", "--no-launch", "--max-age", "60"]);
  assert.equal(text.status, 1);
  assert.ok(text.stderr.includes(SPAWN_APPLY_REFUSAL), text.stderr);
  const routed = oats(["spawn", "release-manager", "--purpose", "ap", "--expect-decision", "0".repeat(24), "--max-age", "60", "--server", "http://127.0.0.1:9", "--json"]);
  assert.deepEqual(JSON.parse(routed.stdout).error, { code: "E_BAD_ARGS", message: "--max-age cannot be combined with --server: observation reuse is local to this machine" });
  assert.deepEqual(readdirSync(join(dep, "agents")).sort(), before);
  // An unknown soul: the refusal envelope carries no observation block, as for inspect --soul.
  const spawnRefusal = JSON.parse(oats(["spawn", "no-such-soul", "--preview", "--max-age", "60", "--json"]).stdout);
  const inspectRefusal = JSON.parse(oats(["inspect", "--soul", "no-such-soul", "--max-age", "60", "--json"]).stdout);
  for (const doc of [spawnRefusal, inspectRefusal]) {
    assert.equal(doc.ok, false);
    assert.equal(JSON.stringify(doc).includes('"observation"'), false, JSON.stringify(doc));
  }
  assert.equal(spawnRefusal.error.code, "E_SOUL_UNKNOWN");
  const { features } = json(oats(["version", "--json"], { cwd: base }));
  assert.ok(features.includes("spawn-preview-max-age"));
  assert.ok(features.includes("spawn-apply-max-age"));
});

// Feature spawn-apply-max-age: an apply bound by --expect-decision reuses heads as its preview did; the fence holds.
test("spawn --expect-decision --max-age: the apply reuses the previewed heads and spawns at the confirmed decision after the member moved, with no observation key; a live apply refuses E_DECISION_STALE; a retry with the key replays", { timeout: 300_000 }, async () => {
  const spawnArgs = (purpose) => ["spawn", "release-manager", "--purpose", purpose, "--work", "directory", "--provider", "oats.okf", "state-dir=/tmp/x"];
  const preview = (purpose) => json(oats([...spawnArgs(purpose), "--preview", "--max-age", "0", "--json"])).result;
  const apply = (purpose, revision, ...flags) => oats([...spawnArgs(purpose), "--no-launch", "--expect-decision", revision, ...flags, "--json"]);
  const soulAt = (text) => moveMember(fx, "agents", async (_work, { writeTree }) => writeTree({ "souls/release-manager/AGENTS.md": `# release-manager\n\n${text}\n` }));
  // The soul as previewed; both previews observe the member's head live (and record it); then the member moves.
  const previewed = "As previewed (spawn-apply-max-age).", marker = "Moved after the preview (spawn-apply-max-age).";
  await soulAt(previewed);
  const ma = preview("ma"), mb = preview("mb");
  const moved = await soulAt(marker);
  // The apply under --max-age reuses the head its preview used: the decision holds and the spawn is made from it.
  const first = apply("ma", ma.decision.revision, "--max-age", "120", "--idempotency-key", "ma-1");
  const done = json(first);
  assert.equal(done.ok, true);
  assert.equal(done.result.decision.revision, ma.decision.revision, "the confirmed decision");
  assert.equal(done.result.replayed, false);
  assert.equal(JSON.stringify(done).includes('"observation"'), false, "no observation block on an apply");
  const instructions = readFileSync(join(done.result.home, "AGENTS.md"), "utf8");
  assert.ok(instructions.includes(previewed), "the soul at the previewed head");
  assert.equal(instructions.includes(marker), false, "not the moved one");
  assert.equal(JSON.stringify(done).includes(moved.commit), false, "the moved head is not used");
  // Live (--max-age 0, then no flag): the moved head changes the decision; nothing is created.
  const before = readdirSync(join(dep, "agents", "release-manager", "instances")).sort();
  for (const flags of [["--max-age", "0"], []]) {
    const r = apply("mb", mb.decision.revision, ...flags);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const doc = JSON.parse(r.stdout);
    assert.equal(doc.error.code, "E_DECISION_STALE", flags.join(" ") || "no flag");
    assert.equal(JSON.stringify(doc).includes('"observation"'), false, "no observation block on a refusal");
  }
  assert.deepEqual(readdirSync(join(dep, "agents", "release-manager", "instances")).sort(), before, "nothing created");
  // A retry of the confirmed spawn with its key replays the receipt, as without the flag.
  const again = json(apply("ma", ma.decision.revision, "--max-age", "120", "--idempotency-key", "ma-1"));
  assert.equal(again.result.replayed, true);
  assert.equal(again.result.home, done.result.home);
  assert.equal(JSON.stringify(again).includes('"observation"'), false, "no observation block on a replay");
});
