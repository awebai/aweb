import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";

test("the foreground kernel selects the bundled permanent hook and scopes its connected descriptor", async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "oats-foreground-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const kernel = join(root, "framework");
  mkdirSync(join(kernel, "lib"), { recursive: true });
  writeFileSync(join(kernel, "package.json"), JSON.stringify({ name: "test", version: "1.0.0", type: "module" }));
  for (const name of ["permanent-run-foreground.mjs", "version.mjs"]) {
    copyFileSync(new URL(`../lib/${name}`, import.meta.url), join(kernel, "lib", name));
  }
  const capability = "oats-package/capabilities/aweb-messaging/lib";
  mkdirSync(join(kernel, capability), { recursive: true });
  for (const name of ["permanent-run.mjs", "native.mjs", "permanent-run-wake.mjs"]) {
    copyFileSync(new URL(`../${capability}/${name}`, import.meta.url), join(kernel, capability, name));
  }
  symlinkSync(process.execPath, join(root, "aweb"));
  const client = { path: realpathSync(process.execPath), sha256: createHash("sha256").update(readFileSync(process.execPath)).digest("hex") };
  const module = pathToFileURL(join(kernel, "lib/permanent-run-foreground.mjs")).href;
  const script = `
import assert from "node:assert/strict";
import { fstatSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { enterPermanentForeground, permanentForegroundFD, permanentForegroundHook, hasForegroundRetirement } from ${JSON.stringify(module)};
enterPermanentForeground();
assert.equal(permanentForegroundFD(), 10);
assert.equal(process.env._AWEB_PERMANENT_FOREGROUND_FD, undefined);
const original = fstatSync(10);
assert.equal(original.isSocket(), true);
const check = "const {fstatSync}=require('node:fs'); try { const s=fstatSync(10); if(s.dev===" + original.dev +
  " && s.ino===" + original.ino + ") process.exit(11); } catch {}";
assert.equal(spawnSync(process.execPath, ["-e", check]).status, 0);
const client = ${JSON.stringify(client)};
const cap = { id: "aweb.messaging", hooks: { retire: "untrusted saved command" }, spawnReceipt: true,
  settings: { client_path: client.path, client_sha256: client.sha256 },
  settingsOrigins: { "/permanent_run/organization": { kind: "host", at: "aweb spawn --permanent" } } };
const receipt = { kind: "permanent-run", v: 1, client, runtime_home: ${JSON.stringify(root)},
  grant_home: ${JSON.stringify(join(root, ".aweb-permanent-grant"))}, run_id: "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882",
  binding: Object.fromEntries(["organization", "team_id", "name", "soul", "owner_did_aw", "address", "did_aw",
    "definition_commit", "registry_url", "service_url"].map(key => [key, key])) };
const command = ${JSON.stringify(join(kernel, "oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs"))};
assert.deepEqual(permanentForegroundHook("spawn", cap), { file: process.execPath, args: [command, "spawn"], ownerFD: 10 });
assert.deepEqual(permanentForegroundHook("retire", cap, receipt), { file: process.execPath, args: [command, "retire"], ownerFD: 10 });
assert.equal(permanentForegroundHook("retire", { ...cap, id: "unrelated" }, receipt), null);
assert.equal(permanentForegroundHook("spawn", { ...cap, settingsOrigins: {} }), null);
assert.equal(permanentForegroundHook("retire", cap, { ...receipt, client: { ...client, sha256: "crossed" } }), null);
assert.equal(permanentForegroundHook("retire", cap, { ...receipt, wake_state_dir: "/fixture" }), null);
const meta = { capabilityMeta: { "aweb.messaging": receipt }, capabilityRuntime: [cap] };
const admission = { meta, liveMeta: meta, liveIsSpawnRecord: true, hooksKnown: true, quarantinePath: ${JSON.stringify(join(root, "marker"))} };
assert.equal(hasForegroundRetirement(receipt.runtime_home, admission), true);
assert.equal(hasForegroundRetirement(receipt.runtime_home, { ...admission, liveMeta: {} }), false);
const cleanup = { capabilityMeta: { "aweb.messaging": { ...receipt, run_id: "crossed" } }, outstanding: { hooks: [cap.id] } };
assert.equal(hasForegroundRetirement(receipt.runtime_home, { ...admission, quarantine: { cleanup } }), false);
`;
  const stdio = ["ignore", "pipe", "pipe", ...Array(7).fill("ignore"), "pipe"];
  const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
    stdio, env: { ...process.env, _AWEB_PERMANENT_FOREGROUND_FD: "10" },
  });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  const status = await new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", resolve);
  });
  assert.equal(status, 0, stderr);
});
