import "../scripts/test-file-tmpdir.mjs";
// `oats status` reports each instance at the directory the kernel ENUMERATED
// (<soul dir>/instances/<name>), never at a location instance.json claims.
// Found by the Desktop engineer in F1 (2026-09-24): listInstances spread the
// file's contents last, so a hostile or corrupted instance.json could make the
// roster report a home outside the deployment — and every consumer that acts
// on `home` (retire, inspect --home, the Desktop's file roots) inherits it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { listInstances } from "../lib/core.mjs";
import { privateTmuxTmpdir, removeTmuxTmpdir } from "./helpers/host-fixture.mjs";

/** A deployment's agents root in a directory of the test, which is removed when the test has ended. */
function layout(t) {
  const made = realpathSync(mkdtempSync(join(tmpdir(), "oats-home-")));
  t.after(() => rmSync(made, { recursive: true, force: true }));
  const root = join(made, "agents");
  const instances = join(root, "worker", "instances");
  mkdirSync(join(root, "worker", "soul"), { recursive: true });
  writeFileSync(join(root, "worker", "soul", "soul.yaml"), "name: worker\n");
  return { root, instances };
}
/** The listing asks tmux for the session's windows, in this process: with a TMUX_TMPDIR of this file for
 *  the call, never tmux's default place, where a host's live deployment has its server. */
const TMUX_TMPDIR = privateTmuxTmpdir();
test.after(() => removeTmuxTmpdir(TMUX_TMPDIR));
function rowsOf(root) {
  const saved = process.env.TMUX_TMPDIR;
  process.env.TMUX_TMPDIR = TMUX_TMPDIR;
  try { return listInstances(root, `none-${process.pid}`).find((a) => a.name === "worker")?.instances || []; }
  finally { if (saved === undefined) delete process.env.TMUX_TMPDIR; else process.env.TMUX_TMPDIR = saved; }
}

test("a hostile instance.json cannot relocate the reported home or rename the instance", (t) => {
  const { root, instances } = layout(t);
  const dir = join(instances, "worker-1");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "instance.json"), JSON.stringify({ agent: "worker", instance: "someone-else", home: "/elsewhere/victim-home", work: "directory" }));
  const [row] = rowsOf(root);
  assert.equal(row.home, dir, "home is the enumerated directory");
  assert.equal(row.instance, "worker-1", "instance is the enumerated directory name");
  assert.equal(row.recordedHome, "/elsewhere/victim-home", "the file's claim is kept only as a diagnostic");
  assert.equal(row.recordedInstance, "someone-else");
});

test("a consistent instance.json reports exactly as before (no diagnostic keys)", (t) => {
  const { root, instances } = layout(t);
  const dir = join(instances, "worker-2");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "instance.json"), JSON.stringify({ agent: "worker", instance: "worker-2", home: dir, work: "directory", harness: "pi" }));
  const [row] = rowsOf(root);
  assert.equal(row.home, dir); assert.equal(row.instance, "worker-2"); assert.equal(row.harness, "pi");
  assert.equal(Object.hasOwn(row, "recordedHome"), false); assert.equal(Object.hasOwn(row, "recordedInstance"), false);
});
