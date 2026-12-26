// Private framework caller for the native permanent-run owner. Its durable
// intent precedes mint, and native owns exact grant reconciliation.
import { createHash, randomUUID } from "node:crypto";
import { fstatSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { runNative } from "./native.mjs";

const PERMANENT_SELECTION_SOURCE = "aweb spawn --permanent";
export const PERMANENT_GRANT_HOME = ".aweb-permanent-grant";
const RUN_KIND = "permanent-run";
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const BINDING_KEYS = ["organization", "team_id", "name", "soul", "owner_did_aw", "address", "did_aw", "definition_commit", "registry_url", "service_url"];
const WORKER_SCOPES = ["chat.read", "chat.send", "events.read", "mail.read", "mail.send"];
const timeoutMs = 60_000;

function closed(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function hasBinding(value) {
  return closed(value, BINDING_KEYS) && BINDING_KEYS.every((key) => typeof value[key] === "string" && value[key] !== "");
}

function permanentClient(path) {
  const canonical = realpathSync(path);
  return { path: canonical, sha256: createHash("sha256").update(readFileSync(canonical)).digest("hex") };
}

function callPinned(client, args, request, run, ownerFD = null, said = () => {}) {
  try {
    const verified = permanentClient(client.path);
    if (verified.path !== client.path || verified.sha256 !== client.sha256) return null;
    const result = run([verified.path, ...args], { timeoutMs, input: JSON.stringify(request) + "\n", ownerFD });
    said(result.stderr ?? "");
    return result.status === 0 ? result.json : null;
  } catch {
    return null;
  }
}

// The kernel uses FD 3 and 4 for its receipt protocol and passes the
// foreground's connected native owner to this hook on FD 5.
function call(client, verb, request, run, said) {
  let ownerFD = null;
  try { if (fstatSync(5).isSocket()) ownerFD = 5; } catch { /* no owner: the native refusal */ }
  return callPinned(client, ["id", "permanent-run", verb, "--request-json", "-", "--json"], request, run, ownerFD, said);
}

export function hasPermanentReceipt(receipt) {
  return receipt?.kind === RUN_KIND;
}

export function fitsPermanentRun(receipt, runtimeHome) {
  return hasPermanentReceipt(receipt) && receipt.v === 1 && receipt.runtime_home === runtimeHome &&
    receipt.grant_home === join(runtimeHome, PERMANENT_GRANT_HOME) && hasBinding(receipt.binding) &&
    typeof receipt.run_id === "string" && UUID.test(receipt.run_id) &&
    (receipt.grant_id === undefined || typeof receipt.grant_id === "string" && UUID.test(receipt.grant_id)) &&
    typeof receipt.client?.path === "string" && isAbsolute(receipt.client.path);
}

export function hasPermanentGrant(home) {
  try { lstatSync(join(home, PERMANENT_GRANT_HOME)); return true; }
  catch (e) { return e.code !== "ENOENT"; }
}

function unavailable(message) {
  return { ok: false, code: "permanent_run_unavailable", message };
}

export function startPermanentRun({ env, settings, origins, publish, run = runNative }) {
  const binding = settings.permanent_run;
  const fromPermanentSelection = (key) => {
    const from = origins?.[`/permanent_run/${key}`];
    return from?.kind === "host" && from.at === PERMANENT_SELECTION_SOURCE;
  };
  if (!hasBinding(binding) || !BINDING_KEYS.every(fromPermanentSelection)) {
    return unavailable("the selected permanent run has no verified host binding");
  }
  const runtime_home = realpathSync(env.OATS_INSTANCE_HOME);
  const grant_home = join(runtime_home, PERMANENT_GRANT_HOME);
  const client = { path: settings.client_path, sha256: settings.client_sha256 };
  const request = { binding, run_id: randomUUID(), runtime_home, grant_home };
  const receipt = { kind: RUN_KIND, v: 1, client, ...request };
  publish(receipt);
  let without = "";
  const ack = call(client, "mint", request, run, (stderr) => {
    // The team's apps that the run does without, one a line.
    without = stderr.split("\n").filter((line) => line.startsWith("This run ")).join(" ");
  });
  if (!closed(ack, ["status", "run_id", "grant_id", "grant_home", "scopes"]) || ack.status !== "ready" ||
      ack.run_id !== request.run_id || !UUID.test(ack.grant_id ?? "") || ack.grant_home !== grant_home ||
      !Array.isArray(ack.scopes) || ack.scopes.length !== WORKER_SCOPES.length ||
      !WORKER_SCOPES.every((scope) => ack.scopes.includes(scope))) {
    return unavailable("the native owner did not confirm the exact scoped grant; retain the run for reconciliation");
  }
  publish({ ...receipt, grant_id: ack.grant_id });
  return { ok: true, env: { AWEB_STANDING_CLIENT: client.path, AWEB_STANDING_IDENTITY_HOME: grant_home }, ...(without ? { warning: without } : {}) };
}

export function retirePermanentRun(env, receipt, run = runNative) {
  const incomplete = (message) => ({
    meta: { retired: false, reason: "permanent_run_release_unconfirmed" },
    warning: `aweb.messaging: ${message}`,
  });
  const runtime_home = realpathSync(env.OATS_INSTANCE_HOME);
  if (receipt && Object.keys(receipt).length === 0 && !hasPermanentGrant(runtime_home)) {
    // The required spawn receipt is durable before mint can run.
    return { meta: { retired: false, reason: "nothing-to-delete" } };
  }
  if (!fitsPermanentRun(receipt, runtime_home)) {
    return incomplete("the permanent run's receipt cannot be verified; the home is kept");
  }
  const { binding, run_id, grant_id } = receipt;
  const ack = call(receipt.client, "release", { binding, run_id, runtime_home, ...(grant_id ? { grant_id } : {}) }, run);
  const absent = closed(ack, ["status", "run_id"]) && ack.status === "absent" && grant_id === undefined;
  const revoked = closed(ack, ["status", "run_id", "grant_id"]) && ack.status === "revoked" &&
    UUID.test(ack.grant_id ?? "") && (grant_id === undefined || ack.grant_id === grant_id);
  if ((!absent && !revoked) || ack.run_id !== run_id) {
    return incomplete("the native owner did not confirm release of this run; the home is kept");
  }
  return { meta: { retired: true } };
}
