// Private framework caller for the native permanent-run owner. Its durable
// intent precedes mint, and native owns exact grant reconciliation.
import { createHash, randomUUID } from "node:crypto";
import { fstatSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { runNative } from "./native.mjs";
import { allowPermanentRelease, confirmPermanentWakeStop, permanentWakeRegistration, readyPermanentWake } from "./permanent-run-wake.mjs";

const PERMANENT_SELECTION_SOURCE = "aweb spawn --permanent";
export const PERMANENT_GRANT_HOME = ".aweb-permanent-grant";
const RUN_KIND = "permanent-run";
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const BINDING_KEYS = ["organization", "team_id", "name", "soul", "owner_did_aw", "address", "did_aw", "definition_commit", "registry_url", "service_url"];
const WORKER_SCOPES = ["events.read", "mail.read", "mail.send"];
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

// The disposable kernel uses FD 3 and 4 for its receipt protocol and gives
// the isolated owner selection to this hook on FD 5.
function fixtureOwnerFD() {
  try {
    const file = fstatSync(5);
    if (file.isFile() && file.uid === process.getuid() && (file.mode & 0o077) === 0 &&
        file.size > 0 && file.size <= 1024 * 1024) return 5;
  } catch {
    // A hook without a protected selection gets the normal native refusal.
  }
  return null;
}

function callPinned(client, args, request, run, ownerFD = null) {
  try {
    const verified = permanentClient(client.path);
    if (verified.path !== client.path || verified.sha256 !== client.sha256) return null;
    const result = run([verified.path, ...args], { timeoutMs, input: JSON.stringify(request) + "\n", ownerFD });
    return result.status === 0 ? result.json : null;
  } catch {
    return null;
  }
}

function call(client, verb, request, run) {
  let ownerFD = fixtureOwnerFD();
  if (ownerFD === null) {
    try { if (fstatSync(5).isSocket()) ownerFD = 5; } catch { /* normal closed path */ }
  }
  return callPinned(client, ["id", "permanent-run", verb, "--request-json", "-", "--json"], request, run, ownerFD);
}

function callWake(receipt, verb, args, input, run) {
  return callPinned(receipt.client, ["wake", verb, ...args, "--state-dir", receipt.wake_state_dir, "--json"], input, run);
}

function fixtureWakeDirectory(value) {
  if (typeof value !== "string" || !isAbsolute(value)) return null;
  try {
    if (realpathSync(value) !== value) return null;
    const directory = lstatSync(value);
    return directory.isDirectory() && directory.uid === process.getuid() && (directory.mode & 0o077) === 0 ? value : null;
  } catch {
    return null;
  }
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

function finishPermanentWake(receipt, run) {
  const expected = receipt.grant_id ? permanentWakeRegistration(receipt) : null;
  const query = expected ?? { home: receipt.runtime_home, run_id: receipt.run_id };
  const live = callWake(receipt, "permanent-receiver", ["--registration-json", "-"], query, run);
  if (!receipt.grant_id && closed(live, ["status", "run_id"]) &&
      live.status === "sealed_not_admitted" && live.run_id === receipt.run_id) return { sealed: true };

  const grant_id = receipt.grant_id ?? live?.grant_id;
  if (typeof grant_id !== "string" || !UUID.test(grant_id)) return null;
  const registration = expected ?? permanentWakeRegistration({ ...receipt, grant_id });
  if (!allowPermanentRelease(live, registration)) {
    const receiver = readyPermanentWake(live, registration);
    const stop = receiver && callWake(receipt, "deregister",
      ["--home", receipt.runtime_home, "--require-managed-stop", "--expect-registration", "-"], receiver, run);
    if (!confirmPermanentWakeStop(stop, registration, receiver)) return null;
  }
  return { grant_id };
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
  const wakeRequested = env.OATS_TEST_PERMANENT_WAKE_STATE_DIR !== undefined;
  const wakeDirectory = wakeRequested ? fixtureWakeDirectory(env.OATS_TEST_PERMANENT_WAKE_STATE_DIR) : null;
  if (wakeRequested && (!wakeDirectory || fixtureOwnerFD() === null)) {
    return unavailable("the disposable wake broker needs a canonical private state directory and its protected owner fixture");
  }
  const runtime_home = realpathSync(env.OATS_INSTANCE_HOME);
  const grant_home = join(runtime_home, PERMANENT_GRANT_HOME);
  const client = { path: settings.client_path, sha256: settings.client_sha256 };
  const request = { binding, run_id: randomUUID(), runtime_home, grant_home };
  const receipt = { kind: RUN_KIND, v: 1, client, ...request, ...(wakeDirectory ? { wake_state_dir: wakeDirectory } : {}) };
  publish(receipt);
  const ack = call(client, "mint", request, run);
  if (!closed(ack, ["status", "run_id", "grant_id", "grant_home", "scopes"]) || ack.status !== "ready" ||
      ack.run_id !== request.run_id || !UUID.test(ack.grant_id ?? "") || ack.grant_home !== grant_home ||
      !Array.isArray(ack.scopes) || ack.scopes.length !== WORKER_SCOPES.length ||
      !WORKER_SCOPES.every((scope) => ack.scopes.includes(scope))) {
    return unavailable("the native owner did not confirm the exact scoped grant; retain the run for reconciliation");
  }
  // The kernel commits this receipt before the register effect. The broker
  // may need to resolve it even if register's acknowledgement was lost.
  const minted = { ...receipt, grant_id: ack.grant_id };
  publish(minted);
  const agent = { AWEB_STANDING_CLIENT: client.path, AWEB_STANDING_IDENTITY_HOME: grant_home };
  if (wakeDirectory) {
    const registration = permanentWakeRegistration(minted);
    const ready = callWake(minted, "register", ["--registration-json", "-"], registration, run);
    if (!readyPermanentWake(ready, registration)) {
      return unavailable("the disposable wake broker did not confirm the exact live receiver; retain the run for reconciliation");
    }
    agent.AWEB_DELIVERY = "session";
  }
  return { ok: true, env: agent };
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
  const { binding, run_id } = receipt;
  let grant_id = receipt.grant_id;
  let sealed = false;
  if (Object.hasOwn(receipt, "wake_state_dir")) {
    if (!fixtureWakeDirectory(receipt.wake_state_dir)) {
      return incomplete("the disposable wake registration intent cannot be verified; the home is kept");
    }
    const outcome = finishPermanentWake(receipt, run);
    if (!outcome) {
      return incomplete("the disposable wake broker did not confirm absence or the exact receiver stop; the home is kept");
    }
    grant_id = outcome.grant_id;
    sealed = outcome.sealed === true;
  }
  const ack = call(receipt.client, "release", { binding, run_id, runtime_home, ...(grant_id ? { grant_id } : {}) }, run);
  const absent = closed(ack, ["status", "run_id"]) && ack.status === "absent" && grant_id === undefined;
  const revoked = !sealed && closed(ack, ["status", "run_id", "grant_id"]) && ack.status === "revoked" &&
    UUID.test(ack.grant_id ?? "") && (grant_id === undefined || ack.grant_id === grant_id);
  if ((!absent && !revoked) || ack.run_id !== run_id) {
    return incomplete("the native owner did not confirm release of this run; the home is kept");
  }
  return { meta: { retired: true } };
}
