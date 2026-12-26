// A permanent agent's starts and its end. Its working home stays, and each start takes a new grant for it:
// the native client makes the grant, ends the ones before and keeps the record of both in the agent's own home.
import { createHash, randomUUID } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runNative } from "./native.mjs";

const PERMANENT_SELECTION_SOURCE = "aweb spawn --permanent";
export const PERMANENT_GRANT_HOME = ".aweb-permanent-grant";
const RUN_KIND = "permanent-run";
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const BINDING_KEYS = ["organization", "team_id", "name", "soul", "owner_did_aw", "address", "did_aw", "definition_commit", "registry_url", "service_url"];
const WORKER_SCOPES = ["mail.read", "mail.send", "chat.read", "chat.send", "events.read", "coord.read", "coord.write", "presence.write", "contacts.read", "contacts.write"];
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

/** The client of the pair that this file is in, or null in a home's copy of it. */
function pairClient() {
  const path = fileURLToPath(new URL("../../../../../aweb", import.meta.url));
  return lstatSync(path, { throwIfNoEntry: false })?.isFile() ? permanentClient(path) : null;
}

/** One request to the native owner → its answer, or `{ refused }`: why there is none. */
function call(client, verb, request, run) {
  try {
    const verified = permanentClient(client.path);
    if (verified.path !== client.path || verified.sha256 !== client.sha256) return { refused: `${client.path} is not the client that this agent was started with; it was not run` };
    const result = run([client.path, "id", "permanent-run", verb, "--request-json", "-", "--json"], { timeoutMs, input: JSON.stringify(request) + "\n" });
    return result.status === 0 && result.json ? result.json : { refused: result.json?.error?.message ?? "the aweb client gave no answer" };
  } catch (e) {
    return { refused: `the aweb client could not be run (${e.code ?? e.message})` };
  }
}

export function hasPermanentReceipt(receipt) {
  return receipt?.kind === RUN_KIND;
}

export function fitsPermanentRun(receipt, runtimeHome) {
  return hasPermanentReceipt(receipt) && (receipt.v === 1 || receipt.v === 2) && receipt.runtime_home === runtimeHome &&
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

const START_KEYS = ["status", "run_id", "grant_id", "grant_home", "scopes", "binding"];

/** Take the grant of a start for the agent whose working home `intent` names. → `{ ok, receipt, warning }`. */
function start(intent, run) {
  const { binding, run_id, runtime_home, grant_home, client } = intent;
  const ack = call(client, "start", { binding, run_id, runtime_home, grant_home }, run);
  if (ack.refused) return unavailable(ack.refused);
  const kept = ack.status === "kept";
  if (!closed(ack, kept ? [...START_KEYS, "reason"] : START_KEYS) || !(kept || ack.status === "ready" && ack.run_id === run_id) ||
      !UUID.test(ack.run_id ?? "") || !UUID.test(ack.grant_id ?? "") || ack.grant_home !== grant_home || !hasBinding(ack.binding) ||
      ack.binding.did_aw !== binding.did_aw || !Array.isArray(ack.scopes) ||
      !(kept || ack.scopes.length === WORKER_SCOPES.length && WORKER_SCOPES.every((scope) => ack.scopes.includes(scope)))) {
    return unavailable("the native owner did not confirm the exact scoped grant; the next start asks again");
  }
  return { ok: true, receipt: { ...intent, binding: ack.binding, run_id: ack.run_id, grant_id: ack.grant_id },
    ...(kept ? { warning: `aweb.messaging: the agent goes on under the grant of its last run, because its service does not answer: ${ack.reason}` } : {}) };
}

/** What every launch of the agent has: its client and the home it speaks from. */
const contribution = (client, grantHome) => ({ env: { AWEB_STANDING_CLIENT: client.path, AWEB_STANDING_IDENTITY_HOME: grantHome } });

/** The first start, in a home that is being made: its receipt is published before the grant is asked for. */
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
  const intent = { kind: RUN_KIND, v: 2, client, binding, run_id: randomUUID(), runtime_home, grant_home };
  publish(intent);
  const started = start(intent, run);
  if (!started.ok) return started;
  publish(started.receipt);
  return { ok: true, ...contribution(client, grant_home) };
}

/** Every later start of the home. A preview says what the start will contribute, and does nothing. */
export function relaunchPermanentRun(env, receipt, run = runNative) {
  const runtime_home = realpathSync(env.OATS_INSTANCE_HOME);
  if (!fitsPermanentRun(receipt, runtime_home)) return unavailable("this home's record of its agent cannot be verified");
  const client = pairClient() ?? receipt.client;
  const answer = contribution(client, receipt.grant_home);
  if (env.OATS_LAUNCH_PREVIEW === "1") return { ok: true, ...answer };
  const { grant_id: _ended, ...last } = receipt;
  const started = start({ ...last, client, run_id: randomUUID() }, run);
  if (!started.ok) return started;
  return { ok: true, ...answer, meta: started.receipt, ...(started.warning ? { warning: started.warning } : {}) };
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
  const ack = call(pairClient() ?? receipt.client, "release", { binding, run_id, runtime_home, ...(grant_id ? { grant_id } : {}) }, run);
  if (ack.refused) return incomplete(`${ack.refused} The home is kept.`);
  const absent = closed(ack, ["status", "run_id"]) && ack.status === "absent" && grant_id === undefined;
  const revoked = closed(ack, ["status", "run_id", "grant_id"]) && ack.status === "revoked" &&
    UUID.test(ack.grant_id ?? "") && (grant_id === undefined || ack.grant_id === grant_id);
  if ((!absent && !revoked) || ack.run_id !== run_id) {
    return incomplete("the native owner did not confirm release of this run; the home is kept");
  }
  return { meta: { retired: true } };
}
