// A permanent agent's starts and its end. Its working home stays, and each start takes a new grant for it:
// the native client makes the grant, ends the ones before and keeps the record of both in the agent's own home.
import { createHash, randomUUID } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { agentEnvOf, channelAnswer } from "./delivery.mjs";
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
export function pairClient() {
  const path = fileURLToPath(new URL("../../../../../aweb", import.meta.url));
  return lstatSync(path, { throwIfNoEntry: false })?.isFile() ? permanentClient(path) : null;
}

/** One run of the client that `client` pins → what it answered, or `{ refused }`: why it did not. */
function runPinned(client, args, options, run, said = () => {}) {
  try {
    const verified = permanentClient(client.path);
    if (verified.path !== client.path || verified.sha256 !== client.sha256) return { refused: `${client.path} is not the client that this agent was started with; it was not run` };
    const result = run([client.path, ...args, "--json"], { timeoutMs, ...options });
    said(result.stderr ?? "");
    return result.status === 0 ? result.json ?? {} : { refused: result.json?.error?.message ?? `the aweb client gave no answer (exit ${result.status})` };
  } catch (e) {
    return { refused: `the aweb client could not be run (${e.code ?? e.message})` };
  }
}
/** One request to the native owner. */
const call = (client, verb, request, run, said) => runPinned(client, ["id", "permanent-run", verb, "--request-json", "-"], { input: JSON.stringify(request) + "\n" }, run, said);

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
  // The team's apps that the run does without, one a line.
  let without = [];
  const ack = call(client, "start", { binding, run_id, runtime_home, grant_home }, run, (stderr) => { without = stderr.split("\n").filter((line) => line.startsWith("This run ")); });
  if (ack.refused) return unavailable(ack.refused);
  const kept = ack.status === "kept";
  if (!closed(ack, kept ? [...START_KEYS, "reason"] : START_KEYS) || !(kept || ack.status === "ready" && ack.run_id === run_id) ||
      !UUID.test(ack.run_id ?? "") || !UUID.test(ack.grant_id ?? "") || ack.grant_home !== grant_home || !hasBinding(ack.binding) ||
      ack.binding.did_aw !== binding.did_aw || !Array.isArray(ack.scopes) ||
      !(kept || ack.scopes.length === WORKER_SCOPES.length && WORKER_SCOPES.every((scope) => ack.scopes.includes(scope)))) {
    return unavailable("the native owner did not confirm the exact scoped grant; the next start asks again");
  }
  const warning = [...(kept ? [`aweb.messaging: the agent goes on under the grant of its last run, because its service does not answer: ${ack.reason}`] : []), ...without].join(" ");
  return { ok: true, receipt: { ...intent, binding: ack.binding, run_id: ack.run_id, grant_id: ack.grant_id }, ...(warning ? { warning } : {}) };
}

/** Have the agent's mail reach it as any other agent's does (delivery.mjs): the hook's answer. Each start makes a
 *  new grant, so it takes the agent off the broker before the last one ends (leaveBroker). */
export function deliverTo(env, client, runtimeHome, grantHome, run = runNative) {
  const channelled = channelAnswer(env, client.path, grantHome);
  if (channelled) return channelled;
  const { refused } = runPinned(client, ["wake", "register", "--home", runtimeHome, "--identity-home", grantHome, "--delivery", "session"], {}, run);
  return refused ? unavailable(`the wake service did not take the run, so no mail would reach it: ${refused}`) : { ok: true, env: agentEnvOf(client.path, grantHome) };
}
/** Take the agent of `runtimeHome` off the broker, which nothing has to have put there; why it could not, or "". */
export const leaveBroker = (client, runtimeHome, run = runNative) => runPinned(client, ["wake", "deregister", "--home", runtimeHome], {}, run).refused ?? "";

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
  return delivered(deliverTo(env, client, runtime_home, grant_home, run), started);
}
const delivered = (answer, { warning }) => answer.ok && warning ? { ...answer, warning } : answer;

/** Every later start of the home. A preview says what the start will contribute, and does nothing. */
export function relaunchPermanentRun(env, receipt, run = runNative) {
  const runtime_home = realpathSync(env.OATS_INSTANCE_HOME);
  if (!fitsPermanentRun(receipt, runtime_home)) return unavailable("this home's record of its agent cannot be verified");
  const client = pairClient() ?? receipt.client;
  if (env.OATS_LAUNCH_PREVIEW === "1") return channelAnswer(env, client.path, receipt.grant_home) ?? { ok: true, env: agentEnvOf(client.path, receipt.grant_home) };
  const still = leaveBroker(client, runtime_home, run);
  if (still) return unavailable(`the wake service still has the agent's last run: ${still}`);
  const { grant_id: _ended, ...last } = receipt;
  const started = start({ ...last, client, run_id: randomUUID() }, run);
  if (!started.ok) return started;
  const answer = delivered(deliverTo(env, client, runtime_home, receipt.grant_home, run), started);
  return answer.ok ? { ...answer, meta: started.receipt } : answer;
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
  const client = pairClient() ?? receipt.client;
  const still = leaveBroker(client, runtime_home, run);
  if (still) return incomplete(`the agent is still registered for wakes, and its home is kept: ${still}`);
  const ack = call(client, "release", { binding, run_id, runtime_home, ...(grant_id ? { grant_id } : {}) }, run);
  if (ack.refused) return incomplete(`${ack.refused} The home is kept.`);
  const absent = closed(ack, ["status", "run_id"]) && ack.status === "absent" && grant_id === undefined;
  const revoked = closed(ack, ["status", "run_id", "grant_id"]) && ack.status === "revoked" &&
    UUID.test(ack.grant_id ?? "") && (grant_id === undefined || ack.grant_id === grant_id);
  if ((!absent && !revoked) || ack.run_id !== run_id) {
    return incomplete("the native owner did not confirm release of this run; the home is kept");
  }
  return { meta: { retired: true } };
}
