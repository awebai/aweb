// The seat's retire: undo what the receipt the kernel hands back (OATS_META) proves the start did
// outside the home, and nothing beyond it (seat-binding r4 §5-6). An ephemeral agent's id dies with
// it (product spec section 13): its wake registration is removed and its membership revoked, and
// the kernel then removes the home with the seat's key. Each may run again, so a retire that stops
// keeps the home and the next one goes on.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import { runNative } from "./native.mjs";
import { SEAT_HOME, STEPS, artifactRefs } from "./receipt.mjs";
import { EFFECT_TIMEOUT_MS, KEY_HOLDER_TIMEOUT_MS, NATIVE_TIMEOUT_MS, admittedSeat, sleepFor } from "./seat-start.mjs";

/** A hosted team's service records a leave and answers it pending; its own worker then revokes
 *  the certificate, and the same leave asked again answers left. The retire asks again every
 *  LEAVE_ASK_AGAIN_MS while less than LEAVE_WAIT_MS has passed since the first pending answer. */
export const LEAVE_WAIT_MS = 20_000;
export const LEAVE_ASK_AGAIN_MS = 5_000;

const incomplete = (reason, warning) => ({ meta: { retired: false, reason }, warning: `aweb.messaging: ${warning}` });
const STEP_STATES = new Set(["unstarted", "intended", "done"]);
const NOTHING = { meta: { retired: false, reason: "nothing-to-delete" } };

/** Read the exact bytes pinned by a step in the fixed artifact directory. */
function pinnedArtifact(home, step, kind, ref) {
  const path = artifactRefs(home)[kind](step);
  if (ref?.path !== path) return null;
  try {
    const bytes = readFileSync(path);
    if (createHash("sha256").update(bytes).digest("hex") !== ref.sha256) return null;
    return JSON.parse(bytes);
  } catch { return null; }
}

/** The client a retire runs. A move of this module (lib/seat-upgrade.mjs) sets the agent's client in its
 *  settings, and the binding keeps the client of the start: the settings' client runs when it is another
 *  path and its bytes are the digest the settings pin. Else the binding's runs, as it always has, so a
 *  retire refuses nothing more than it did before a move existed. */
function retiringClient(env, receipt) {
  const bound = receipt.binding.client.path;
  let s;
  try { s = JSON.parse(env.OATS_SETTINGS || "{}"); } catch { s = null; }
  if (typeof s?.client_path !== "string" || s.client_path === bound) return bound;
  let digest = null;
  try { digest = createHash("sha256").update(readFileSync(s.client_path)).digest("hex"); } catch { /* missing */ }
  return digest === s.client_sha256 ? s.client_path : bound;
}

function admittedMember(receipt, home) {
  const admission = pinnedArtifact(home, "admit", "result", receipt.steps.admit.result)?.admission;
  return admission?.team_id === receipt.binding.team.id &&
    typeof admission.certificate_id === "string" && admission.certificate_id &&
    typeof admission.member_did_key === "string" && admission.member_did_key ? admission : null;
}

/** Runs the bound client; null when it succeeded, else `why` not, and what it `said` of it. */
function failed(run, receipt, argv, timeoutMs = NATIVE_TIMEOUT_MS) {
  const answer = run([receipt.client, ...argv], { timeoutMs });
  if (answer.status === 0) return null;
  const error = answer.json?.error;
  return { said: error?.message, why: `aweb ${argv.slice(argv[0] === "--identity-home" ? 2 : 0).slice(0, 3).join(" ")}: ${error?.message ?? `exited ${answer.status}`}` };
}

/** What the connect of a program's seat answers when its same intent runs again: the first run's answer never
 *  came, and the service has one workspace for a member, so a second run makes no second one. */
function connectedAgain(receipt, home, run) {
  const { binding, steps: { connect } } = receipt;
  if (!pinnedArtifact(home, "connect", "intent", connect.intent)) return null;
  const { status, json } = run([receipt.client, "--identity-home", join(home, SEAT_HOME), "team", "connect", "--team", binding.team.id,
    "--service", binding.team.api_base, "--expected-binding-file", connect.intent.path, "--json"], { timeoutMs: NATIVE_TIMEOUT_MS });
  const ours = json?.binding_id === binding.binding_id && json.attempt_key === connect.attempt_key && json.intent_sha256 === connect.intent.sha256;
  return status === 0 && ours ? json : null;
}

/** `now()` reads a monotonic clock in milliseconds, and `sleep(ms)` waits. `program`: the seat is a program's
 *  (lib/programs.mjs of the framework). Nobody but this undoes it, so what a start left unsettled, and the
 *  seat's own client can settle, it settles first: a hosted accept, by the seat's record, and a connect. */
export function retireSeat(env, run = runNative, { now = () => performance.now(), sleep = sleepFor, program = false } = {}) {
  const home = realpathSync(env.OATS_INSTANCE_HOME);
  let receipt;
  try { receipt = JSON.parse(env.OATS_META || "{}"); } catch { receipt = null; }
  const empty = receipt && typeof receipt === "object" && Object.keys(receipt).length === 0;
  if (!empty && (receipt?.v !== 1 || !receipt.binding || !receipt.steps || !STEPS.every((s) => STEP_STATES.has(receipt.steps[s]?.state)))) {
    return incomplete("seat_receipt_unreadable", "the seat receipt handed to retire is not one this capability writes; the home is kept for its owner");
  }
  if (!empty && receipt.binding.instance_home !== home) {
    return incomplete("binding_instance_home_mismatch", `the seat was bound at ${receipt.binding.instance_home}, and this home is ${home}; restore the home at its bound path to reconcile it`);
  }
  // This version writes its seat at one fixed path; a receipt naming any other, or none, cannot
  // say where the seat is, so the absence check never follows it.
  const seatHome = join(home, SEAT_HOME);
  if (!empty && receipt.binding.seat_home !== seatHome) {
    return incomplete("binding_seat_home_mismatch", `the seat receipt names the seat home ${JSON.stringify(receipt.binding.seat_home ?? null)}, and this capability's seat home is ${seatHome}; the home is kept for its owner`);
  }
  if (!empty && STEPS.some((s) => receipt.steps[s].state !== "unstarted")) return undo({ ...receipt, client: retiringClient(env, receipt) }, home, env, run, now, sleep, program);
  if (existsSync(seatHome)) {
    return incomplete("seat_home_unaccounted", `${seatHome} exists, and no step of the receipt made it; the home is kept for its owner`);
  }
  return NOTHING;
}

function undo(receipt, home, env, run, now, sleep, program) {
  const { steps, binding } = receipt;
  if ((steps.connect.state !== "unstarted" && steps.admit.state !== "done") ||
      (steps.wake.state !== "unstarted" && steps.connect.state !== "done")) {
    return incomplete("seat_receipt_unreadable", "the receipt has a workspace or wake step without confirmed earlier steps; the home is kept");
  }
  if (steps.wake.state !== "unstarted") {
    const not = failed(run, receipt, ["wake", "deregister", "--home", home]);
    if (not) return incomplete("seat_wake_registered", `${not.why}; the agent is still registered for wakes, and its home is kept`);
  }
  let s;
  try { s = JSON.parse(env.OATS_SETTINGS || "{}"); } catch {}
  if (!s || typeof s !== "object") return incomplete("seat_receipt_unreadable", "retirement settings could not be read; the home is kept");
  let member = null;
  if (steps.admit.state === "intended" && s.team_key_holder) {
    // The key holder was asked, for a short time: past it, asking the same again says whether it answered.
    const intent = pinnedArtifact(home, "admit", "intent", steps.admit.intent);
    const a = intent?.call?.arguments;
    if (a?.team !== binding.team.name || a?.namespace !== binding.team.namespace ||
        typeof a.did !== "string" || typeof a.name !== "string") {
      return incomplete("seat_admission_unreadable", "the original admission intent could not be verified; the home is kept");
    }
    const answer = run([receipt.client, "id", "team", "add-member", "--team", a.team, "--namespace", a.namespace, "--did", a.did, "--name", a.name, "--local", "--expected-binding-file", steps.admit.intent.path, "--key-holder", "--json"], { timeoutMs: KEY_HOLDER_TIMEOUT_MS });
    const { attempt_key: attemptKey, intent: { sha256: intentSha256 } } = steps.admit;
    const admitted = answer.status === 0 && admittedSeat(binding, { did_key: a.did })(answer, { bindingId: binding.binding_id, attemptKey, intentSha256 });
    if (admitted && admitted.kept !== undefined) member = admitted.json.admission;
    if (!member) return incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${answer.json?.error?.message ?? `exited ${answer.status}`}); the home is kept`);
  } else if (steps.admit.state === "intended" && s.team_founder_home && binding.team.admission === "handoff") {
    // The founder home's admission did not end, and only that home's own record of this attempt
    // says how far it went. So the same request runs again (docs/design/aweb-cli.md, the guarded
    // admission: the same request file F continues its attempt): it answers from that record, and
    // where the start kept none it admits the seat now. Either way the membership it names is
    // removed below. The founder home signs for what the request names, so it runs only when the
    // request is the bytes the receipt pins, at the fixed artifact path, and only for a hand-off
    // binding: a start asks a founder home for no other.
    const unsettled = (said) => incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${said}); the home is kept, and the next retire asks again`);
    const intent = pinnedArtifact(home, "admit", "intent", steps.admit.intent);
    const a = intent?.call?.arguments;
    if (a?.team !== binding.team.name || a?.namespace !== binding.team.namespace ||
        typeof a.did !== "string" || typeof a.name !== "string") {
      return incomplete("seat_admission_unreadable", "the original admission intent could not be verified; the home is kept");
    }
    const answer = run([receipt.client, "id", "team", "add-member", "--team", a.team, "--namespace", a.namespace, "--did", a.did, "--name", a.name, "--local", "--expected-binding-file", steps.admit.intent.path, "--founder-home", s.team_founder_home, "--json"], { timeoutMs: EFFECT_TIMEOUT_MS });
    const { attempt_key: attemptKey, intent: { sha256: intentSha256 } } = steps.admit;
    const admitted = answer.status === 0 && admittedSeat(binding, { did_key: a.did })(answer, { bindingId: binding.binding_id, attemptKey, intentSha256 });
    if (!admitted) return unsettled(answer.json?.error?.message ?? `aweb id team add-member exited ${answer.status}`);
    const named = admitted.kept !== undefined ? admitted.json.admission : null;
    if (typeof named?.certificate_id === "string" && named.certificate_id && typeof named.member_did_key === "string" && named.member_did_key) member = named;
    // With no member to remove, only this attempt's certificate shown revoked at the team's
    // registry settles it: an earlier retire removed the member, and nothing is left to remove.
    else if (admitted.refusal && answer.json.status === "not_current" && answer.json.registration === "revoked") return { meta: { retired: true } };
    else return unsettled(admitted.refusal?.message ?? `the admission answered ${admitted.why ?? "with no certificate"}`);
  } else if (steps.admit.state === "intended" && binding.team.admission === "hosted" && (s.owner_act_file !== undefined || program)) {
    // A seat a machine started on its owner's act, or a program's, whose accept at the team's service did not end.
    // The seat's own record of that accept says whether it became a member: the client reads it and
    // sends nothing (`aweb id team accept-invitation --outcome`, the same intent). Not admitted, there
    // is no member to remove, and the home goes, so the owner's next start of the name is a new one.
    // Admitted, the member it names is removed below. A record that cannot say keeps the home.
    const unsettled = (said) => incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${said}); the home is kept`);
    const intent = pinnedArtifact(home, "admit", "intent", steps.admit.intent);
    const a = intent?.call?.arguments;
    if (a?.team !== binding.team.name || a?.namespace !== binding.team.namespace || a?.api_base !== binding.team.api_base ||
        typeof a.name !== "string" || typeof a.invitation_file !== "string") {
      return incomplete("seat_admission_unreadable", "the original admission intent could not be verified; the home is kept");
    }
    const answer = run([receipt.client, "--identity-home", join(home, SEAT_HOME), "id", "team", "accept-invitation", "--team", a.team, "--namespace", a.namespace, "--name", a.name, "--service", a.api_base, "--invitation-file", a.invitation_file, "--expected-binding-file", steps.admit.intent.path, "--outcome", "--json"], { timeoutMs: NATIVE_TIMEOUT_MS });
    const said = answer.json;
    if (answer.status !== 0 || said?.binding_id !== binding.binding_id || said.attempt_key !== steps.admit.attempt_key || said.intent_sha256 !== steps.admit.intent.sha256) {
      return unsettled(said?.error?.message ?? `aweb id team accept-invitation --outcome exited ${answer.status}`);
    }
    if (said.status === "not_admitted") {
      // The invitation the start had written for this seat, at the path its pinned intent names,
      // is outside the home and may never have been sent: it goes with the home.
      rmSync(a.invitation_file, { force: true });
      return { meta: { retired: true } };
    }
    const named = said.status === "admitted" ? said.admission : null;
    if (named?.team_id !== binding.team.id || typeof named.certificate_id !== "string" || !named.certificate_id ||
        typeof named.member_did_key !== "string" || !named.member_did_key) return unsettled("the seat's record of its accept does not say");
    member = named;
  } else if (steps.admit.state === "intended") {
    return incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known; the home is kept`);
  }
  if (steps.admit.state === "done") {
    member = admittedMember(receipt, home);
    if (!member) return incomplete("seat_admission_unreadable", "the admission's result in the home is not the one the receipt pins; the home is kept");
  }
  if (!member) return { meta: { retired: true } };

  const founder = s.team_founder_home, keyHolder = s.team_key_holder;
  const { team } = binding;
  const hosted = team.admission === "hosted";
  const certificate = member.certificate_id;
  const seat = ["--identity-home", join(home, SEAT_HOME)];
  const controller = keyHolder ? ["--key-holder"] : ["--founder-home", founder];

  if (!founder && !keyHolder && !hosted) return incomplete("seat_member", `this agent is a member of ${team.id}, and this retire has no founder home to remove it with: whoever holds the team's key reconciles member certificate ${certificate}; the home is kept`);

  if (!hosted && steps.connect.state !== "unstarted") {
    // An intended connect may have created a workspace. Never revoke the
    // certificate while the seat might still need it to clean that workspace.
    const connected = steps.connect.state === "done" ? pinnedArtifact(home, "connect", "result", steps.connect.result) : program && connectedAgain(receipt, home, run);
    if (connected?.status !== "connected" || connected.team_id !== team.id ||
        connected.aweb_url !== team.api_base || typeof connected.workspace_id !== "string" || !connected.workspace_id) {
      return incomplete("seat_workspace_unsettled", "the exact workspace is unconfirmed; reconcile this seat's original connect before revoking; the home is kept");
    }
    const workspace = connected.workspace_id;
    const answer = run([receipt.client, ...seat, "workspace", "delete", workspace, "--retire-member",
      "--expect-certificate", certificate, ...controller, "--json"], { timeoutMs: keyHolder ? EFFECT_TIMEOUT_MS : NATIVE_TIMEOUT_MS });
    const release = answer.json?.release;
    if (answer.status === 0 && answer.json?.identity_deleted === true && answer.json.alias_released === true &&
        release?.effect === "retire_member" && release.outcome === "confirmed" && release.code === "retired_and_revoked" &&
        release.team_id === team.id && release.subject?.did === member.member_did_key &&
        release.target?.workspace_id === workspace && release.target?.certificate_id === certificate) {
      // The client says when the agent's own key was lost, so that it signed nothing of its end.
      return { meta: { retired: true }, ...(answer.json.member_key_gone === true
        ? { warning: "aweb.messaging: this agent's key was gone, so it was removed from the team with your authority" } : {}) };
    }
    const next = release?.next_step || answer.json?.error?.message || "exact workspace cleanup and revocation were not confirmed";
    return incomplete("seat_workspace_unsettled", `${next}; the home and its retirement evidence are kept`);
  }

  // A seat that never connected has only a certificate to release. The
  // hosted service owns its leave and decides its completion.
  const named = ["--team", team.name, "--namespace", team.namespace, "--cert-id", certificate];
  const leave = hosted || keyHolder;
  const argv = leave ? [...seat, "id", "team", "leave", ...named, "--service", team.api_base, ...(hosted ? [] : controller), "--json"]
    : ["id", "team", "remove-member", ...named, ...controller, "--json"];
  const ask = () => run([receipt.client, ...argv], { timeoutMs: keyHolder ? KEY_HOLDER_TIMEOUT_MS : NATIVE_TIMEOUT_MS });
  let answer = ask();
  // The service's own leave, recorded and not yet completed: the same request is asked again
  // while the wait lasts. Any other answer ends it, as it did.
  const pending = () => hosted && answer.status === 0 && answer.json?.status === "pending";
  for (const since = now(); pending() && now() - since < LEAVE_WAIT_MS;) {
    sleep(LEAVE_ASK_AGAIN_MS);
    answer = ask();
  }
  const result = answer.json;
  const confirmed = leave ? result?.status === "left" : ["revoked", "already_revoked"].includes(result?.status);
  if (answer.status === 0 && confirmed && result.team_id === team.id && result.certificate_id === certificate) {
    return { meta: { retired: true } };
  }
  const said = result?.error?.message;
  const why = said || (result?.status === "pending" ? "the team's service has recorded the leave and revocation is pending" : "the exact certificate revocation was not confirmed");
  return { ...incomplete("seat_member", `aweb id team ${leave ? "leave" : "remove-member"}: ${why}; the home is kept`),
    ...(keyHolder && said ? { refusal: said } : {}) };
}
