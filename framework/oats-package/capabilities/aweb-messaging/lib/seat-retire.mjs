// The seat's retire: undo what the receipt the kernel hands back (OATS_META) proves the start did
// outside the home, and nothing beyond it (seat-binding r4 §5-6). An ephemeral agent's id dies with
// it (product spec section 13): its wake registration is removed and its membership revoked, and
// the kernel then removes the home with the seat's key. Each may run again, so a retire that stops
// keeps the home and the next one goes on.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { runNative } from "./native.mjs";
import { SEAT_HOME, STEPS, artifactRefs } from "./receipt.mjs";
import { EFFECT_TIMEOUT_MS, KEY_HOLDER_TIMEOUT_MS, NATIVE_TIMEOUT_MS, admittedSeat } from "./seat-start.mjs";

const incomplete = (reason, warning) => ({ meta: { retired: false, reason }, warning: `aweb.messaging: ${warning}` });
const NOTHING = { meta: { retired: false, reason: "nothing-to-delete" } };

/** The ID of the certificate the admission answered, from the result the receipt pins; null when it is not there. */
function admittedCertificate(receipt, home) {
  try {
    const bytes = readFileSync(artifactRefs(home).result("admit"));
    if (createHash("sha256").update(bytes).digest("hex") !== receipt.steps.admit.result.sha256) return null;
    const { team_id, certificate_id } = JSON.parse(bytes).admission;
    return team_id === receipt.binding.team.id && typeof certificate_id === "string" && certificate_id ? certificate_id : null;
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

/** Runs the bound client; null when it succeeded, else `why` not, and what it `said` of it. */
function failed(run, receipt, argv, timeoutMs = NATIVE_TIMEOUT_MS) {
  const answer = run([receipt.client, ...argv], { timeoutMs });
  if (answer.status === 0) return null;
  const error = answer.json?.error;
  return { said: error?.message, why: `aweb ${argv.slice(argv[0] === "--identity-home" ? 2 : 0).slice(0, 3).join(" ")}: ${error?.message ?? `exited ${answer.status}`}` };
}

export function retireSeat(env, run = runNative) {
  const home = realpathSync(env.OATS_INSTANCE_HOME);
  let receipt;
  try { receipt = JSON.parse(env.OATS_META || "{}"); } catch { receipt = null; }
  const empty = receipt && typeof receipt === "object" && Object.keys(receipt).length === 0;
  if (!empty && (receipt?.v !== 1 || !receipt.binding || !receipt.steps || !STEPS.every((s) => receipt.steps[s]?.state))) {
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
  if (!empty && STEPS.some((s) => receipt.steps[s].state !== "unstarted")) return undo({ ...receipt, client: retiringClient(env, receipt) }, home, env, run);
  if (existsSync(seatHome)) {
    return incomplete("seat_home_unaccounted", `${seatHome} exists, and no step of the receipt made it; the home is kept for its owner`);
  }
  return NOTHING;
}

function undo(receipt, home, env, run) {
  const { steps, binding } = receipt;
  if (steps.wake.state !== "unstarted") {
    const not = failed(run, receipt, ["wake", "deregister", "--home", home]);
    if (not) return incomplete("seat_wake_registered", `${not.why}; the agent is still registered for wakes, and its home is kept`);
  }
  const s = JSON.parse(env.OATS_SETTINGS || "{}");
  let certificate = null;
  // The start's own admit request, asked again of the admitter `how` selects. The admitter signs
  // for what the request names, so the request is read once and must be the bytes the receipt
  // pins before anything runs: `unread` says why it is not, and then nothing ran. Otherwise the
  // command's `answer`, how that answer reads as this attempt's (`admitted`: admittedSeat, or false
  // when the command refused), and the `certificate` a kept answer names, null when it names none.
  const askedAgain = (how, timeoutMs) => {
    const { attempt_key: attemptKey, intent } = steps.admit;
    let a;
    try {
      const bytes = readFileSync(intent.path);
      if (createHash("sha256").update(bytes).digest("hex") !== intent.sha256) return { unread: "its admit request is not the one the receipt pins" };
      ({ arguments: a } = JSON.parse(bytes).call);
    } catch (e) { return { unread: `its admit request cannot be read: ${e.message}` }; }
    const answer = run([receipt.client, "id", "team", "add-member", "--team", a.team, "--namespace", a.namespace, "--did", a.did, "--name", a.name, "--local", "--expected-binding-file", intent.path, ...how, "--json"], { timeoutMs });
    const admitted = answer.status === 0 && admittedSeat(binding, { did_key: a.did })(answer, { bindingId: binding.binding_id, attemptKey, intentSha256: intent.sha256 });
    const id = admitted && admitted.kept !== undefined ? admitted.json.admission.certificate_id : null;
    return { answer, admitted, certificate: typeof id === "string" && id ? id : null };
  };
  if (steps.admit.state === "intended" && s.team_key_holder) {
    // The key holder was asked, for a short time: past it, asking the same again says whether it answered.
    const asked = askedAgain(["--key-holder"], KEY_HOLDER_TIMEOUT_MS);
    if (asked.unread) return incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${asked.unread}); the home is kept`);
    const { answer } = asked;
    certificate = asked.certificate;
    if (!certificate && answer.json?.error?.code !== "key_holder_unanswered") return incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${answer.json?.error?.message ?? `exited ${answer.status}`}); the home is kept`);
  } else if (steps.admit.state === "intended" && s.team_founder_home) {
    // The founder home's admission did not end, and only that home's own record of this attempt
    // says how far it went. So the same request runs again (docs/design/aweb-cli.md, the guarded
    // admission: the same F continues its attempt): it answers from that record, and where the
    // start kept none it admits the seat now. Either way the membership it names is removed below.
    const unsettled = (said) => incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known (${said}); the home is kept, and the next retire asks again`);
    const asked = askedAgain(["--founder-home", s.team_founder_home], EFFECT_TIMEOUT_MS);
    if (asked.unread) return unsettled(asked.unread);
    const { answer, admitted } = asked;
    if (!admitted) return unsettled(answer.json?.error?.message ?? `aweb id team add-member exited ${answer.status}`);
    certificate = asked.certificate;
    // With no certificate to remove, only this attempt's certificate shown revoked at the team's
    // registry settles it: an earlier retire removed the member, and nothing is left to remove.
    if (!certificate && !(admitted.refusal && answer.json.status === "not_current" && answer.json.registration === "revoked")) return unsettled(admitted.refusal?.message ?? `the admission answered ${admitted.why ?? "with no certificate"}`);
  } else if (steps.admit.state === "intended") {
    return incomplete("seat_admission_unsettled", `whether this agent became a member of ${binding.team.id} is not known; the home is kept`);
  }
  if (steps.admit.state === "done") {
    certificate = admittedCertificate(receipt, home);
    if (!certificate) return incomplete("seat_admission_unreadable", "the admission's result in the home is not the one the receipt pins; the home is kept");
  }
  if (certificate) {
    const founder = s.team_founder_home, keyHolder = s.team_key_holder;
    const { team } = binding, named = ["--team", team.name, "--namespace", team.namespace, "--cert-id", certificate];
    // The holder of a key kept elsewhere, a hosted team's service or a founder's computer, ends the membership for the seat's own key.
    const hosted = team.admission === "hosted";
    if (!founder && !keyHolder && !hosted) return incomplete("seat_member", `this agent is a member of ${binding.team.id}, and this retire has no founder home to remove it with: whoever holds the team's key removes the member certificate ${certificate}; the home is kept`);
    const not = failed(run, receipt, hosted || keyHolder ? ["--identity-home", join(home, SEAT_HOME), "id", "team", "leave", ...named, "--service", team.api_base, ...(hosted ? [] : ["--key-holder"]), "--json"]
      : ["id", "team", "remove-member", ...named, "--founder-home", founder, "--json"], keyHolder ? KEY_HOLDER_TIMEOUT_MS : NATIVE_TIMEOUT_MS);
    if (not) return { ...incomplete("seat_member", `${not.why}; the agent is still a member of ${binding.team.id}, and its home is kept`), ...(keyHolder && not.said ? { refusal: not.said } : {}) };
  }
  return { meta: { retired: true } };
}
