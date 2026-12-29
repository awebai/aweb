// The seat's retire: undo what the receipt the kernel hands back (OATS_META) proves the start did
// outside the home, and nothing beyond it (seat-binding r4 §5-6). An ephemeral agent's id dies with
// it (product spec section 13): its wake registration is removed and its membership revoked, and
// the kernel then removes the home with the seat's key. Each may run again, so a retire that stops
// keeps the home and the next one goes on. What the home can no longer say (an admission whose answer
// never came, evidence that is gone with a part of the home) the team's registry does: it has every
// certificate of the team, the revoked ones too, and this agent is known there by its own key. A
// registry that gives no answer says nothing, and never that there is no certificate.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, rmSync, statSync, utimesSync } from "node:fs";
import { basename, join } from "node:path";
import { runNative } from "./native.mjs";
import { pairClient } from "./permanent-run.mjs";
import { SEAT_HOME, STEPS, artifactRefs } from "./receipt.mjs";
import { EFFECT_TIMEOUT_MS, KEY_HOLDER_TIMEOUT_MS, NATIVE_TIMEOUT_MS, admittedSeat, sleepFor } from "./seat-start.mjs";

/** A hosted team's service records a leave and answers it pending; its own worker then revokes
 *  the certificate, and the same leave asked again answers left. The retire asks again every
 *  LEAVE_ASK_AGAIN_MS while less than LEAVE_WAIT_MS has passed since the first pending answer. */
export const LEAVE_WAIT_MS = 20_000;
export const LEAVE_ASK_AGAIN_MS = 5_000;

/** How long after an admission's request was written, or asked again by a retire, somebody may still
 *  answer it. A start asks for HOOK_BUDGET_MS at the most, a key holder's request lives a minute, and a
 *  run of the client on this computer is ended at its limit: twice all of that. */
export const ASK_ENDS_MS = 10 * 60_000;
/** The list of a large team is longer than any other answer of the client. */
const ROSTER_MAX_BYTES = 64 * 1024 * 1024;

const incomplete = (reason, warning) => ({ meta: { retired: false, reason }, warning: `aweb.messaging: ${warning}` });
const STEP_STATES = new Set(["unstarted", "intended", "done"]);
const NOTHING = { meta: { retired: false, reason: "nothing-to-delete" } };

const RETIRED = { meta: { retired: true } };
const shellQuoted = (word) => /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;
/** An incomplete cleanup that says, to whoever retires, what may still exist and the command that settles it. */
const stuck = (reason, said) => ({ ...incomplete(reason, said), refusal: said });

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

/** Whether the file that a step pins at its fixed path is not there: a removal of the home that stopped
 *  half-way took it. One that is there with other bytes is not lost, and nothing is read in its place. */
const lost = (home, step, kind, ref) => typeof ref?.sha256 === "string" && ref.path === artifactRefs(home)[kind](step) && !existsSync(ref.path);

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

/** The key of this agent, from what its receipt pins, or null: never from another file of its home. */
function memberKey({ steps }, home) {
  const said = [["admit", "result", (j) => j.admission?.member_did_key], ["admit", "intent", (j) => j.seat?.did_key ?? j.call?.arguments?.did], ["create", "result", (j) => j.seat?.did_key]];
  for (const [step, kind, key] of said) {
    const found = pinnedArtifact(home, step, kind, steps[step][kind]);
    const did = found && key(found);
    if (typeof did === "string" && did) return did;
  }
  return null;
}

/** Every certificate of the agent's team, the revoked ones too, as the person it answers to reads them at
 *  the registry it was admitted at: `{ members }`, or `{ why }` when there is no such list. A list without a
 *  row, or with one that does not say whose it is, is no list: whoever reads it is a member too. */
function teamList({ binding, client }, run) {
  const { team, person, issuer } = binding;
  const { status, json } = run([client, "id", "team", "members", "--team-id", team.id, "--include-revoked",
    ...(person ? ["--human", person, "--human-domain", issuer?.domain] : []), ...(team.registry_url ? ["--registry", team.registry_url] : []), "--json"],
  { timeoutMs: NATIVE_TIMEOUT_MS, maxBytes: ROSTER_MAX_BYTES });
  const text = (value) => typeof value === "string" && value !== "";
  const list = status === 0 && json?.team_id === team.id && Array.isArray(json.members) && json.members.length > 0 &&
    json.members.every((m) => text(m?.certificate_id) && text(m.member_did_key));
  return list ? { members: json.members } : { why: json?.error?.message ?? `aweb id team members exited ${status}, with no list of the team` };
}

/** What the team's registry says of this agent: by its key; and by its name `name`, under which alone it was
 *  admitted, where nothing pinned holds its key. One of
 *  `{ why }`: it said nothing; `{ none }`: it has no certificate of the agent, and never had;
 *  `{ ended }`: each one it has is revoked, `"key"` for certificates of this agent's own key, and `"name"` for
 *  ones of its name, which can be an earlier agent's; `{ member }`: the active one, of this agent's own key;
 *  `{ other }`: an active one of its name, which nothing here shows to be this agent's. */
function registrySays(receipt, home, name, run) {
  const { members, why } = teamList(receipt, run);
  if (why) return { why };
  const key = memberKey(receipt, home);
  if (!key && members.some((m) => typeof m.alias !== "string" || !m.alias)) return { why: "its list has a member without a name" };
  const own = members.filter((m) => (key ? m.member_did_key === key : m.alias === name));
  const active = own.filter((m) => !m.revoked_at);
  if (active.length > 1) return { why: `the registry shows ${active.length} active certificates of it` };
  if (!active.length) return own.length ? { ended: key ? "key" : "name" } : { none: true };
  const { certificate_id, member_did_key, alias } = active[0];
  return key ? { member: { team_id: receipt.binding.team.id, certificate_id, member_did_key } } : { other: { certificate_id, alias } };
}

/** Whether no ask of this admission can still be answered. The request's file is as old as the last ask of
 *  this version (askNow). An earlier one's retire asked and marked nothing there, but like every retire that
 *  keeps the home it wrote its marker into it: so the home's own time counts as well. */
function asksEnded({ steps }, home) {
  const { intent } = steps.admit;
  if (!pinnedArtifact(home, "admit", "intent", intent) && !lost(home, "admit", "intent", intent)) return false;
  try { return Date.now() - Math.max(...[home, intent.path].map((path) => statSync(path, { throwIfNoEntry: false })?.mtimeMs ?? 0)) >= ASK_ENDS_MS; } catch { return false; }
}
/** Mark the request as asked now, before it is asked again: without the mark it is not asked. */
function askNow(path) {
  try { const at = new Date(); utimesSync(path, at, at); return true; } catch { return false; }
}

/** What the connect of a seat answers when its same intent runs again → `{ joined }`, or `{ why }` it did not:
 *  the first run's answer never came, and the service has one workspace for a member, so a second run makes
 *  no second one. */
function connectedAgain(receipt, home, run) {
  const { binding, steps: { connect } } = receipt;
  if (!pinnedArtifact(home, "connect", "intent", connect.intent)) return { why: "the home does not hold its connect's request" };
  const { status, json } = run([receipt.client, "--identity-home", join(home, SEAT_HOME), "team", "connect", "--team", binding.team.id,
    "--service", binding.team.api_base, "--expected-binding-file", connect.intent.path, "--json"], { timeoutMs: NATIVE_TIMEOUT_MS });
  const ours = json?.binding_id === binding.binding_id && json.attempt_key === connect.attempt_key && json.intent_sha256 === connect.intent.sha256;
  return status === 0 && ours ? { joined: json } : { why: json?.error?.message ?? `aweb team connect exited ${status}, with no answer to its request` };
}

/** `now()` reads a monotonic clock in milliseconds, and `sleep(ms)` waits. `program`: the seat is a program's
 *  (lib/programs.mjs of the framework), which no `aweb retire` names: only the words of an answer differ. */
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
  // From the installed pair, its own client runs: the one of the start can be gone with its version.
  if (!empty && STEPS.some((s) => receipt.steps[s].state !== "unstarted")) return undo({ ...receipt, client: pairClient()?.path ?? retiringClient(env, receipt) }, home, env, run, now, sleep, program);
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
  const { team } = binding, hosted = team.admission === "hosted";
  const name = env.OATS_INSTANCE ?? basename(home);
  const again = program ? "run this again" : `run \`aweb retire ${name}\` again`, later = `${again} in ${ASK_ENDS_MS / 60_000} minutes`;
  const founder = s.team_founder_home, keyHolder = s.team_key_holder;
  const controller = keyHolder ? ["--key-holder"] : ["--founder-home", founder];
  // Who can end a member that this retire cannot, and with what: the team's key signs it.
  const key = founder || !team.admission_home ? ["aweb", ` --founder-home ${founder ? shellQuoted(founder) : "<the home with the team's key>"}`] : [`aweb --identity-home ${shellQuoted(team.admission_home)}`, ""];
  const endIt = (id) => hosted ? "remove the member on the team's page" : `run \`${key[0]} id team remove-member --team ${team.name} --namespace ${team.namespace} --cert-id ${id}${key[1]}\``;
  const ofItsName = (reason, { alias, certificate_id }) => stuck(reason, `${team.id} has an active member ${alias}, certificate ${certificate_id}, and nothing left in this home shows whether it is this agent; the home is kept. If it is, ${endIt(certificate_id)}, then ${again}. If it is not, ${program ? `delete ${home}` : `\`aweb retire ${name} --force\` removes this home and leaves that member as it is`}`);

  let member = null, registry = null;
  if (steps.admit.state === "intended" && !hosted && asksEnded(receipt, home)) {
    // Nobody can still answer the start's request, so the registry says what came of it. One that was
    // handed over as a file has no end while the file is there.
    registry = registrySays(receipt, home, name, run);
    const request = s.team_admission_handoff && join(s.team_admission_handoff, `${binding.binding_id}.admit.json`);
    if (registry.none && request && existsSync(request)) return stuck("seat_admission_unsettled", `this agent is no member of ${team.id} yet, and its admit request ${request} can still be answered; the home is kept. Remove that file, then ${later}`);
    if (registry.none || registry.ended) return RETIRED;
    if (registry.other) return ofItsName("seat_admission_unsettled", registry.other);
    member = registry.member ?? null;
  }
  // What a retire says that asked and was not told: the registry can say it once no ask is open.
  const unsettled = (said) => stuck("seat_admission_unsettled", `whether this agent became a member of ${team.id} is not known (${said}${registry?.why ? `; the team's registry gave no answer: ${registry.why}` : ""}); the home is kept, and the next retire asks again: ${later}, when the team's registry can say it`);
  // The request to ask again with is not in the home: it is gone, or its bytes are not the start's.
  const unverified = () => lost(home, "admit", "intent", steps.admit.intent) ? unsettled("its request is gone from the home") : incomplete("seat_admission_unreadable", "the original admission intent could not be verified; the home is kept");
  if (member) {
    // The registry names this agent's own certificate: it is released below.
  } else if (steps.admit.state === "intended" && !hosted && (keyHolder || (founder && team.admission === "handoff"))) {
    // Who was asked is asked the same again (docs/design/aweb-cli.md, the guarded admission: the same
    // request file F continues its attempt). The key holder says whether it answered in its short time;
    // a founder home answers from its own record of this attempt, and where the start kept none it
    // admits the seat now. Either way the membership it names is removed below. They sign for what the
    // request names, so it is asked only when it is the bytes the receipt pins, at the fixed artifact
    // path, and a founder home only for a hand-off binding: a start asks one for no other.
    const a = pinnedArtifact(home, "admit", "intent", steps.admit.intent)?.call?.arguments;
    if (a?.team !== team.name || a?.namespace !== team.namespace ||
        typeof a.did !== "string" || typeof a.name !== "string") return unverified();
    if (!askNow(steps.admit.intent.path)) return unsettled("its request could not be marked as asked again");
    const answer = run([receipt.client, "id", "team", "add-member", "--team", a.team, "--namespace", a.namespace, "--did", a.did, "--name", a.name, "--local", "--expected-binding-file", steps.admit.intent.path, ...controller, "--json"], { timeoutMs: keyHolder ? KEY_HOLDER_TIMEOUT_MS : EFFECT_TIMEOUT_MS });
    const { attempt_key: attemptKey, intent: { sha256: intentSha256 } } = steps.admit;
    const admitted = answer.status === 0 && admittedSeat(binding, { did_key: a.did })(answer, { bindingId: binding.binding_id, attemptKey, intentSha256 });
    if (!admitted) return unsettled(answer.json?.error?.message ?? `aweb id team add-member exited ${answer.status}`);
    const named = admitted.kept !== undefined ? admitted.json.admission : null;
    if (typeof named?.certificate_id === "string" && named.certificate_id && typeof named.member_did_key === "string" && named.member_did_key) member = named;
    // With no member to remove, only this attempt's certificate shown revoked at the team's
    // registry settles it: an earlier retire removed the member, and nothing is left to remove.
    else if (admitted.refusal && answer.json.status === "not_current" && answer.json.registration === "revoked") return RETIRED;
    else return unsettled(admitted.refusal?.message ?? `the admission answered ${admitted.why ?? "with no certificate"}`);
  } else if (steps.admit.state === "intended" && hosted) {
    // An accept at the team's service that did not end. The seat's own record of that accept says
    // whether it became a member: the client reads it and sends nothing (`aweb id team
    // accept-invitation --outcome`, the same intent). Not admitted, there is no member to remove,
    // and the home goes, so the owner's next start of the name is a new one.
    // Admitted, the member it names is removed below. A record that cannot say leaves it to the
    // registry; and there "no certificate" settles nothing, since the service can finish a join later.
    const a = pinnedArtifact(home, "admit", "intent", steps.admit.intent)?.call?.arguments;
    const whole = a?.team === team.name && a.namespace === team.namespace && a.api_base === team.api_base &&
      typeof a.name === "string" && typeof a.invitation_file === "string";
    if (!whole && !lost(home, "admit", "intent", steps.admit.intent)) return unverified();
    const answer = whole ? run([receipt.client, "--identity-home", join(home, SEAT_HOME), "id", "team", "accept-invitation", "--team", a.team, "--namespace", a.namespace, "--name", a.name, "--service", a.api_base, "--invitation-file", a.invitation_file, "--expected-binding-file", steps.admit.intent.path, "--outcome", "--json"], { timeoutMs: NATIVE_TIMEOUT_MS })
      : { json: { error: { message: "its request is gone from the home" } } };
    const said = answer.json;
    const ours = answer.status === 0 && said?.binding_id === binding.binding_id && said.attempt_key === steps.admit.attempt_key && said.intent_sha256 === steps.admit.intent.sha256;
    if (ours && said.status === "not_admitted") {
      // The invitation the start had written for this seat, at the path its pinned intent names,
      // is outside the home and may never have been sent: it goes with the home.
      rmSync(a.invitation_file, { force: true });
      return RETIRED;
    }
    const named = ours && said.status === "admitted" ? said.admission : null;
    if (named?.team_id === team.id && typeof named.certificate_id === "string" && named.certificate_id &&
        typeof named.member_did_key === "string" && named.member_did_key) member = named;
    else {
      const why = ours ? "the seat's record of its join does not say" : said?.error?.message ?? `aweb id team accept-invitation --outcome exited ${answer.status}`;
      registry = registrySays(receipt, home, name, run);
      // Ones of its name alone can be an earlier agent's, and this agent's own can still come.
      if (registry.ended === "key") return RETIRED;
      if (registry.other) return ofItsName("seat_admission_unsettled", registry.other);
      if (!registry.member) return stuck("seat_admission_unsettled", `whether this agent became a member of ${team.id} is not known (${why}; ${registry.why ? `the team's registry gave no answer: ${registry.why}` : "the team's registry has no certificate of it yet"}); the home is kept. The team's service can still finish the join: ${again} later${program ? "" : `, or \`aweb retire ${name} --force\` to remove the home and leave that member, if it comes, to the team's admin`}`);
      member = registry.member;
    }
  } else if (steps.admit.state === "intended") {
    // Nobody on this computer can be asked again: the registry says it, once the request has ended.
    return pinnedArtifact(home, "admit", "intent", steps.admit.intent) ? unsettled("its request was not answered") : unverified();
  }
  if (steps.admit.state === "done") {
    member = admittedMember(receipt, home);
    if (!member && lost(home, "admit", "result", steps.admit.result)) {
      // The admission is confirmed, and what it answered is gone with a part of the home.
      registry = registrySays(receipt, home, name, run);
      if (registry.ended) return RETIRED;
      if (registry.other) return ofItsName("seat_admission_unreadable", registry.other);
      if (!registry.member) return stuck("seat_admission_unreadable", `this agent became a member of ${team.id}, and the home no longer holds its certificate's name; ${registry.why ? `the team's registry gave no answer: ${registry.why}` : "the team's registry has no certificate of it"}; the home is kept: ${again}`);
      member = registry.member;
    }
    if (!member) return incomplete("seat_admission_unreadable", "the admission's result in the home is not the one the receipt pins; the home is kept");
  }
  if (!member) return RETIRED;

  const certificate = member.certificate_id;
  const seat = ["--identity-home", join(home, SEAT_HOME)];
  /** Whether the registry's list shows this agent's own certificate as revoked: whoever ended it, it has ended. */
  const hasEnded = (list) => !!list.members?.some((m) => m.certificate_id === certificate && m.member_did_key === member.member_did_key && m.revoked_at);
  const leftBehind = (why) => ({ ...RETIRED, warning: `aweb.messaging: ${why}; ${team.id} can show its workspace for a while` });
  const connected = steps.connect.state !== "unstarted";

  const keyless = !existsSync(join(home, SEAT_HOME)), elsewhere = !founder && !keyHolder && !hosted;
  if (elsewhere || (keyless && (hosted || keyHolder || connected))) {
    // The seat's key is gone with a part of the home, so it can sign nothing of its own end, or the
    // team's key is elsewhere: the founder's key ends the certificate, or the registry shows that it
    // has ended.
    const argv = ["id", "team", "remove-member", "--team", team.name, "--namespace", team.namespace, "--cert-id", certificate, "--founder-home", founder, "--json"];
    const answer = founder && !hosted ? run([receipt.client, ...argv], { timeoutMs: NATIVE_TIMEOUT_MS }) : null;
    const { status, team_id, certificate_id } = answer?.status === 0 && answer.json ? answer.json : {};
    if (["revoked", "already_revoked"].includes(status) && team_id === team.id && certificate_id === certificate) {
      return status === "revoked" && connected ? leftBehind("this agent's key was gone, so it was removed from the team with your authority") : RETIRED;
    }
    const list = teamList(receipt, run);
    if (hasEnded(list)) return RETIRED;
    const why = answer?.json?.error?.message ?? list.why ?? "the team's registry does not show it as revoked";
    return stuck("seat_member", `this agent is a member of ${team.id}, certificate ${certificate}, and ${elsewhere ? "this retire has no founder home to remove it with" : "its key is gone from the home, so it cannot leave by itself"} (${why}); the home is kept. To end it, ${endIt(certificate)}, then ${again}`);
  }

  if (!hosted && connected) {
    // An intended connect may have created a workspace. Never revoke the
    // certificate while the seat might still need it to clean that workspace. Its connect runs again
    // with the same intent, whose answer names the workspace.
    const { joined, why } = steps.connect.state === "done" ? { joined: pinnedArtifact(home, "connect", "result", steps.connect.result), why: "the home does not hold its connect's answer" } : connectedAgain(receipt, home, run);
    if (joined?.status !== "connected" || joined.team_id !== team.id ||
        joined.aweb_url !== team.api_base || typeof joined.workspace_id !== "string" || !joined.workspace_id) {
      // Without its workspace the certificate is not revoked here. A connect that is refused for good
      // (another agent has the name, the member was removed) never names one: then whoever retires ends it.
      if (hasEnded(teamList(receipt, run))) return leftBehind("this agent was removed from the team before its workspace was confirmed");
      return stuck("seat_workspace_unsettled", `the exact workspace of this agent in ${team.id} is unconfirmed (${joined ? "the answer of its connect does not name it" : why}), and its certificate is not revoked before that; the home is kept: ${again}. If it says the same then, ${endIt(certificate)}, and ${again}`);
    }
    const workspace = joined.workspace_id;
    const answer = run([receipt.client, ...seat, "workspace", "delete", workspace, "--retire-member",
      "--expect-certificate", certificate, ...controller, "--json"], { timeoutMs: keyHolder ? EFFECT_TIMEOUT_MS : NATIVE_TIMEOUT_MS });
    const release = answer.json?.release;
    if (answer.status === 0 && answer.json?.identity_deleted === true && answer.json.alias_released === true &&
        release?.effect === "retire_member" && release.outcome === "confirmed" && release.code === "retired_and_revoked" &&
        release.team_id === team.id && release.subject?.did === member.member_did_key &&
        release.target?.workspace_id === workspace && release.target?.certificate_id === certificate) {
      // The client says when the agent's own key was lost, so that it signed nothing of its end.
      return { ...RETIRED, ...(answer.json.member_key_gone === true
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
  // A leave that is refused or not answered: somebody else can have ended the member.
  if (leave && result?.status !== "pending" && hasEnded(teamList(receipt, run))) return RETIRED;
  const said = result?.error?.message;
  const why = said || (result?.status === "pending" ? "the team's service has recorded the leave and revocation is pending" : "the exact certificate revocation was not confirmed");
  return { ...incomplete("seat_member", `aweb id team ${leave ? "leave" : "remove-member"}: ${why}; the home is kept`),
    ...(keyHolder && said ? { refusal: said } : {}) };
}
