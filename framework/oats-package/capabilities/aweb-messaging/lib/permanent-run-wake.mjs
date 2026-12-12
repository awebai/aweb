// The disposable broker owns completion. A path and a registration document
// locate a receiver. The broker independently authorizes the exact run.
import { isDeepStrictEqual } from "node:util";

export function permanentWakeRegistration(receipt) {
  return {
    home: receipt.runtime_home,
    identity_home: receipt.grant_home,
    primary_identity_home: receipt.grant_home,
    delivery: "session",
    runtime_delivery: "external-session",
    receive_identities: [{
      identity_home: receipt.grant_home,
      team_id: receipt.binding.team_id,
      delivery_owner: "session-hints",
      event_classes: ["mail"],
      controls: false,
    }],
    permanent_receiver: { run_id: receipt.run_id, grant_id: receipt.grant_id },
  };
}

function hasKeys(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function sameRun(answer, expected, keys) {
  const { run_id, grant_id } = expected.permanent_receiver;
  return hasKeys(answer, ["status", "run_id", "grant_id", ...keys]) &&
    answer.run_id === run_id && answer.grant_id === grant_id;
}

function validTime(value) {
  return typeof value === "string" && Date.parse(value) > 0;
}

function matchesReceiver(receiver, expected) {
  if (!hasKeys(receiver, ["registration", "generation", "owner_id"]) ||
      !Number.isSafeInteger(receiver.generation) || receiver.generation < 0 ||
      typeof receiver.owner_id !== "string" || receiver.owner_id.trim() === "") return false;
  const reg = receiver.registration;
  if (!reg || !validTime(reg.registered_at) || !Array.isArray(reg.receive_identities) ||
      reg.receive_identities.length !== 1 ||
      Object.keys(reg).some((key) => !Object.hasOwn(expected, key) &&
        !["registered_at", "backend", "presence_identities"].includes(key))) return false;
  const actual = reg.receive_identities[0];
  const [wanted] = expected.receive_identities;
  return actual !== null && typeof actual === "object" && !Array.isArray(actual) &&
    Object.keys(actual).every((key) => Object.hasOwn(wanted, key) || (key === "label" && actual.label === "")) &&
    (reg.backend === undefined || reg.backend === "tmux" || reg.backend === "herdr") &&
    reg.home === expected.home && reg.identity_home === expected.identity_home &&
    reg.primary_identity_home === expected.primary_identity_home && reg.delivery === expected.delivery &&
    reg.runtime_delivery === expected.runtime_delivery &&
    (reg.presence_identities === undefined || (Array.isArray(reg.presence_identities) && !reg.presence_identities.length)) &&
    isDeepStrictEqual(reg.permanent_receiver, expected.permanent_receiver) &&
    actual.identity_home === wanted.identity_home && actual.team_id === wanted.team_id &&
    actual.delivery_owner === wanted.delivery_owner &&
    isDeepStrictEqual(actual.event_classes, wanted.event_classes) &&
    (actual.controls === undefined || actual.controls === false);
}

export function readyPermanentWake(answer, registration) {
  return sameRun(answer, registration, ["managed_receiver"]) && answer.status === "ready" &&
    matchesReceiver(answer.managed_receiver, registration) ? answer.managed_receiver : null;
}

function joinedPermanentWake(stop, registration) {
  return hasKeys(stop, ["version", "scope", "receiver", "managed_joined", "completed_at", "accepted_input_disposition"]) &&
    stop.version === 1 && stop.scope === "captured-managed-worker" && stop.managed_joined === true &&
    validTime(stop.completed_at) && stop.accepted_input_disposition === "not_certified" &&
    matchesReceiver(stop.receiver, registration);
}

export function allowPermanentRelease(answer, registration) {
  return (sameRun(answer, registration, []) && answer.status === "not_admitted") ||
    (sameRun(answer, registration, ["managed_stop"]) && answer.status === "joined" &&
      joinedPermanentWake(answer.managed_stop, registration));
}

export function confirmPermanentWakeStop(stop, registration, receiver) {
  return joinedPermanentWake(stop, registration) && isDeepStrictEqual(stop.receiver, receiver);
}
