// The seat binding's machine facts: which machine identity and person this deployment was
// enrolled with, which client executable it runs, which home reads the team, how the team admits
// the seat, and the person's membership artifact. Each is a host setting (manifest `hostOnly`),
// so only the deployment's own oats-local.yaml may set it; the hook checks that again from
// OATS_SETTINGS_ORIGINS, and uses the set only when it is complete (seat-binding r4 §2). A team
// admits the seat by one route: its key owner's home (`team_admission_home`); for a hosted team
// whose key stays with the service, the service's invitation file (`hosted_invitation_file`); or,
// for a team whose key is held on another computer, the private directory through which the seat
// hands its admit request to that key's holder (`team_admission_handoff`); or, for a founder's team on
// their own computer, the founder home that holds its key (`team_founder_home`); or, for a colleague's, the
// key holder on that founder's computer, asked through the team's service (`team_key_holder`). The team is read from
// `team_reader_home` when it is set; without it, the bound person reads it as a member. A helper that an agent
// starts from its session names that agent's seat in `requested_by`, which also reads its team.
// `owner_act_file` is set only by a start a machine runs on its owner's signed act, with nobody
// signed in: the act's file, which the hosted route gives to the client in place of the person.

const PATHS = [
  "enrollment_identity_home",
  "enrollment_result",
  "client_path",
  "membership_handback",
];
const OPTIONAL_PATHS = ["team_reader_home", "owner_act_file", "requested_by"];
const ROUTES = ["team_admission_home", "hosted_invitation_file", "team_admission_handoff", "team_founder_home", "team_key_holder"];
const DIGESTS = ["enrollment_result_sha256", "client_sha256", "membership_handback_sha256"];
const TEXTS = ["enrollment_id", "enrollment_domain", "enrollment_registry_url", "enrollment_person"];

export const HOST_SETTINGS = new Set([...PATHS, ...OPTIONAL_PATHS, ...ROUTES, ...DIGESTS, ...TEXTS]);

const refuse = (code, message) => ({ ok: false, code, message });

const cleanAbsolute = (p) =>
  typeof p === "string" && p.startsWith("/") && p.length > 1 && !p.endsWith("/") &&
  !p.split("/").slice(1).some((part) => part === "" || part === "." || part === "..");

/** The host settings, or the refusal that names what is wrong with them. */
export function readHostSettings(settings, origins) {
  const given = settings && typeof settings === "object" ? settings : {};
  const unknown = Object.keys(given).filter((k) => !HOST_SETTINGS.has(k)).sort();
  if (unknown.length) return refuse("seat_settings_invalid", `aweb.messaging has no setting ${unknown.join(", ")}`);
  const routes = ROUTES.filter((k) => given[k] !== undefined);
  if (routes.length > 1) return refuse("seat_settings_invalid", `the team admits by one route: set one of ${ROUTES.join(", ")}`);
  const required = [...PATHS, ...DIGESTS, ...TEXTS, ...(routes.length ? routes : [`one of ${ROUTES.join(", ")}`])];
  const missing = required.filter((k) => given[k] === undefined).sort();
  if (missing.length) {
    return refuse("seat_settings_incomplete", `the seat binding needs every host setting; missing ${missing.join(", ")}. Record each with: oats settings set aweb.messaging <key> <value>`);
  }
  const notHost = Object.keys(given).filter((k) => origins?.[`/${k}`]?.kind !== "host").sort();
  if (notHost.length) {
    return refuse("seat_settings_not_host", `${notHost.join(", ")} must come from this deployment's oats-local.yaml, and did not`);
  }
  const optional = OPTIONAL_PATHS.filter((k) => given[k] !== undefined);
  for (const k of [...PATHS, ...optional, ...routes.filter((r) => r !== "team_key_holder")]) if (!cleanAbsolute(given[k])) return refuse("seat_settings_invalid", `${k} must be an absolute, clean path`);
  if (given.requested_by !== undefined && given.team_reader_home !== given.requested_by) return refuse("seat_settings_invalid", "requested_by, the seat of the agent that starts this one, must also be team_reader_home: it reads its team");
  if (given.team_key_holder !== undefined && given.team_key_holder !== true) return refuse("seat_settings_invalid", "team_key_holder must be true");
  for (const k of DIGESTS) if (typeof given[k] !== "string" || !/^[0-9a-f]{64}$/.test(given[k])) return refuse("seat_settings_invalid", `${k} must be a SHA-256 digest in 64 lowercase hex digits`);
  for (const k of TEXTS) if (typeof given[k] !== "string" || !given[k].trim()) return refuse("seat_settings_invalid", `${k} must be non-empty text`);
  return { ok: true, settings: given };
}
