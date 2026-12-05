// The seat binding's machine facts: which machine identity and person this deployment was
// enrolled with, which client executable it runs, which homes read and admit for the team, and
// the person's membership artifact. Each is a host setting (manifest `hostOnly`), so only the
// deployment's own oats-local.yaml may set it; the hook checks that again from
// OATS_SETTINGS_ORIGINS, and uses the set only when it is complete (seat-binding r4 §2).

const PATHS = [
  "enrollment_identity_home",
  "enrollment_result",
  "client_path",
  "team_reader_home",
  "team_admission_home",
  "membership_handback",
];
const DIGESTS = ["enrollment_result_sha256", "client_sha256", "membership_handback_sha256"];
const TEXTS = ["enrollment_id", "enrollment_domain", "enrollment_registry_url", "enrollment_person"];

export const HOST_SETTINGS = new Set([...PATHS, ...DIGESTS, ...TEXTS]);

const refuse = (code, message) => ({ ok: false, code, message });

const cleanAbsolute = (p) =>
  typeof p === "string" && p.startsWith("/") && p.length > 1 && !p.endsWith("/") &&
  !p.split("/").slice(1).some((part) => part === "" || part === "." || part === "..");

/** The host settings, or the refusal that names what is wrong with them. */
export function readHostSettings(settings, origins) {
  const given = settings && typeof settings === "object" ? settings : {};
  const unknown = Object.keys(given).filter((k) => !HOST_SETTINGS.has(k)).sort();
  if (unknown.length) return refuse("seat_settings_invalid", `aweb.messaging has no setting ${unknown.join(", ")}`);
  const missing = [...HOST_SETTINGS].filter((k) => given[k] === undefined).sort();
  if (missing.length) {
    return refuse("seat_settings_incomplete", `the seat binding needs every host setting; missing ${missing.join(", ")}. Record each with: oats settings set aweb.messaging <key> <value>`);
  }
  const notHost = [...HOST_SETTINGS].filter((k) => origins?.[`/${k}`]?.kind !== "host").sort();
  if (notHost.length) {
    return refuse("seat_settings_not_host", `${notHost.join(", ")} must come from this deployment's oats-local.yaml, and did not`);
  }
  for (const k of PATHS) if (!cleanAbsolute(given[k])) return refuse("seat_settings_invalid", `${k} must be an absolute, clean path`);
  for (const k of DIGESTS) if (typeof given[k] !== "string" || !/^[0-9a-f]{64}$/.test(given[k])) return refuse("seat_settings_invalid", `${k} must be a SHA-256 digest in 64 lowercase hex digits`);
  for (const k of TEXTS) if (typeof given[k] !== "string" || !given[k].trim()) return refuse("seat_settings_invalid", `${k} must be non-empty text`);
  return { ok: true, settings: given };
}
