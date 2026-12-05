// The readiness check (framework/docs/capabilities.md, "Readiness check (`binding.check`)"):
// configuration and local state only, no command and no service. A complete, matching
// configuration still reports the stop the spawn will reach.
import { GUARD_UNAVAILABLE, checkLocal } from "./seat-start.mjs";

const echo = (req) => ({ schemaVersion: 1, phase: req.phase, slot: req.slot, capability: req.capability });

export function checkReadiness(req, env) {
  if (req?.phase !== "check") return { ...echo(req ?? {}), ok: false, error: { code: "phase-not-supported", message: "aweb.messaging answers only the readiness check" } };
  const local = checkLocal(req.settings ?? {}, env);
  // A local problem is the operator's to configure; the missing guarded create is not.
  const [status, problem] = local.ok ? ["unavailable", GUARD_UNAVAILABLE("create")] : ["needs-configuration", local];
  return { ...echo(req), ok: true, result: { status, problems: [{ code: problem.code, message: problem.message }], warnings: [] } };
}
