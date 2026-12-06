// The readiness check (framework/docs/capabilities.md, "Readiness check (`binding.check`)"):
// configuration and local state only, no command and no service. A complete, matching
// configuration still reports the stop the spawn will reach.
import { FIRST_UNGUARDED, GUARD_UNAVAILABLE, checkLocal } from "./seat-start.mjs";

const echo = (req) => ({ schemaVersion: 1, phase: req.phase, slot: req.slot, capability: req.capability });

export function checkReadiness(req, env) {
  if (req?.phase !== "check") return { ...echo(req ?? {}), ok: false, error: { code: "phase-not-supported", message: "aweb.messaging answers only the readiness check" } };
  const local = checkLocal(req.settings ?? {}, env);
  // A local problem is the operator's to configure; the first missing guarded effect is not.
  const stop = GUARD_UNAVAILABLE(FIRST_UNGUARDED, "A spawn creates the seat, has the machine issue its certificate, installs it, checks it before admission, admits it to the team and installs its team certificate, then stops here, and the seat is partial: retire keeps its home until it is reconciled.");
  const [status, problem] = local.ok ? ["unavailable", stop] : ["needs-configuration", local];
  return { ...echo(req), ok: true, result: { status, problems: [{ code: problem.code, message: problem.message }], warnings: [] } };
}
