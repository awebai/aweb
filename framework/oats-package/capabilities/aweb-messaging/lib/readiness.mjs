// The readiness check (framework/docs/capabilities.md, "Readiness check (`binding.check`)"):
// configuration and local state only, no command and no service. A complete, matching
// configuration is ready: a spawn's start runs every step the seat needs.
import { checkLocal } from "./seat-start.mjs";

const echo = (req) => ({ schemaVersion: 1, phase: req.phase, slot: req.slot, capability: req.capability });

export function checkReadiness(req, env) {
  if (req?.phase !== "check") return { ...echo(req ?? {}), ok: false, error: { code: "phase-not-supported", message: "aweb.messaging answers only the readiness check" } };
  const local = checkLocal(req.settings ?? {}, env);
  // A local problem is the operator's to configure.
  if (local.ok) return { ...echo(req), ok: true, result: { status: "ready", problems: [], warnings: [] } };
  return { ...echo(req), ok: true, result: { status: "needs-configuration", problems: [{ code: local.code, message: local.message }], warnings: [] } };
}
