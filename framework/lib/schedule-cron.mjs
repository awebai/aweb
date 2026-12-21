/** A schedule's cron and time zone, checked as the scheduler evaluates them (croner). A leaf, so that the
 *  organisation file's reader (lib/org-definition.mjs) refuses a schedule that cannot run with the
 *  scheduler's own check, without loading the scheduler. lib/schedule.mjs re-exports it. */
import { Cron } from "croner";

const invalid = (message, field) => Object.assign(new Error(message), { code: "E_SCHEDULE_INVALID", field });

/** The Cron of `cron` in `tz`, paused; throws E_SCHEDULE_INVALID naming `field` when either cannot run. */
export function validateCron(cron, tz, field = "cron") {
  if (typeof cron !== "string" || cron.trim().split(/\s+/).length !== 5) throw invalid(`${field}: five fields required (minute hour day month weekday)`, field);
  if (typeof tz !== "string" || !tz.trim()) throw invalid("tz: an explicit IANA time zone is required", "tz");
  try { new Intl.DateTimeFormat("en-US", { timeZone: tz }); } catch { throw invalid(`tz: unknown time zone ${JSON.stringify(tz)}`, "tz"); }
  try { return new Cron(cron.trim(), { timezone: tz, paused: true }); }
  catch (e) { throw invalid(`${field}: ${e.message}`, field); }
}
