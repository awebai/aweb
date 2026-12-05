// The seat's retire: reconcile within the receipt the kernel hands back (OATS_META), and nothing
// beyond it (seat-binding r4 §5-6). It acts only on what the receipt proves; it revokes nothing.
import { existsSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { SEAT_HOME, STEPS } from "./receipt.mjs";

const incomplete = (reason, warning) => ({ meta: { retired: false, reason }, warning: `aweb.messaging: ${warning}` });
const NOTHING = { meta: { retired: false, reason: "nothing-to-delete" } };

export function retireSeat(env) {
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
  const started = empty ? [] : STEPS.filter((s) => receipt.steps[s].state !== "unstarted");
  if (started.length) {
    return incomplete("seat_steps_unreconciled", `steps ${started.map((s) => `${s} (${receipt.steps[s].state})`).join(", ")} were started, and this retire reconciles none of them; the home is kept`);
  }
  if (existsSync(seatHome)) {
    return incomplete("seat_home_unaccounted", `${seatHome} exists, and no step of the receipt made it; the home is kept for its owner`);
  }
  return NOTHING;
}
