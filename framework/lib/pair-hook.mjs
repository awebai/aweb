// A permanent agent's runs are made and ended by the installed pair's own messaging hook, with the pair's own
// client, never by the copy in the agent's home. That copy is of the version its home was made with, and the
// agent can write to it.
import { join } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";
import { MESSAGING } from "./organisation.mjs";
import { PKG_ROOT } from "./version.mjs";

/** Whether a home, given what its capabilities recorded, is a permanent agent's. */
export const isPermanentRun = (capabilityMeta) => capabilityMeta?.[MESSAGING]?.kind === "permanent-run";

/** The program that runs `event`'s hook of `capability` in place of the home's own, given what is recorded of
 *  that capability there (`prior`) → `{ file, args }`, or null for every other hook. */
export function pairHook(event, capability, prior) {
  if (event !== "launch" && event !== "retire") return null;
  if (!isFrameworkPair() || capability.id !== MESSAGING || prior?.kind !== "permanent-run") return null;
  return { file: process.execPath, args: [join(PKG_ROOT, "oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs"), event] };
}
