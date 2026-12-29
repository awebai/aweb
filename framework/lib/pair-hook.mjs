// A permanent agent's runs are made and ended by the installed pair's own messaging hook, with the pair's own
// client, never by the copy in the agent's home. That copy is of the version its home was made with, and the
// agent can write to it. So is a second retire of any agent whose first did not finish its cleanup: the home's
// copy had its try, and what it could not settle a later version may.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";
import { MESSAGING } from "./organisation.mjs";
import { PKG_ROOT } from "./version.mjs";

/** Whether a home, given what its capabilities recorded, is a permanent agent's. */
export const isPermanentRun = (capabilityMeta) => capabilityMeta?.[MESSAGING]?.kind === "permanent-run";

/** The permanent agent of a home, `{ name, address, did_aw, … }` as its start was bound to it, given what its
 *  capabilities recorded; null for any other home. */
export function permanentAgentOf(capabilityMeta) {
  const binding = isPermanentRun(capabilityMeta) ? capabilityMeta[MESSAGING].binding : null;
  return ["name", "address", "did_aw"].every((key) => typeof binding?.[key] === "string" && binding[key]) ? binding : null;
}

/** Who runs in a home, given what its capabilities recorded, as its team's service knows it: `{ grant }` for a
 *  permanent agent's run, `{ agent }`, its key, for another; null when nothing says so. */
export function serviceSubject(capabilityMeta) {
  const receipt = capabilityMeta?.[MESSAGING];
  if (isPermanentRun(capabilityMeta)) return typeof receipt.grant_id === "string" ? { grant: receipt.grant_id } : null;
  try {
    const agent = JSON.parse(readFileSync(receipt.steps.create.result.path, "utf8")).seat.did_key;
    return typeof agent === "string" && agent.startsWith("did:key:") ? { agent } : null;
  } catch { return null; }
}

/** The program that runs `event`'s hook of `capability` in place of the home's own, given what is recorded of
 *  that capability there (`prior`), and whether a retire of the home was tried before and did not finish
 *  (`retry`) → `{ file, args }`, or null for every other hook. */
export function pairHook(event, capability, prior, { retry = false } = {}) {
  if (event !== "launch" && event !== "retire") return null;
  if (!isFrameworkPair() || capability.id !== MESSAGING) return null;
  if (prior?.kind !== "permanent-run" && !(event === "retire" && retry)) return null;
  return { file: process.execPath, args: [join(PKG_ROOT, "oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs"), event] };
}
