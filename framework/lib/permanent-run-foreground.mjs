import { createHash } from "node:crypto";
import { existsSync, fstatSync, readFileSync, realpathSync } from "node:fs";
import { Socket } from "node:net";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { PKG_ROOT } from "./version.mjs";

let connection = null;
let fitsPermanentRun = null;

// Only the paired launcher calls this, before importing the CLI. The number
// selects an already connected native stream. It does not identify an owner.
// The receipt rule comes from the hook the pair bundles; the npm kernel has
// neither, and no other start reaches this.
export async function enterPermanentForeground(env = process.env) {
  const inherited = env._AWEB_PERMANENT_FOREGROUND_FD;
  delete env._AWEB_PERMANENT_FOREGROUND_FD;
  if (inherited === undefined) return;
  const fd = Number(inherited);
  if (!Number.isSafeInteger(fd) || fd < 10 || String(fd) !== inherited || !fstatSync(fd).isSocket()) {
    throw new Error("the native permanent owner connection is invalid");
  }
  ({ fitsPermanentRun } = await import(new URL("../oats-package/capabilities/aweb-messaging/lib/permanent-run.mjs", import.meta.url).href));
  const stream = new Socket({ fd, readable: false, writable: false });
  stream.unref();
  connection = { fd, stream };
}

export function permanentForegroundFD() {
  return connection?.fd ?? null;
}

function checksPairedClient(client) {
  if (typeof client?.path !== "string" || typeof client.sha256 !== "string") return false;
  try {
    const path = realpathSync(join(PKG_ROOT, "..", "aweb"));
    return client.path === path &&
      client.sha256 === createHash("sha256").update(readFileSync(path)).digest("hex");
  } catch {
    return false;
  }
}

// The running native pair verifies these bytes along with the kernel. Never
// send the connection through a resolved or retained hook command.
export function permanentForegroundHook(event, capability, prior) {
  if (connection === null || capability.id !== "aweb.messaging") return null;
  const origin = capability.settingsOrigins?.["/permanent_run/organization"];
  const selectedSpawn = event === "spawn" && capability.spawnReceipt === true &&
    origin?.kind === "host" && origin.at === "aweb spawn --permanent";
  const exactRetire = event === "retire" && prior?.kind === "permanent-run";
  if (!selectedSpawn && !exactRetire) return null;
  const client = exactRetire ? prior.client : {
    path: capability.settings?.client_path,
    sha256: capability.settings?.client_sha256,
  };
  if (!checksPairedClient(client)) return null;
  return {
    file: process.execPath,
    args: [join(PKG_ROOT, "oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs"), event],
    ownerFD: connection.fd,
  };
}

export function hasForegroundRetirement(home, admission) {
  if (connection === null) return false;
  const receipt = admission.meta?.capabilityMeta?.["aweb.messaging"];
  const cleanup = admission.quarantine?.cleanup;
  const hooks = admission.meta?.capabilityRuntime;
  const live = admission.liveMeta?.capabilityMeta?.["aweb.messaging"];
  const retained = cleanup?.capabilityMeta?.["aweb.messaging"];
  if (!admission.hooksKnown || !hooks?.some((cap) => cap.id === "aweb.messaging" && cap.hooks?.retire) ||
      (admission.liveIsSpawnRecord && live === undefined) ||
      (!cleanup && existsSync(admission.quarantinePath)) ||
      (cleanup && !cleanup.outstanding?.hooks?.includes("aweb.messaging"))) return false;
  return fitsPermanentRun(receipt, realpathSync(home)) &&
    (live === undefined || retained === undefined || isDeepStrictEqual(live, retained)) &&
    checksPairedClient(receipt.client);
}
