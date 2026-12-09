// A fixture oats.core that carries only the work briefing: the instance-boundary and work-mode files
// of this checkout's own oats.core (oats-package/capabilities/oats-core/injects/), byte for byte, and
// its manifest's `workBriefing`. No inject, no skills, no hooks: a soul that names it composes exactly
// the blocks the kernel composed itself before the core carried them, so a test can compare the two.
// For test/helpers/v2-deployment.mjs `capabilities` (a member capability of the fixture's one repo),
// bound by a soul with `capabilities: { "oats.core": { from: "here" } }` (withBriefingCore), or made a
// workspace default of an existing fixture (withCoreDefault).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { capabilityFiles } from "./v2-deployment.mjs";

export const CORE_DIR = fileURLToPath(new URL("../../oats-package/capabilities/oats-core/", import.meta.url));
const CORE_MANIFEST = JSON.parse(readFileSync(join(CORE_DIR, "oats.json"), "utf8"));
/** The real oats.core's `workBriefing` (its paths, relative to the capability). */
export const WORK_BRIEFING = CORE_MANIFEST.workBriefing;
const FILES = [WORK_BRIEFING.boundary, ...Object.values(WORK_BRIEFING.modes)];

/** The text of one of the real core's briefing files, `rel` as its manifest names it. */
export const briefingText = (rel) => readFileSync(join(CORE_DIR, rel), "utf8");

/** `{ [id]: { manifest, files } }` for v2Deployment's `capabilities`: a member capability `id` (oats.core
 *  by default) whose manifest declares the real `workBriefing` (or `manifest` over it) and whose tree
 *  holds the real files. */
export function briefingCore({ id = "oats.core", manifest = {}, files = {} } = {}) {
  return { [id]: {
    manifest: { version: CORE_MANIFEST.version, workBriefing: WORK_BRIEFING, ...manifest },
    files: { ...Object.fromEntries(FILES.map((rel) => [rel, briefingText(rel)])), ...files },
  } };
}

/** A soul definition that names the fixture core (`from: here`), over `soul`. */
export function withBriefingCore(soul = {}, id = "oats.core") {
  return { ...soul, capabilities: { [id]: { from: "here" }, ...(soul.capabilities || {}) } };
}

/** Make the fixture core a workspace default of `fx` (a v2Deployment), as onboarding makes oats.core one:
 *  its files committed to the fixture's one repo, and `defaults.capabilities.<id>` added to the
 *  workspace file it has now. Every soul that does not turn it off composes the briefing. → fx */
export function withCoreDefault(fx, { id = "oats.core" } = {}) {
  const ws = YAML.parse(readFileSync(join(fx.member, "oats-workspace.yaml"), "utf8"));
  ws.defaults = { ...(ws.defaults || {}), capabilities: { ...(ws.defaults?.capabilities || {}), [id]: { from: fx.key } } };
  const { manifest, files } = briefingCore({ id })[id];
  fx.commit({ "oats-workspace.yaml": { yaml: ws }, ...capabilityFiles(id, manifest, files) }, `${id} carries the work briefing, a workspace default`);
  return fx;
}
