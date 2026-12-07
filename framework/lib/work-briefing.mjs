/** The work briefing: the instance-boundary block and the instance's work-mode block, which close
 *  every composed AGENTS.md. A capability carries them (manifest `workBriefing`), the core by
 *  default; the kernel composes the one resolved capability's that declares it, after every
 *  capability's inject, and keeps no instruction text of its own
 *  (docs/design/2026-12-07-core-briefings-and-threads.md, section 1).
 *
 *  The two blocks keep their sources, `kernel:instance-boundary` and `work-mode:<mode>`, as
 *  compatibility identifiers: a released Desktop reads every `capability:<suffix>` source as a
 *  capability it can open, and an upgrade keeps only the recorded closing blocks it knows. The
 *  contributing capability is provenance beside the block's `file` (`capability: <id>`).
 *
 *  A leaf: nothing here reads the filesystem or imports beyond lib/errors.mjs. */
import { oatsError } from "./errors.mjs";

/** The work modes spawn accepts, in the order its messages list them. Also the modes a
 *  `workBriefing.modes` must name, every one of them. */
export const WORK_MODES = Object.freeze(["worktree", "checkout", "attached", "workspace", "directory"]);
/** The source of the instance-boundary block (a compatibility identifier: see the module comment). */
export const BOUNDARY_SOURCE = "kernel:instance-boundary";
/** The source of a work mode's block. */
export const workModeSource = (mode) => `work-mode:${mode}`;
/** Whether `source` names one of the two briefing blocks. */
export const isWorkBriefingSource = (source) => source === BOUNDARY_SOURCE || (typeof source === "string" && source.startsWith("work-mode:"));
/** The core, the capability that carries the briefing by default: `aweb.core`
 *  (docs/design/2026-12-07-aweb-core-id.md). Its former id, `oats.core`, is the same core: the framework
 *  package ships a copy of its files under that id for a window, for kernels that do not read `aweb.core`,
 *  and every home spawned before keeps it. The kernel recognizes the core by either id wherever it reads
 *  modules for composition, a resolution's or a home's recorded ones. */
export const CORE_CAPABILITY = "aweb.core";
export const OLD_CORE_CAPABILITY = "oats.core";
/** Whether `name` is the core, by either id. */
export const isCoreCapability = (name) => name === CORE_CAPABILITY || name === OLD_CORE_CAPABILITY;
/** The first kernel that reads `oats.core` as `aweb.core`. `aweb.core`'s own `compatibility.oats` is
 *  `>=${CORE_ALIAS_SINCE}-0` (its release candidates admit it), so an older kernel never resolves it, and
 *  `npm run validate` holds the manifest to it (scripts/check-knowledge-theory-package.mjs). */
export const CORE_ALIAS_SINCE = "0.71.0";
/** The first oats.framework release that provides `aweb.core`: what E_PACKAGE_MISSING tells an operator to
 *  pin when the locked package has no `aweb.core`. The release lane sets it when it plans that release; it
 *  equals WORK_BRIEFING_FRAMEWORK_SINCE only if the two ship together. */
export const CORE_ALIAS_FRAMEWORK_SINCE = "1.33.0";
/** The first oats.framework release whose core declares `workBriefing`: what E_CORE_BRIEFING_MISSING
 *  tells an operator to pin. The release lane sets release versions and confirms this one at release. */
export const WORK_BRIEFING_FRAMEWORK_SINCE = "1.33.0";

function fail(code, message, details) {
  const e = oatsError(code, message, details);
  e.details = details;
  return e;
}
const declaresBriefing = (manifest) => manifest !== null && typeof manifest === "object" && manifest.workBriefing !== undefined;
const short = (oid) => String(oid ?? "").slice(0, 12);
/** Where a module came from, as a person pins it: `oats.framework 1.32.0`, or `<repo>@<commit12>` for a member. */
function sourceOf(module) {
  const from = module?.from ?? {};
  if (from.kind === "package") return `${from.package} ${from.version}`;
  if (from.kind === "member") return `${from.repoKey}@${short(from.commit)}`;
  return "unknown source";
}

/** The briefing a soul composes, from its resolved modules ([{ name, manifest, from }]):
 *  → { capability, boundary, modes } (paths relative to that capability), or null when no module
 *  declares one (the soul turned the core off: noWorkBriefingWarning).
 *  Throws E_WORK_BRIEFING_CONFLICT when two modules declare it, and E_CORE_BRIEFING_MISSING when
 *  the core (by either id) resolves at a version without it (a kernel upgraded before its framework pin). */
export function workBriefingOf(modules, { soul, kernel }) {
  const list = Array.isArray(modules) ? modules : [];
  const carriers = list.filter((m) => declaresBriefing(m?.manifest)).map((m) => m.name).sort();
  if (carriers.length > 1) {
    const names = carriers.length === 2 ? `${carriers[0]} and ${carriers[1]} both` : `${carriers.slice(0, -1).join(", ")} and ${carriers.at(-1)} all`;
    throw fail("E_WORK_BRIEFING_CONFLICT", `${names} carry the work briefing; a soul composes one. Turn one off in ${soul}'s soul.yaml.`, { capabilities: carriers, soul });
  }
  const core = list.find((m) => isCoreCapability(m?.name));
  if (core && !declaresBriefing(core.manifest)) {
    const version = typeof core.manifest?.version === "string" ? core.manifest.version : "(unversioned)";
    throw fail("E_CORE_BRIEFING_MISSING", `${core.name} ${version} (${sourceOf(core)}) carries no work briefing, and OATS ${kernel} no longer composes one itself. Pin oats.framework ${WORK_BRIEFING_FRAMEWORK_SINCE} or later in oats-workspace.yaml and run oats sync; or turn ${core.name} off for the souls that should run without one.`,
      { capability: core.name, version, from: core.from ?? null, kernel, soul, since: WORK_BRIEFING_FRAMEWORK_SINCE });
  }
  if (!carriers.length) return null;
  const carrier = list.find((m) => m.name === carriers[0]);
  const { boundary, modes } = carrier.manifest.workBriefing;
  return { capability: carrier.name, boundary, modes: { ...modes } };
}

/** Whether a soul's resolved modules compose no briefing and are not refused for it: no module declares
 *  one, and the core (by either id) is not among them (workBriefingOf would return null). Never throws: a resolution
 *  computes its no-work-briefing warning with it; the refusals are the composition check's. */
export function composesNoBriefing(modules) {
  const list = Array.isArray(modules) ? modules : [];
  return !list.some((m) => declaresBriefing(m?.manifest) || isCoreCapability(m?.name));
}

/** The warning a soul that composes no briefing gets (preview, spawn, `doctor --soul`). */
export function noWorkBriefingWarning(soul) {
  return { code: "no-work-briefing", message: `${soul} composes no instance-boundary or work-mode briefing` };
}

/** A briefing's two blocks for `workMode`, in their composed order: [{ source, rel, capability }],
 *  `rel` relative to the carrying capability's root. */
export function workBriefingFiles(briefing, workMode) {
  if (!briefing) return [];
  const mode = workMode || "checkout";
  return [
    { source: BOUNDARY_SOURCE, rel: briefing.boundary, capability: briefing.capability },
    { source: workModeSource(mode), rel: briefing.modes[mode], capability: briefing.capability },
  ];
}
