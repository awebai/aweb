/** The instructions a spawn of a soul would write, composed WITHOUT a spawn: the one path
 *  behind `oats doctor --soul` and `oats inspect --soul --instructions`.
 *
 * It runs spawn's own two halves: the kernel half (composeInstanceAgentsMd: the soul's
 * AGENTS.md, and which capability carries the work briefing) and materialize (each capability's
 * inject, in the resolution's instruction order, then that capability's instance-boundary and
 * work-mode blocks), into a scratch home OUTSIDE the deployment that is removed before it returns
 * (and at exit). Nothing in the deployment is written. Every block is reported home-relative
 * (`.oats/modules/<cap>/<file>`, where an instance carries it); a work-briefing block keeps its
 * source (`kernel:instance-boundary`, `work-mode:<mode>`) and names the capability that carried it.
 *
 * Single-path guard: the reported text is re-rendered by renderInstructionParts (for the
 * ranges), so rendering the same parts with the scratch paths must give back, byte for byte,
 * the AGENTS.md materialize wrote — else E_COMPOSITION_INCOMPLETE, never a second answer. */
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { composeInstanceAgentsMd, findAgentAt } from "./core.mjs";
import { agentDirOf, materializePrepared } from "./instance-resolution.mjs";
import { renderInstructionParts } from "./instruction-composition.mjs";
import { oatsError } from "./errors.mjs";

/** The cap of a reported text, as inspect's `instructions` (JS string length). */
export const COMPOSED_TEXT_CAP = 200_000;

const fail = (code, message, details) => Object.assign(oatsError(code, message), details ? { details } : {});

/** A Node.js filesystem/system error (EACCES, EISDIR, ENOENT…), as opposed to a kernel refusal (E_…)
 *  or a programming error: the composition reports it as its own refusal, never a crash. */
const systemError = (e) => typeof e?.syscall === "string" && typeof e.code === "string" && !e.code.startsWith("E_");

/** `[start, end)` clamped to the capped text; `truncated` when the cap cut into the part. */
function clampSpan({ start, end }, length) {
  return { start: Math.min(start, length), end: Math.min(end, length), truncated: end > length };
}

/** Compose `prepared`'s soul, whose copy is at `soulDir`, as a spawn here with no flags would.
 *  → { text, blocks, resolved, oatsCoreDeclared, composedInstructions }
 *  - text: the full document (capability markers home-relative);
 *  - blocks: every block in text order ({ source, file, content }, materialized blocks
 *    home-relative and `materialized: true`, a work-briefing block with its `capability`);
 *  - composedInstructions: inspect's `{ file: null, text, truncated, resolution, body, sources }`,
 *    `text` capped at `cap` and every range clamped to it.
 *  Throws an E_ coded error when the soul cannot be composed here. `materialize` is a test seam.
 *  `inScratch({ outcome, scratch })`, when given, runs once the composition is proven and before the
 *  scratch home is removed, so another read of the same materialization (inspect's composedSkills)
 *  needs no second one; its value is returned as `scratchResult`. */
export async function composeSoulInstructions({ deployment, prepared, soulDir, cap = COMPOSED_TEXT_CAP, materialize = materializePrepared, inScratch }) {
  const soulName = prepared.soulEntry?.name ?? agentDirOf(prepared.soulEntry);
  let agent, composition, body;
  try {
    agent = findAgentAt(join(deployment, "agents"), agentDirOf(prepared.soulEntry), soulDir);
    if (!agent) throw fail("E_SOUL_UNKNOWN", `soul "${soulName}" was fetched but is not readable as a soul`);
    const bodyFile = join(soulDir, "AGENTS.md");
    if (!existsSync(bodyFile)) throw fail("E_SOUL_INCOMPLETE", `soul "${soulName}" has no canonical AGENTS.md (${bodyFile})`);
    // The work mode and kind as a spawn with no flags derives them (spawnInstance: o.work || agent.work || "checkout").
    // Reported, never launched: the launch configurations stay out, so a broken one does not hide the instructions.
    composition = composeInstanceAgentsMd(soulDir, deployment, agent.name, agent.work || "checkout", agent.kind, prepared, { launchConfigs: false });
    body = readFileSync(bodyFile, "utf8");
  } catch (e) {
    if (systemError(e)) throw fail("E_SOUL_INCOMPLETE", `soul "${soulName}" cannot be read here: ${e.message}`, { cause: e.code });
    throw e;
  }
  let scratch;
  try { scratch = realpathSync(mkdtempSync(join(tmpdir(), "oats-compose-home-"))); }
  catch (e) { throw fail("E_MATERIALIZE_HOME", `cannot create a scratch home to compose soul "${soulName}" in under ${tmpdir()}: ${e.message}`, { why: "unwritable", cause: e.code }); }
  const remove = () => { try { rmSync(scratch, { recursive: true, force: true }); } catch { /* best effort: a temporary copy only */ } };
  process.once("exit", remove);
  try {
    const kernelBlocks = composition.blocks.filter((b) => !b.source.startsWith("capability:"));
    const outcome = await materialize({ ...prepared, soulAgentsMd: body, blocks: kernelBlocks, workBriefing: composition.workBriefing, soulDir }, scratch);
    const written = readFileSync(join(scratch, "AGENTS.md"), "utf8");
    // The blocks materialize reported, in its order (the work briefing's two last); any block the
    // caller passed in (none today) closes the document.
    const isKernel = (b) => kernelBlocks.some((k) => k.source === b.source && k.file === b.file);
    const materialized = (Array.isArray(outcome?.blocks) ? outcome.blocks : []).filter((b) => !isKernel(b));
    if (renderInstructionParts(body, [...materialized, ...kernelBlocks]).text !== written) {
      throw fail("E_COMPOSITION_INCOMPLETE", `soul "${soulName}": the instructions materialize wrote are not the kernel's composition plus the capability blocks it reported; nothing is reported in their place`);
    }
    const homeRelative = (file) => {
      const rel = relative(scratch, file);
      if (!rel || rel.startsWith("..") || isAbsolute(rel)) throw fail("E_COMPOSITION_INCOMPLETE", `soul "${soulName}": a capability block (${file}) is not inside the composed home`);
      return rel.split(sep).join("/");
    };
    const capabilityBlocks = materialized.map((b) => ({ source: b.source, file: homeRelative(b.file), content: b.content, materialized: true, ...(typeof b.capability === "string" ? { capability: b.capability } : {}) }));
    const blocks = [...capabilityBlocks, ...kernelBlocks];
    const parts = renderInstructionParts(body, blocks);
    const length = Math.min(parts.text.length, cap);
    const scratchResult = inScratch ? await inScratch({ outcome, scratch }) : undefined;
    return {
      text: parts.text, blocks, resolved: composition.resolved, oatsCoreDeclared: composition.oatsCoreDeclared, scratchResult,
      composedInstructions: {
        file: null, text: parts.text.slice(0, length), truncated: parts.text.length > length,
        resolution: prepared.resolution?.revision ?? null,
        body: clampSpan(parts.body, length),
        sources: parts.blocks.map((span, i) => ({ source: blocks[i].source, file: i < capabilityBlocks.length ? blocks[i].file : null, ...(typeof blocks[i].capability === "string" ? { capability: blocks[i].capability } : {}), ...clampSpan(span, length) })),
      },
    };
  } catch (e) {
    if (systemError(e)) throw fail("E_MATERIALIZE_HOME", `soul "${soulName}" could not be composed in a scratch home: ${e.message}`, { why: "scratch", cause: e.code });
    throw e;
  } finally {
    remove();
    process.removeListener("exit", remove);
  }
}
