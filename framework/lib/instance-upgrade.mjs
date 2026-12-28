/** Package module upgrades are explicit stopped-home acts. Composition is materialize's
 * transaction; this module owns adoption, durable forward recovery and the plan fence.
 * A successful provider hook is the irreversible boundary: old modules must never be
 * restored under host state adopted by a new provider. */
import { createHash } from "node:crypto";
import { execSync } from "node:child_process";
import {
  existsSync,
  openSync,
  closeSync,
  fstatSync,
  writeFileSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
} from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { oatsError } from "./errors.mjs";
import { runFolder } from "./run-folder.mjs";
import { resolveInstance } from "./instance-lifecycle.mjs";
import {
  claimHomeFor,
  releaseHomeClaim,
  homeClaimHolder,
  lifecycleClaimRefusals,
  retirePendingMarkerPath,
  identifiedHomeRecord,
  inspectInstanceSession,
  lifecycleHookEnv,
  resolvedFromHome,
  materializedHookCommands,
  shq,
  composeInstanceAgentsMd,
  instructionRecord,
  retirementHomeChanged,
  rebaseUpgradeRetirementBaseline,
  planInstanceResources,
  orderInstructionBlocks,
  findRetirementBaseline,
  officialPackageCatalog,
} from "./core.mjs";
import { homeModulesProblem, kernelModuleDir, kernelModuleDirIn, previousComposition, providerHomeTrust, pruneModulesStores, removeUnnamedStore, trustedModuleRecords, trustedRecord, trustedRow, upgradedComposition } from "./home-integrity.mjs";
import { dieAt } from "./provider-test-seams.mjs";
import { spawnReceiptMember } from "./spawn-receipt-rows.mjs";
import { homeReceipt } from "./session-receipt.mjs";
import { stoppedHomeHarness } from "./session-inspect.mjs";
import {
  stageMaterialize,
  driftOf,
  moduleSkills,
  refForKey,
} from "./materialize.mjs";
import {
  toCapabilityRows,
  discoverOrStandalone,
  soulCandidates,
} from "./instance-resolution.mjs";
import {
  lockedPackageCapabilities,
  lockedCapability,
  revisionOf,
  kernelCompatibility,
  resolveSoul,
} from "./resolve.mjs";
import { fetchLockedPackage, readLock, resolvePackages, writeFileAtomic } from "./packages.mjs";
import { compareSemver } from "./semver.mjs";
import { loadLocal, memberSoulPath, memberRowByKey } from "./workspace.mjs";
import { sameRepo } from "./repo-moves.mjs";
import { copyTreeSafe, treeDisagreement } from "./tree-copy.mjs";
import { appendEvent, readEvents } from "./instance-events.mjs";
import {
  assertNoPartialUpgrade,
  readUpgradeReceipts,
} from "./upgrade-state.mjs";
import * as remote from "./remote.mjs";
import { hookCommandLine } from "./stable-node.mjs";
import { declaredTopLevelThreads, recordedTopLevelThreads, threadStays, withTopLevelThreads } from "./top-level-threads.mjs";
import { recordedTeamTopLevelThreads, sameTeamTopLevelThreads, teamTopLevelThreadsOf, withTeamTopLevelThreads } from "./team-souls.mjs";
import { parseConfigData } from "./config-data.mjs";
import { MESSAGING } from "./organisation.mjs";
import { runningClient } from "./seat-settings.mjs";
import { clientCommand, isFrameworkPair } from "./framework-pair.mjs";
import { recordRendered, rememberRules, writeNotice } from "./home-notices.mjs";
import { finishSwap } from "./live-swap.mjs";
import { OLD_CLIENT, recordUpgraded } from "./renewal-record.mjs";

const KEY = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CAP = /^[a-z0-9][a-z0-9._-]*$/;
const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const readJson = (path) => {
  try {
    const value = JSON.parse(readFileSync(path, "utf8"));
    if (object(value)) return value;
  } catch {
    /* invalid or unavailable state is an input refusal */
  }
  throw fail(
    "E_UPGRADE_INTEGRITY",
    `${path} cannot be read as a JSON object; restore the recorded bytes or respawn the instance`,
  );
};
const clone = (v) => JSON.parse(JSON.stringify(v));
const fileDigest = (path) =>
  createHash("sha256").update(readFileSync(path)).digest("hex");
const hash = (v) =>
  createHash("sha256").update(JSON.stringify(v)).digest("hex").slice(0, 24);
const receiptPath = (home, key) =>
  join(home, ".oats", `upgrade-receipt.${key}.json`);
const writeJson = (p, v) =>
  writeFileAtomic(p, JSON.stringify(v, null, 2) + "\n", { mode: 0o600 });
function fail(code, message, details) {
  return Object.assign(oatsError(code, message), { details });
}
function realDir(path) {
  if (!lstatSync(path).isDirectory())
    throw fail(
      "E_UPGRADE_INTEGRITY",
      `${path} is not a real directory; respawn the instance`,
    );
}
function safeHomePaths(home) {
  realDir(home);
  for (const p of [".oats", ".oats/modules", ".agents", ".agents/skills"])
    realDir(join(home, p));
  for (const p of ["instance.json", "AGENTS.md"])
    if (!lstatSync(join(home, p)).isFile())
      throw fail(
        "E_UPGRADE_INTEGRITY",
        `${p} is not a regular file; respawn the instance`,
      );
  const previous = join(home, ".oats/previous");
  if (existsSync(previous)) realDir(previous);
}
/** A home on a session provider (lib/home-integrity.mjs) is upgraded from its receipt's record of
 *  it, and the kernel's own copies of its modules move with the receipt:
 *  - its capability rows, its module set and each module's source are the receipt's, never its
 *    own record's (trustedRecord, trustedModuleRecords);
 *  - the kernel's copies for the upgraded home are made in a new store before any hook runs
 *    (kernelMove), every upgrade hook runs from the kernel's copy, and the receipt's ONE write
 *    names the new store and the new rows together, keeping the pair it replaced as `previous`;
 *  - an undo names that previous pair again, in one write, and its hook runs from the kernel's
 *    previous copy: nothing the kernel runs comes from the copies kept in the home;
 *  - an upgrade that was interrupted is not resumed from the journal in the home, which the
 *    home's agent can write: the kernel's side is whole either way (the old pair before the
 *    write, the new one after).
 *  → providerHomeTrust's answer; refused when the receipt holds no composition. */
function providerUpgradeTrust(home, name) {
  const trust = providerHomeTrust(home);
  if (trust?.problem) throw fail("E_UPGRADE_INTEGRITY", `${trust.problem}; no modules were upgraded`);
  return trust;
}
function target(ctx, root, name, opts) {
  const found = resolveInstance(ctx, root, name, opts);
  const trust = providerUpgradeTrust(found.home, name);
  if (trust && opts.undo && !previousComposition(trust)) throw fail("E_UPGRADE_UNDO", `${name} has no previous move to undo: the kernel keeps no earlier copy of its modules; respawn the instance`);
  const untrusted = homeModulesProblem(found.home, trust);
  if (untrusted) throw fail("E_UPGRADE_INTEGRITY", `${untrusted}; no modules were upgraded`);
  // Its module set, and where each module came from, are the receipt's too: a module only the
  // home's own record names is no module of the home, and is never carried into the receipt.
  const records = trustedModuleRecords(found.home, trustedRecord(identifiedHomeRecord(found.home).meta, trust), trust);
  if (records.problem) throw fail("E_UPGRADE_INTEGRITY", `${records.problem}; no modules were upgraded`);
  const meta = records.meta;
  if (!object(meta?.modules) || !meta.workspace?.soul?.commit)
    throw fail(
      "E_UNSUPPORTED_MODE",
      `${name} has no recorded workspace modules and soul commit; respawn the instance`,
    );
  safeHomePaths(found.home);
  return { ...found, meta, trust };
}
/** The upgrade's gate: the home's session is stopped, as OATS reads it, and no harness runs in it
 *  outside OATS. A provider home OATS recorded stopped reads stopped without its provider being
 *  asked (inspectInstanceSession), and its provider can still run a harness there (a message a
 *  person typed in the provider's own product starts one again): the provider is asked, and a live
 *  harness refuses the upgrade (feature provider-outside-oats), for a home an operator stopped and
 *  for one stopped with the host alike. A provider that cannot be asked or
 *  does not answer leaves the home as OATS recorded it, stopped: the upgrade may be what repairs it. */
function stopped(home, name, opts, absentMeta) {
  let session, outside;
  try {
    const read = inspectInstanceSession(home, { io: opts.io, absentMeta });
    outside = read.running === false ? stoppedHomeHarness(home, { io: opts.io, absentMeta }) : null;
    session = read;
  } catch {
    /* unreadable is not stopped */
  }
  if (session?.running !== false)
    throw fail(
      "E_SESSION_RUNNING",
      `${name}'s session is running or cannot be read; run oats instance stop ${name}, then upgrade, then oats session start --home ${home}`,
    );
  if (outside)
    throw fail(
      "E_SESSION_RUNNING",
      `${name} is recorded stopped, and a harness runs in it on ${outside}; no modules were upgraded. Run oats instance stop ${name}, then upgrade, then oats session start --home ${home}`,
    );
}
function unclaimed(home, name, own = false) {
  if (existsSync(retirePendingMarkerPath(home)))
    throw fail(
      "E_INSTANCE_RETIRING",
      `${name} is being retired; no modules were upgraded`,
    );
  if (!own) {
    const held = homeClaimHolder(home);
    if (held && held.state !== "gone")
      throw lifecycleClaimRefusals("upgrade", name, home, held.lock).busy(
        held.holder,
        held.state === "unknown" ? held.reason : null,
      );
  }
}
function hookCommand(manifest) {
  const h = manifest.hooks?.upgrade;
  return typeof h === "string" ? h : h?.command;
}
/** The settings a move changes → `{key: {from, to}}`, or null when none changes. */
function changedSettings(before, after) {
  const keys = [...new Set([...Object.keys(before || {}), ...Object.keys(after || {})])].sort();
  const changed = keys.filter((k) => JSON.stringify(before?.[k] ?? null) !== JSON.stringify(after?.[k] ?? null));
  return changed.length ? Object.fromEntries(changed.map((k) => [k, { from: before?.[k] ?? null, to: after?.[k] ?? null }])) : null;
}
/** A provider home's composition after a move (lib/home-integrity.mjs), written into its receipt:
 *  the one writer of it after the spawn. Only `composition` changes. Refused when the receipt
 *  is not this home's, or names no session provider. */
function writeUpgradedComposition(home, composition) {
  const baseline = homeReceipt(home);
  if (!object(baseline?.runtime) || typeof baseline.runtime.provider !== "string")
    throw fail("E_UPGRADE_INTEGRITY", `the receipt of ${home} is missing, or names no session provider; nothing of it was rewritten. Retire the instance and spawn it again`);
  writeFileAtomic(findRetirementBaseline(home), JSON.stringify({ ...baseline, composition }, null, 2) + "\n", { mode: 0o600 });
}
/** One upgrade hook's run, for `phase`. `undo`: the move is an undo; the hook is told so
 *  (OATS_UPGRADE_DIRECTION, `forward` or `undo`), and OATS_UPGRADE_TO names the copy it goes back
 *  to. `settings` (when given) are the module's settings as the home records them after the move
 *  (OATS_SETTINGS): a `--members` upgrade moves aweb.messaging's client to the running build's, and
 *  an undo goes back to the previous record's. `envNames` are the launch environment names the
 *  module's own recorded contribution holds: an apply answer's `env` may set those, and no other
 *  (refused as an invalid answer, naming the module and the name). */
function runHook(phase, { home, meta, module, dir, to, root, moduleDir = join(home, ".oats/modules", module.name), settings, envNames = [], undo = false }) {
  const cap = toCapabilityRows(
    {
      modules: [module],
      payloads: settings ? { ...meta.providers, [module.name]: settings } : meta.providers,
      payloadOrigins: {
        [module.name]:
          meta.capabilityRuntime?.find((c) => c.id === module.name)
            ?.settingsOrigins ?? {},
      },
    },
    home,
    { moduleDirs: { [module.name]: dir } },
  )[0];
  cap.dir = dir;
  cap.hooks = materializedHookCommands(
    { ...cap, hooks: { upgrade: hookCommand(module.manifest) } },
    home,
  );
  const env = lifecycleHookEnv("upgrade", cap, {
    home,
    instance: meta.instance,
    agentName: meta.agent,
    soulDir: meta.soulDir,
    contextDir: meta.repo || dirname(root),
    workspaceDir: dirname(root),
    rootDir: root,
    resolved: resolvedFromHome(home, meta),
    priorMeta: meta.capabilityMeta || {},
    extraEnv: {
      OATS_UPGRADE_PHASE: phase,
      OATS_UPGRADE_DIRECTION: undo ? "undo" : "forward",
      // (A provider home's apply: the kernel's copy of the module, where its code runs from then on.)
      OATS_UPGRADE_MODULE_DIR: moduleDir,
      // (A provider home: `from` and `commit` are the receipt's; the home's own record of the
      // copy's digest is not handed on.)
      OATS_UPGRADE_FROM: JSON.stringify({
        from: meta.modules[module.name].from,
        commit: meta.modules[module.name].commit,
        ...(providerHomeTrust(home) ? {} : { digest: meta.modules[module.name].digest }),
      }),
      OATS_UPGRADE_TO: JSON.stringify(to),
    },
  });
  let answer,
    observedExitZero = false;
  try {
    const output = execSync(hookCommandLine(cap.hooks.upgrade), {
      cwd: home,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 120000,
      maxBuffer: 1024 * 1024,
    });
    observedExitZero = true;
    answer = JSON.parse(
      output.trim().split("\n").filter(Boolean).at(-1) || "null",
    );
  } catch (cause) {
    let reported;
    try {
      const output = JSON.parse(String(cause.stdout ?? "").trim().split("\n").filter(Boolean).at(-1) || "null");
      if (typeof output?.warning === "string") reported = output.warning.trim();
    } catch { /* stderr remains useful when the provider did not report JSON */ }
    const diagnosis = String(reported || cause.stderr || cause.message || cause).trim().slice(0, 2048);
    throw Object.assign(
      fail(
        "E_UPGRADE_REFUSED",
        `${module.name} upgrade hook reported failure in ${phase}${diagnosis ? `: ${diagnosis}` : ""}; host effects are the provider's responsibility (a failed apply must compensate its own effects); respawn if it cannot adopt`,
        { capability: module.name, phase },
      ),
      {
        hookRefused:
          !observedExitZero &&
          Number.isInteger(cause.status) &&
          cause.status > 0 &&
          !cause.signal,
      },
    );
  }
  if (
    !object(answer) ||
    (phase === "plan"
      ? typeof answer.adopt !== "boolean"
      : !object(answer.meta))
  )
    throw fail(
      "E_UPGRADE_REFUSED",
      `${module.name} upgrade hook returned an invalid ${phase} answer; expected ${phase === "plan" ? "{adopt: boolean}" : "{meta}"}; respawn if it cannot adopt`,
      { capability: module.name, phase },
    );
  if (phase === "apply" && answer.env !== undefined) {
    // An apply may set the launch environment its module's own contribution already holds (its
    // spawn hook's answer, which no start runs again), and no other name: never a new name, and
    // never another module's. A refused `env` is the hook's refusal (`hookRefused`), as a non-zero
    // exit is: nothing of the answer is taken, and the move rolls back whole when no hook succeeded
    // before it. The hook decides its `env` before any effect of its own (capabilities.md).
    if (!object(answer.env) || Object.values(answer.env).some((v) => typeof v !== "string" || v.includes("\0")))
      throw Object.assign(
        fail(
          "E_UPGRADE_REFUSED",
          `${module.name} upgrade hook answered an env that is not an object of strings; respawn if it cannot adopt`,
          { capability: module.name, phase },
        ),
        { hookRefused: true },
      );
    const owned = new Set(envNames);
    const foreign = Object.keys(answer.env).filter((n) => !owned.has(n)).sort();
    if (foreign.length)
      throw Object.assign(
        fail(
          "E_UPGRADE_REFUSED",
          `${module.name} upgrade hook answered env ${foreign.join(", ")}, which its recorded launch contribution does not hold; an upgrade hook sets only the names its module's own contribution holds`,
          { capability: module.name, phase, env: foreign },
        ),
        { hookRefused: true },
      );
  }
  return answer;
}
function lifecycleHooksOf(manifest) {
  const hooks = manifest?.hooks;
  if (!object(hooks)) return [];
  return Object.entries(hooks)
    .filter(([, value]) => Boolean(value))
    .map(([name]) => name)
    .sort();
}
function assertMemberAddRemoveAllowed(name, manifest, action, meta = null) {
  const hooks = lifecycleHooksOf(manifest);
  const layer = typeof manifest?.layer === "string" && manifest.layer ? manifest.layer : null;
  const hasProviderMeta = action === "remove" && meta && Object.hasOwn(meta.capabilityMeta || {}, name);
  if (!hooks.length && !layer && !hasProviderMeta) return;
  const reasons = [];
  if (hooks.length) reasons.push(`declares lifecycle hook(s) (${hooks.join(", ")})`);
  if (layer) reasons.push(`fills provider slot ${layer}`);
  if (hasProviderMeta) reasons.push("holds provider metadata");
  throw fail(
    "E_UPGRADE_REFUSED",
    `${name}: cannot be ${action === "add" ? "added" : "removed"} by upgrade because it ${reasons.join(" and ")}; a new spawn is required`,
    { capability: name, action, hooks, layer },
  );
}
/** Whether the provider adopts the move of `module` → `{decision, reason, remedy?, departing?}`.
 *  `settings`: the module's settings after the move (runHook). `departingDir`: on an undo, the copy
 *  the home leaves (its own, verified against the record): when the copy the undo goes back to
 *  declares no upgrade hook and the one it leaves declares one, the hook of the copy it leaves
 *  answers for the undo (`departing: true`), as it made the move. That hook is told it is an undo,
 *  and adopts only by saying it handles one (`{adopt: true, undo: true}`): any other answer
 *  refuses, and the undo refuses whole. `live`: the agent runs, and the answer's own `live` says
 *  whether the hook has nothing to apply, so that the module may move without it. */
function adoption(home, meta, module, dir, to, root, undo, oldManifest, { settings, departingDir, live = false } = {}) {
  if (undo && departingDir && !hookCommand(module.manifest) && hookCommand(oldManifest)) {
    const answer = runHook("plan", { home, meta, module: { ...module, manifest: oldManifest }, dir: departingDir, to, root, settings, undo });
    if (answer.adopt && answer.undo === true) return { decision: "adopt", reason: null, departing: true };
    return answer.adopt
      ? {
          decision: "refuse",
          reason: `${module.name}'s upgrade hook, in the copy this undo leaves, does not handle an undo (its plan answered no "undo": true)`,
          remedy: "respawn the instance",
          departing: true,
        }
      : {
          decision: "refuse",
          reason: answer.reason || "provider refused adoption",
          ...(answer.remedy ? { remedy: answer.remedy } : {}),
          departing: true,
        };
  }
  const oldLayer = typeof oldManifest?.layer === "string" && oldManifest.layer ? oldManifest.layer : null;
  const newLayer = typeof module.manifest?.layer === "string" && module.manifest.layer ? module.manifest.layer : null;
  if (module.from?.kind === "member" && oldLayer !== newLayer) {
    return {
      decision: "refuse",
      reason: `${module.name} changes provider slot (${oldLayer || "none"} → ${newLayer || "none"}); respawn the instance to change it`,
    };
  }
  if (!hookCommand(module.manifest)) {
    const memberHasAnyHook =
      module.from?.kind === "member" &&
      (lifecycleHooksOf(oldManifest).length > 0 || lifecycleHooksOf(module.manifest).length > 0);
    const memberStatelessUndo =
      undo &&
      module.from?.kind === "member" &&
      !memberHasAnyHook &&
      !Object.hasOwn(meta.capabilityMeta || {}, module.name);
    if (
      (undo && !memberStatelessUndo) ||
      memberHasAnyHook ||
      Object.hasOwn(meta.capabilityMeta || {}, module.name) ||
      module.manifest.hooks?.spawn ||
      module.manifest.hooks?.launch ||
      oldManifest.hooks?.spawn ||
      oldManifest.hooks?.launch
    )
      return {
        decision: "refuse",
        reason: `${module.name} does not declare an upgrade hook; respawn the instance to change it`,
      };
    return {
      decision: "adopt",
      reason: "skills/inject only; no provider state",
    };
  }
  const answer = runHook("plan", { home, meta, module, dir, to, root, settings, undo });
  return answer.adopt
    ? { decision: "adopt", reason: null, ...(live ? { live: answer.live === true } : {}) }
    : {
        decision: "refuse",
        reason: answer.reason || "provider refused adoption",
        ...(answer.remedy ? { remedy: answer.remedy } : {}),
      };
}
function skillDiff(oldDir, newDir, name, oldManifest, newManifest) {
  const rows = (manifest, dir) =>
    new Map(
      moduleSkills({}, { name, manifest }, dir).map((s) => [
        s.name,
        remote.contentDigest(join(dir, s.path)),
      ]),
    );
  const a = rows(oldManifest, oldDir),
    b = rows(newManifest, newDir);
  return {
    added: [...b.keys()].filter((k) => !a.has(k)).sort(),
    removed: [...a.keys()].filter((k) => !b.has(k)).sort(),
    changed: [...b.keys()]
      .filter((k) => a.has(k) && a.get(k) !== b.get(k))
      .sort(),
  };
}
function injectBytes(manifest, dir) {
  const paths = typeof manifest.inject === "string" ? [manifest.inject] : [];
  return paths.map((p) => {
    const abs = resolve(dir, p),
      rel = relative(dir, abs);
    if (rel === ".." || rel.startsWith(`..${sep}`))
      throw fail("E_UPGRADE_INTEGRITY", `inject path escapes ${dir}`);
    return readFileSync(abs, "utf8");
  });
}
function verifyPreviousHome(home, receiptId, label) {
  try {
    if (!receiptId || !/^[a-f0-9]{24}$/.test(receiptId))
      throw fail(
        "E_UPGRADE_UNDO",
        `${label} has no latest verified previous state; respawn the instance`,
      );
    const base = join(home, ".oats/previous", receiptId);
    realDir(base);
    const receipt = readUpgradeReceipts(home)
      .map((row) => row.receipt)
      .find((r) => r.receipt === receiptId && r.status === "complete");
    for (const file of ["instance.json", "AGENTS.md"])
      if (
        !receipt?.previousDigests?.[file] ||
        fileDigest(join(base, file)) !== receipt.previousDigests[file]
      )
        throw fail(
          "E_UPGRADE_UNDO",
          `${label}'s previous ${file} no longer verifies; respawn the instance`,
        );
    return { base, receipt, meta: readJson(join(base, "instance.json")) };
  } catch (error) {
    if (error.code === "E_UPGRADE_UNDO") throw error;
    throw fail(
      "E_UPGRADE_UNDO",
      `${label}'s previous copy is missing or cannot be verified; respawn the instance`,
    );
  }
}
function verifyPreviousModuleDir(home, receiptId, name, expectedDigest) {
  try {
    const base = join(home, ".oats/previous", receiptId);
    realDir(base);
    realDir(join(base, "modules"));
    const dir = join(base, "modules", name);
    realDir(dir);
    if (
      remote.contentDigest(dir, {
        allowSymlinks: remote.OATS_ALIAS_SYMLINK,
      }) !== expectedDigest
    )
      throw fail(
        "E_UPGRADE_UNDO",
        `${name}'s previous copy no longer verifies; respawn the instance`,
      );
    return dir;
  } catch (error) {
    if (error.code === "E_UPGRADE_UNDO") throw error;
    throw fail(
      "E_UPGRADE_UNDO",
      `${name}'s previous copy is missing or cannot be verified; respawn the instance`,
    );
  }
}
function verifyPrevious(home, record, name) {
  try {
    if (!record || !/^[a-f0-9]{24}$/.test(record.receipt))
      throw fail(
        "E_UPGRADE_UNDO",
        `${name} has no latest verified previous state; respawn the instance`,
      );
    const dir = verifyPreviousModuleDir(home, record.receipt, name, record.digest);
    const { meta } = verifyPreviousHome(home, record.receipt, name);
    const { previous, ...saved } = meta.modules?.[name] || {};
    const { receipt: previousReceipt, ...expected } = record;
    if (hash(saved) !== hash(expected))
      throw fail(
        "E_UPGRADE_UNDO",
        `${name}'s previous record no longer verifies; respawn the instance`,
      );
    return { dir, record: meta.modules[name], meta };
  } catch (error) {
    if (error.code === "E_UPGRADE_UNDO") throw error;
    throw fail(
      "E_UPGRADE_UNDO",
      `${name}'s previous copy is missing or cannot be verified; respawn the instance`,
    );
  }
}
function cleanupPending(home) {
  for (const { receipt } of readUpgradeReceipts(home)) {
    if (
      receipt.action === "upgrade" &&
      receipt.status === "complete" &&
      receipt.steps?.cleaned === false
    )
      throw fail(
        "E_UPGRADE_CLEANUP",
        `the previous upgrade of ${receipt.instance} is committed but staging cleanup remains; retry oats instance upgrade ${receipt.instance}${receipt.undo ? " --undo" : ""} --plan-revision ${receipt.planRevision} --idempotency-key ${receipt.idempotencyKey} before planning another move`,
      );
  }
}
function finishCleanup(home, path, receipt) {
  try {
    if (!receipt.steps.event) {
      receipt.step = "event";
      writeJson(path, receipt);
      // A crash after append but before the receipt must not duplicate the event.
      if (
        !readEvents(home, { limit: 2000 }).events.some(
          (e) =>
            e.kind === "modules-upgraded" &&
            e.data?.receipt === receipt.receipt,
        )
      ) {
        const event = appendEvent(home, {
          kind: "modules-upgraded",
          data: {
            receipt: receipt.receipt,
            modules: receipt.modules.map((m) => ({
              capability: m.capability,
              from: m.from,
              to: m.to,
            })),
          },
        });
        if (!event.ok)
          throw fail(
            "E_UPGRADE_EVENT",
            `could not record modules-upgraded: ${event.reason}`,
          );
      }
      receipt.steps.event = true;
      writeJson(path, receipt);
    }
    rmSync(join(home, ".oats", `.staging-upgrade-${receipt.receipt}`), {
      recursive: true,
      force: true,
    });
    const complete = {
      ...receipt,
      steps: { ...receipt.steps, cleaned: true },
      step: "complete",
    };
    writeJson(path, complete);
    return complete;
  } catch (error) {
    throw fail(
      "E_UPGRADE_CLEANUP",
      `${receipt.instance} upgrade is committed; staging cleanup remains (${error.code || "unavailable"}). Retry oats instance upgrade ${receipt.instance}${receipt.undo ? " --undo" : ""} --plan-revision ${receipt.planRevision} --idempotency-key ${receipt.idempotencyKey}; no hooks or copies will run`,
      { receipt: receipt.receipt, step: "cleanup" },
    );
  }
}
/** A package pinned to a commit has that commit as its version. */
const COMMIT_VERSION = /^[0-9a-f]{40}$/;
/** Build the exact frozen composition, leaving unchanged modules at their recorded bytes. */
/** The refusal of a package module's move that is not forward, or null. Two versions have an order of
 *  their own; a commit has only Git's, whatever digits it begins with. */
async function downgradeOf(id, recorded, entry, ref, pkgid, remoteOptions) {
  const fromVer = typeof recorded.from?.version === "string" ? recorded.from.version : null;
  const toVer = typeof entry.version === "string" ? entry.version : null;
  const ordered = [fromVer, toVer].every((version) => version && !COMMIT_VERSION.test(version));
  const cmp = ordered ? compareSemver(toVer, fromVer) : null;
  const details = { capability: id, package: pkgid, from: { version: fromVer, commit: recorded.commit }, to: { version: toVer, commit: entry.commit } };
  if (cmp !== null && cmp < 0)
    return fail(
      "E_UPGRADE_DOWNGRADE",
      `${id}: refusing to downgrade from ${fromVer} @ ${recorded.commit.slice(0, 12)} to ${toVer} @ ${entry.commit.slice(0, 12)}`,
      details,
    );
  if ((cmp !== null && cmp !== 0) || !recorded.commit || entry.commit === recorded.commit) return null;
  const forward = await remote.isAncestorCommit(ref, recorded.commit, entry.commit, remoteOptions);
  if (forward === true) return null;
  const why = forward === false
    ? `refusing to move from ${fromVer ?? "unknown"} @ ${recorded.commit.slice(0, 12)} to ${toVer ?? "unknown"} @ ${entry.commit.slice(0, 12)} (target is not a descendant of the recorded commit)`
    : `refusing to move from ${fromVer ?? "unknown"} @ ${recorded.commit.slice(0, 12)} to ${toVer ?? "unknown"} @ ${entry.commit.slice(0, 12)} (commit ancestry could not be verified)`;
  return fail("E_UPGRADE_DOWNGRADE", `${id}: ${why}`, details);
}
/** Why a module stays as it is while the agent runs (feature live-rules), or null when it may move. What
 *  a running program holds from its start is never changed under it: the launch hook's lines, the
 *  environment, and what fills a layer (aweb.messaging's client and bridge). */
function heldByProgram(meta, id, manifests) {
  if (manifests.some((m) => m.hooks?.launch)) return "the running program holds its launch hook";
  if (manifests.some((m) => typeof m.layer === "string" && m.layer)) return `the running program holds its ${manifests.at(-1).layer ?? manifests[0].layer}`;
  if (manifests.some((m) => m.environment?.length || m.environmentNamespaces?.length) || meta.launch?.hooks?.contributions?.some((c) => c.capability === id)) return "the running program holds its environment";
  return null;
}
/** What the plans of one run over many agents share (`opts.shared`): the repositories are observed one
 *  time, and a tree that several homes need is fetched one time. `dir` is the run's own; it removes it. */
export function sharedReads(dir) {
  return { dir, trees: new Map(), packages: new Map(), lock: null, discovery: null };
}
/** Why no member capability of a home with a package soul moves: nothing says which ones a spawn has now. */
const NOT_OFFERED = "the workspace does not offer its package soul now";
/** The member capabilities that a home still has old after a `members` plan, and why, in one line; else null. */
export function oldMembers({ members, undo, memberDrift }) {
  return members && !undo && memberDrift.length ? `${memberDrift.map((row) => row.module).join(", ")} stayed old: ${NOT_OFFERED}` : null;
}
const TRANSIENT = "(?:network|timeout|killed|unknown)";
/** Why the plan could not be made when the network is the cause (a repository does not answer), else null:
 *  a fault that the next run may not have, and none of the home or of its rules. */
export function unreadSource(error) {
  const said = () => `sources unreachable: ${String(error.message).split("\n")[0].trim()}`;
  if (error?.code === "E_REMOTE_UNREADABLE") return new RegExp(`^${TRANSIENT}$`).test(error.details?.reason ?? error.provenance?.reason ?? "") ? said() : null;
  // `unread` is a failed read's own message, whose first brackets name the reason (remote.mjs).
  return error?.code === "E_UPGRADE_SOUL" && new RegExp(`^[^()]*\\(${TRANSIENT}[,)]`).test(error.details?.unread ?? "") ? said() : null;
}
/** A plan of the upgrade with all that its application needs. With `opts.live` (feature live-rules) it is
 *  a plan for a home whose agent runs (lib/live-renewal.mjs): a module that the running program holds, and
 *  one that no upgrade can add, remove or move, stays in it as it is, named in `kept` with
 *  `needsRestart` or `needsRespawn`, and the rest moves. */
export async function prepare(ctx, root, name, opts, { own = false, planOnly = false } = {}) {
  const live = !!opts.live, shared = opts.shared ?? null;
  const { home, meta, trust } = target(ctx, root, name, opts);
  unclaimed(home, name, own);
  assertNoPartialUpgrade(home);
  cleanupPending(home);
  const previous = join(home, ".oats/previous");
  if (existsSync(previous)) for (const entry of readdirSync(previous)) {
    if (!/^[a-f0-9]{24}$/.test(entry)) throw fail("E_UPGRADE_INTEGRITY", `unexpected previous-state entry ${entry}; inspect it before retrying`);
  }
  const members = !!opts.members;
  // Planning with --members is read-only and allowed on a running home so callers
  // (such as `aweb refresh`) can detect "already current" without stopping it.
  // Applying (and non-`--members` plans) still requires a stopped home.
  if (!(planOnly && members && !opts.undo)) stopped(home, name, opts);
  // (A live renewal reads this at its swap: a running agent writes in its home.)
  const homeChangedSinceSpawn = live ? null : retirementHomeChanged(home, { transientHomePaths: own ? [".oats-start.lock"] : [] });
  const deployment = dirname(root);
  let lock = readLock(deployment);
  const { dir: scratch, remove: clean } = runFolder("upgrade-plan", shared?.dir);
  try {
    const modules = [],
      existingModules = {},
      hookTargets = {},
      moving = [],
      added = [],
      removed = [],
      kept = [],
      packages = shared?.packages ?? new Map(),
      restored = {},
      hookDirs = {},
      undoTargets = {},
      // Each module whose settings the home records differently after the move: id → settings.
      settingsAfter = {},
      // The modules whose undo the hook of the copy the home leaves answers (adoption).
      departing = [];
    const completeReceipts = readUpgradeReceipts(home)
      .map((row) => row.receipt)
      .filter((r) => r.action === "upgrade" && r.status === "complete");
    const previousReceiptSet = new Set(
      [
        ...Object.values(meta.modules).map((m) => m.previous?.receipt),
        meta.workspace?.soul?.previous?.receipt,
        ...(existsSync(previous)
          ? readdirSync(previous).filter((id) =>
              completeReceipts.some((r) => r.receipt === id),
            )
          : []),
      ].filter(
        (id) =>
          typeof id === "string" &&
          /^[a-f0-9]{24}$/.test(id) &&
          existsSync(join(home, ".oats/previous", id)),
      ),
    );
    const previousReceipts = [...previousReceiptSet];
    if (opts.undo && previousReceipts.length > 1)
      throw fail(
        "E_UPGRADE_UNDO",
        "more than one previous move remains; finish the pending upgrade or respawn",
      );
    const latestPrevious = previousReceipts[0];
    let prevHome = null;
    if (opts.undo && latestPrevious) {
      prevHome = verifyPreviousHome(home, latestPrevious, name);
    }
    let discovery = null,
      freshResolution = null,
      soulPlan = null,
      // aweb.messaging's client, for a `--members` move: the running build's (runningClient), or
      // null when this upgrade moves no client.
      clientTarget = null,
      // Feature top-level-threads: what the record must say after this upgrade (true, false, or null for no
      // record), or undefined when this upgrade does not decide it (no --members, and no undo).
      threadsTarget,
      // The same for the record of feature thread-stays (threadStays).
      staysTarget,
      // The same for the record of the team's souls that may hold top-level threads (teamTopLevelThreads):
      // the list, null for no record, or undefined when this upgrade does not decide it (no --members and
      // no undo, or a soul of the team that could not be read: the record stays as it is).
      teamThreadsTarget;
    if (members && !opts.undo) {
      const local = loadLocal(deployment).local;
      // In an organisation directory on the framework pair, an agent's client is the running build's,
      // as a start records it (lib/seat-settings.mjs): its move goes with aweb.messaging's.
      // (`opts.runningClient`: a test's, in this process only; no command line sets it.)
      if (object(meta.providers?.[MESSAGING])) {
        if (opts.runningClient !== undefined) clientTarget = opts.runningClient;
        else if (local.organisation && isFrameworkPair()) clientTarget = shared ? (shared.client ??= runningClient()) : runningClient();
      }
      // In an organisation directory, oats.framework comes from the running build's
      // bound pair in memory, never from a stale oats-lock.json written by an older
      // agent's spawn (and --plan writes nothing to oats-lock.json).
      if (shared?.lock) lock = shared.lock;
      else if (local.organisation) {
        const catalog = opts.catalog ?? officialPackageCatalog();
        const catPkgs = catalog?.packages && typeof catalog.packages === "object" ? catalog.packages : catalog;
        const pair = catPkgs?.["oats.framework"]?.pair;
        if (pair && typeof pair.version === "string" && typeof pair.commit === "string") {
          const lockedFw = lock?.packages?.["oats.framework"];
          if (!lockedFw || lockedFw.commit !== pair.commit || lockedFw.version !== pair.version) {
            const resolved = await resolvePackages(
              { packages: { "oats.framework": pair.version } },
              { catalog, lock, remoteOptions: opts.remoteOptions },
            );
            lock = {
              ...lock,
              packages: { ...(lock.packages || {}), ...resolved.lock.packages },
            };
          }
        }
      }
      discovery = shared?.discovery ?? await discoverOrStandalone(local, {
        deployment,
        lock,
        remoteOptions: opts.remoteOptions,
      });
      if (shared) Object.assign(shared, { lock, discovery });
      // The souls of the home's team that may hold top-level threads, as this read of the organisation's
      // file says them now (lib/team-souls.mjs); no record outside an organisation's directory or for a
      // team its file no longer lists. A team whose souls were not all read decides nothing.
      {
        const team = typeof meta.defaultTeam?.label === "string" ? meta.defaultTeam.label : null;
        const souls = teamTopLevelThreadsOf(discovery, team);
        const known = !discovery?.workspace?.organisation || team === null || !Object.hasOwn(discovery.workspace.teams || {}, team);
        teamThreadsTarget = souls !== null ? souls : known ? null : undefined;
      }
      const soulMeta = meta.workspace.soul;
      // The capabilities that a spawn of the soul has now.
      const resolveNow = (soulEntry) => resolveSoul(discovery, soulEntry, {
        local,
        lock,
        spawn: {},
        catalog: opts.catalog ?? officialPackageCatalog(),
        remoteOptions: opts.remoteOptions,
      });
      if (!soulMeta.package) {
        const member = memberRowByKey(discovery.members || [], soulMeta.repoKey);
        const standaloneOwn =
          discovery?.standalone === true &&
          member &&
          member.key === discovery.key &&
          typeof member.commit === "string";
        if (!member || (!member.confirmed && !standaloneOwn) || typeof member.commit !== "string") {
          throw fail(
            "E_UPGRADE_SOUL",
            `${name}'s soul member ${soulMeta.repoKey} cannot be read (${member?.reason || "unconfirmed"}); restore access or respawn`,
            member?.reason === "cannot-read" ? { unread: member.detail } : undefined,
          );
        }
        const soulEntry = soulCandidates(discovery)
          .map((c) => c.entry)
          .find(
            (e) =>
              e.name === meta.agent && sameRepo(e.repoKey, soulMeta.repoKey),
          );
        if (!soulEntry) {
          throw fail(
            "E_UPGRADE_SOUL",
            `${name}'s soul ${meta.agent} is no longer present in ${soulMeta.repoKey}@${member.commit.slice(0, 12)}; respawn the instance`,
          );
        }
        freshResolution = await resolveNow(soulEntry);
        soulPlan = {
          name: meta.agent,
          repoKey: soulEntry.repoKey,
          from: { commit: soulMeta.commit },
          to: { commit: soulEntry.commit },
          moved: soulEntry.commit !== soulMeta.commit,
        };
        threadsTarget = declaredTopLevelThreads(soulEntry.definition);
        staysTarget = threadStays.declared(soulEntry.definition);
      } else {
        // A package soul does not move here: the records are its soul's at the recorded commit.
        const definition = await recordedSoulDefinition(name, soulMeta, opts.remoteOptions);
        threadsTarget = declaredTopLevelThreads(definition);
        staysTarget = threadStays.declared(definition);
        // Its member capabilities move, as a member soul's do. When the workspace does not offer the soul
        // now, they stay, and `memberDrift` names each one that is old (oldMembers).
        const soulEntry = soulCandidates(discovery)
          .map((c) => c.entry)
          .find((e) => e.package === soulMeta.package.id && e.name === (soulMeta.name ?? meta.agent));
        // A repository that was not read is named as that: discovery leaves the soul out, and an
        // organisation's file takes a default of such a member for a package's.
        const unread = soulEntry
          ? Object.values(meta.modules)
            .map((m) => (m.from.kind === "member" ? memberRowByKey(discovery.members || [], m.from.repoKey) : null))
            .find((row) => row?.reason === "cannot-read")?.detail
          : (discovery.problems || []).find((p) => p.package === soulMeta.package.id && p.code === "E_REMOTE_UNREADABLE")?.message;
        if (unread) throw fail("E_UPGRADE_SOUL", `${name}'s capabilities cannot be read: ${unread}`, { unread });
        if (soulEntry) freshResolution = await resolveNow(soulEntry);
      }
    }
    const ids = [
      ...new Set([
        ...(meta.capabilityRuntime || []).map((c) => c.id),
        ...Object.keys(meta.modules),
      ]),
    ];
    // A module that stays as it is while the rest of the home moves.
    const leave = (base, oldDir, row) => {
      modules.push(base);
      existingModules[base.name] = oldDir;
      kept.push({ capability: base.name, ...row });
    };
    // One member capability's tree, fetched (one time for a run over many agents).
    const memberTree = (mod, dir) => {
      const fetch = async (to) => {
        await remote.fetchRemoteTree(refForKey(mod.from.repoKey), mod.from.commit, mod.dir, to, { ...(opts.remoteOptions || {}), allowSymlinks: remote.OATS_ALIAS_SYMLINK });
        return to;
      };
      if (!shared) return fetch(dir);
      const key = `${mod.from.repoKey}@${mod.from.commit}:${mod.dir}`;
      if (!shared.trees.has(key)) shared.trees.set(key, fetch(join(shared.dir, `member-${shared.trees.size}`)));
      return shared.trees.get(key);
    };
    const refusedMember = (id, manifest, action) => {
      try { assertMemberAddRemoveAllowed(id, manifest, action, action === "remove" ? meta : null); return null; }
      catch (e) { if (!live) throw e; return e.message; }
    };
    // Pre-check all member additions and removals before running any plan-phase
    // adoption hooks, so a refused plan invokes no hooks at all. (A live plan leaves them out.)
    if (members && !opts.undo && freshResolution && !live) {
      for (const id of ids) {
        if (!CAP.test(id) || !Object.hasOwn(meta.modules, id)) continue;
        const recorded = meta.modules[id];
        if (recorded.from?.kind !== "member") continue;
        const freshMod = freshResolution.modules.find(
          (m) => m.name === id && m.from?.kind === "member",
        );
        if (!freshMod) {
          const oldDir = join(home, ".oats/modules", id);
          realDir(oldDir);
          const oldManifest = readJson(join(trust ? kernelModuleDir(home, id, trust) : oldDir, "oats.json"));
          assertMemberAddRemoveAllowed(id, oldManifest, "remove", meta);
        }
      }
      for (const freshMod of freshResolution.modules) {
        if (freshMod.from?.kind !== "member") continue;
        if (Object.hasOwn(meta.modules, freshMod.name)) continue;
        assertMemberAddRemoveAllowed(freshMod.name, freshMod.manifest, "add");
      }
    }
    for (const id of ids) {
      if (!CAP.test(id) || !Object.hasOwn(meta.modules, id))
        throw fail(
          "E_UPGRADE_INTEGRITY",
          `invalid module ${id}; respawn the instance`,
        );
      const recorded = meta.modules[id],
        oldDir = join(home, ".oats/modules", id);
      realDir(oldDir);
      // (A provider home: the manifest the upgrade reads of a module it holds is the kernel's
      // copy's, never the home's own, which its agent can write.)
      const oldManifest = readJson(join(trust ? kernelModuleDir(home, id, trust) : oldDir, "oats.json"));
      const base = {
        name: id,
        from: recorded.from,
        digest: recorded.digest,
        manifest: oldManifest,
      };
      let next = null,
        dir = null,
        to = null;
      const entry = lock.packages[recorded.from?.package];
      if (
        opts.undo &&
        latestPrevious &&
        prevHome &&
        !Object.hasOwn(prevHome.meta.modules || {}, id)
      ) {
        assertMemberAddRemoveAllowed(id, oldManifest, "remove", meta);
        removed.push({
          capability: id,
          from: {
            kind: recorded.from?.kind || "member",
            repoKey: recorded.from?.repoKey ?? null,
            version: oldManifest.version ?? null,
            commit: recorded.commit,
            digest: recorded.digest,
          },
          to: null,
          skills: moduleSkills({}, { name: id, manifest: oldManifest }, oldDir)
            .map((s) => s.name)
            .sort(),
        });
        continue;
      } else if (
        (recorded.from?.kind === "package" || recorded.from?.kind === "member") &&
        opts.undo &&
        recorded.previous &&
        (!latestPrevious || recorded.previous.receipt === latestPrevious)
      ) {
        const prev = verifyPrevious(home, recorded.previous, id);
        dir = prev.dir;
        restored[id] = {
          contribution: prev.meta.launch?.hooks?.contributions?.find(
            (c) => c.capability === id,
          ),
          env: prev.meta.launch?.hooks?.env || {},
        };
        // A provider home: the module an undo goes back to is the kernel's previous copy of it,
        // whose manifest is read and whose upgrade hook is run, and what that hook is told it goes
        // back to is the receipt's record of that copy; the copy kept in the home only restores
        // the home's own.
        if (trust) {
          const earlier = previousComposition(trust);
          if (!Object.hasOwn(earlier.modules, id)) throw fail("E_UPGRADE_UNDO", `${id}: the kernel keeps no earlier copy of it for ${name}; respawn the instance`);
          hookDirs[id] = kernelModuleDirIn(home, earlier.store, id);
          undoTargets[id] = { ...(earlier.modules[id].from ?? {}), ...(earlier.modules[id].commit ? { commit: earlier.modules[id].commit } : {}) };
        }
        next = {
          name: id,
          from: prev.record.from,
          digest: prev.record.digest,
          manifest: readJson(join(hookDirs[id] ?? dir, "oats.json")),
        };
        to = undoTargets[id] ?? {
          ...prev.record.from,
          commit: prev.record.commit,
          digest: prev.record.digest,
        };
      } else if (
        recorded.from?.kind === "package" &&
        !opts.undo &&
        entry &&
        entry.capabilities.includes(id) &&
        entry.commit !== recorded.commit
      ) {
        const pkgid = recorded.from.package;
        if (!packages.has(pkgid)) {
          const found = await lockedPackageCapabilities(pkgid, entry, {
            catalog: opts.catalog ?? officialPackageCatalog(),
            remoteOptions: opts.remoteOptions,
          });
          const tree = join(shared?.dir ?? scratch, `package-${packages.size}`);
          await fetchLockedPackage(
            pkgid,
            entry,
            found.ref,
            tree,
            opts.remoteOptions,
          );
          packages.set(pkgid, { ...found, tree });
        }
        const pkg = packages.get(pkgid),
          cap = lockedCapability(id, pkgid, entry, pkg.capabilities);
        if (members) {
          const refused = await downgradeOf(id, recorded, entry, pkg.ref, pkgid, opts.remoteOptions);
          if (refused && !live) throw refused;
          if (refused) { leave(base, oldDir, { reason: refused.message, needsRestart: false }); continue; }
        }
        next = {
          name: id,
          from: {
            kind: "package",
            package: pkgid,
            version: entry.version,
            commit: entry.commit,
            integrity: entry.integrity,
            repoKey: remote.parseRepoRef(pkg.ref).key,
          },
          dir: cap.dir,
          manifest: cap.manifest,
        };
        dir = join(pkg.tree, relative(entry.path, cap.dir));
        to = clone(entry);
      } else if (
        recorded.from?.kind === "member" &&
        members &&
        !opts.undo &&
        freshResolution
      ) {
        const freshMod = freshResolution.modules.find(
          (m) => m.name === id && m.from?.kind === "member",
        );
        if (!freshMod) {
          const refused = refusedMember(id, oldManifest, "remove");
          if (refused) { leave(base, oldDir, { reason: refused, needsRespawn: true }); continue; }
          removed.push({
            capability: id,
            from: {
              kind: "member",
              repoKey: recorded.from.repoKey,
              version: oldManifest.version ?? null,
              commit: recorded.commit,
              digest: recorded.digest,
            },
            to: null,
            skills: moduleSkills({}, { name: id, manifest: oldManifest }, oldDir)
              .map((s) => s.name)
              .sort(),
          });
          continue;
        }
        if (
          freshMod.from.commit !== recorded.commit ||
          !sameRepo(freshMod.from.repoKey, recorded.from.repoKey)
        ) {
          dir = await memberTree(freshMod, join(scratch, `member-${id}`));
          next = {
            name: id,
            from: {
              kind: "member",
              repoKey: freshMod.from.repoKey,
              commit: freshMod.from.commit,
            },
            dir: freshMod.dir,
            manifest: freshMod.manifest,
          };
          to = {
            kind: "member",
            repoKey: freshMod.from.repoKey,
            commit: freshMod.from.commit,
            version: freshMod.manifest.version ?? null,
          };
        }
      }
      if (!next) {
        modules.push(base);
        existingModules[id] = oldDir;
        kept.push({
          capability: id,
          reason:
            recorded.from?.kind === "member"
              ? opts.undo
                ? "not part of the latest previous move"
                : members
                  ? freshResolution
                    ? "current"
                    : NOT_OFFERED
                  : "member module"
              : !entry
                ? "package no longer locked"
                : opts.undo
                  ? "not part of the latest previous move"
                  : !entry.capabilities.includes(id)
                    ? "package no longer provides capability"
                    : "current",
        });
        continue;
      }
      const compatibility = kernelCompatibility(next.manifest);
      if (compatibility && compatibility.ok === false)
        throw fail(
          "E_UPGRADE_REFUSED",
          `${id} is incompatible with this kernel; upgrade the kernel before its modules`,
        );
      next.digest = remote.contentDigest(dir, {
        allowSymlinks: remote.OATS_ALIAS_SYMLINK,
      });
      // The module's settings after the move, where they change: an undo goes back to the previous
      // record's; a move of aweb.messaging names the running build's client.
      let settings;
      if (opts.undo && object(prevHome?.meta?.providers?.[id])) settings = clone(prevHome.meta.providers[id]);
      else if (!opts.undo && id === MESSAGING && clientTarget && !clientTarget.missing)
        settings = { ...meta.providers[MESSAGING], client_path: clientTarget.client_path, client_sha256: clientTarget.client_sha256 };
      if (settings && JSON.stringify(settings) === JSON.stringify(meta.providers?.[id] ?? null)) settings = undefined;
      const held = live ? heldByProgram(meta, id, [oldManifest, next.manifest]) : null;
      if (held) {
        const changed = next.digest !== recorded.digest || settings !== undefined;
        leave(base, oldDir, changed ? { reason: held, needsRestart: true, old: [...(settings ? [OLD_CLIENT] : []), ...(next.digest !== recorded.digest ? [`old ${id}`] : [])] } : { reason: "current" });
        continue;
      }
      // An undo back to a copy with no upgrade hook asks the hook of the copy it leaves (a home on a
      // session provider keeps the kernel's own copies, and keeps the refusal). That copy is the
      // home's: it must be the bytes its record names.
      let departingDir;
      if (opts.undo && !trust && !hookCommand(next.manifest) && hookCommand(oldManifest)) {
        if (remote.contentDigest(oldDir, { allowSymlinks: remote.OATS_ALIAS_SYMLINK }) !== recorded.digest)
          throw fail("E_UPGRADE_INTEGRITY", `${id}'s copy in ${name} is not the one its record names; nothing was undone`);
        departingDir = oldDir;
      }
      const provider =
        !opts.undo && id === MESSAGING && clientTarget?.missing
          ? { decision: "refuse", reason: `${id}: the running build has no client to move the agent to (${clientTarget.missing})` }
          : adoption(home, meta, next, hookDirs[id] ?? dir, to, root, !!opts.undo, oldManifest, { settings, departingDir, live });
      // A `--members` upgrade is for the rule text: the soul and the member capabilities. A
      // package module that cannot move in place (its provider refuses, for example no upgrade
      // hook) must not block that: it stays as it is, and the plan names it in `kept`. Without
      // `--members` (a package upgrade proper) the refusal stands, as before.
      if (members && !opts.undo && next.from?.kind === "package" && provider.decision === "refuse") {
        modules.push(base);
        existingModules[id] = oldDir;
        kept.push({
          capability: id,
          reason: `kept at ${recorded.from?.version ?? "unknown"} @ ${String(recorded.commit).slice(0, 12)}: ${provider.reason}`,
          needsRespawn: true,
          from: { version: recorded.from?.version ?? null, commit: recorded.commit },
          to: { version: next.from.version ?? null, commit: next.from.commit },
        });
        continue;
      }
      // While the agent runs no hook is applied: a module whose hook does not say that it may be left
      // out (`live` in its plan's answer) waits for a restart, as one that refuses the move does.
      if (live && (provider.decision === "refuse" || provider.live === false)) {
        leave(base, oldDir, provider.decision === "refuse" ? { reason: provider.reason, needsRespawn: true } : { reason: "its upgrade hook runs only for a stopped agent", needsRestart: true, old: [`old ${id}`] });
        continue;
      }
      modules.push(next);
      existingModules[id] = dir;
      hookTargets[id] = to;
      if (settings) settingsAfter[id] = settings;
      if (provider.departing) departing.push(id);
      const settingsMove = settings ? changedSettings(meta.providers?.[id], settings) : null;
      moving.push({
        capability: id,
        from:
          recorded.from?.kind === "member"
            ? {
                kind: "member",
                repoKey: recorded.from.repoKey,
                version: oldManifest.version ?? null,
                commit: recorded.commit,
                digest: recorded.digest,
              }
            : {
                version: recorded.from.version,
                commit: recorded.commit,
                digest: recorded.digest,
              },
        to:
          next.from?.kind === "member"
            ? {
                kind: "member",
                repoKey: next.from.repoKey,
                version: next.manifest.version ?? null,
                commit: next.from.commit,
              }
            : {
                version: next.from.version,
                commit: next.from.commit,
                integrity: next.from.integrity,
              },
        skills: skillDiff(oldDir, dir, id, oldManifest, next.manifest),
        inject:
          JSON.stringify(injectBytes(oldManifest, oldDir)) !==
          JSON.stringify(injectBytes(next.manifest, dir)),
        hooks:
          JSON.stringify(oldManifest.hooks || {}) !==
          JSON.stringify(next.manifest.hooks || {}),
        // The settings the move changes, each `{from, to}` (aweb.messaging: its client's path and digest).
        ...(settingsMove ? { settings: settingsMove } : {}),
        provider: provider.departing ? { decision: provider.decision, reason: provider.reason, ...(provider.remedy ? { remedy: provider.remedy } : {}) } : provider,
      });
    }
    if (members && !opts.undo && freshResolution) {
      for (const freshMod of freshResolution.modules) {
        if (freshMod.from?.kind !== "member") continue;
        if (Object.hasOwn(meta.modules, freshMod.name)) continue;
        const refused = refusedMember(freshMod.name, freshMod.manifest, "add");
        if (refused) { kept.push({ capability: freshMod.name, reason: refused, needsRespawn: true }); continue; }
        const compatibility = kernelCompatibility(freshMod.manifest);
        if (compatibility && compatibility.ok === false)
          throw fail(
            "E_UPGRADE_REFUSED",
            `${freshMod.name} is incompatible with this kernel; upgrade the kernel before its modules`,
          );
        const dir = await memberTree(freshMod, join(scratch, `member-add-${freshMod.name}`));
        const digest = remote.contentDigest(dir, {
          allowSymlinks: remote.OATS_ALIAS_SYMLINK,
        });
        modules.push({
          name: freshMod.name,
          from: {
            kind: "member",
            repoKey: freshMod.from.repoKey,
            commit: freshMod.from.commit,
          },
          dir: freshMod.dir,
          manifest: freshMod.manifest,
          digest,
        });
        existingModules[freshMod.name] = dir;
        added.push({
          capability: freshMod.name,
          from: null,
          to: {
            kind: "member",
            repoKey: freshMod.from.repoKey,
            version: freshMod.manifest.version ?? null,
            commit: freshMod.from.commit,
          },
          skills: moduleSkills({}, { name: freshMod.name, manifest: freshMod.manifest }, dir)
            .map((s) => s.name)
            .sort(),
          inject: typeof freshMod.manifest.inject === "string" && freshMod.manifest.inject.length > 0,
        });
      }
    }
    if (opts.undo && latestPrevious && prevHome) {
      for (const [id, prevRec] of Object.entries(prevHome.meta.modules || {})) {
        if (Object.hasOwn(meta.modules, id)) continue;
        const prevDir = verifyPreviousModuleDir(home, latestPrevious, id, prevRec.digest);
        const prevManifest = readJson(join(prevDir, "oats.json"));
        const compatibility = kernelCompatibility(prevManifest);
        if (compatibility && compatibility.ok === false)
          throw fail(
            "E_UPGRADE_REFUSED",
            `${id} is incompatible with this kernel; upgrade the kernel before its modules`,
          );
        modules.push({
          name: id,
          from: prevRec.from,
          digest: prevRec.digest,
          manifest: prevManifest,
        });
        existingModules[id] = prevDir;
        added.push({
          capability: id,
          from: null,
          to: {
            kind: prevRec.from?.kind || "member",
            repoKey: prevRec.from?.repoKey ?? null,
            version: prevManifest.version ?? null,
            commit: prevRec.commit,
          },
          skills: moduleSkills({}, { name: id, manifest: prevManifest }, prevDir)
            .map((s) => s.name)
            .sort(),
          inject: typeof prevManifest.inject === "string" && prevManifest.inject.length > 0,
        });
      }
      if (
        prevHome.meta.workspace?.soul?.commit &&
        prevHome.meta.workspace.soul.commit !== meta.workspace.soul.commit
      ) {
        soulPlan = {
          name: meta.agent,
          repoKey: prevHome.meta.workspace.soul.repoKey,
          from: { commit: meta.workspace.soul.commit },
          to: { commit: prevHome.meta.workspace.soul.commit },
          moved: true,
        };
      }
      // An undo restores the previous home's records of top-level threads and of a thread that stays, a
      // missing one included, and its record of the team's souls that may hold top-level threads.
      threadsTarget = recordedTopLevelThreads(prevHome.meta);
      staysTarget = threadStays.recorded(prevHome.meta);
      teamThreadsTarget = recordedTeamTopLevelThreads(prevHome.meta);
    }
    // Features top-level-threads and thread-stays: a record that is not what this upgrade decides is a
    // change of its own, so `aweb refresh` writes it also when nothing else moves.
    const threadsNow = recordedTopLevelThreads(meta);
    const threadsPlan = threadsTarget !== undefined && threadsTarget !== threadsNow ? { from: threadsNow, to: threadsTarget } : null;
    const staysNow = threadStays.recorded(meta);
    const staysPlan = staysTarget !== undefined && staysTarget !== staysNow ? { from: staysNow, to: staysTarget } : null;
    const teamThreadsNow = recordedTeamTopLevelThreads(meta);
    const teamThreadsPlan = teamThreadsTarget !== undefined && !sameTeamTopLevelThreads(teamThreadsTarget, teamThreadsNow) ? { from: teamThreadsNow, to: teamThreadsTarget } : null;
    const hasChanges =
      moving.length > 0 ||
      added.length > 0 ||
      removed.length > 0 ||
      soulPlan?.moved === true ||
      threadsPlan !== null ||
      staysPlan !== null ||
      teamThreadsPlan !== null;
    if (opts.undo && !hasChanges)
      throw fail(
        "E_UPGRADE_UNDO",
        `${name} has no previous move to undo; respawn the instance`,
      );
    // A provider home's undo goes back to the receipt's previous pair, whole: the modules it
    // moves are the ones whose source differs between the two, by the receipt. The home's own
    // record of what its last move was must name the same ones, or nothing is undone.
    if (opts.undo && trust) {
      const now = trust.composition.modules, earlier = previousComposition(trust).modules;
      const differs = (id) => JSON.stringify([earlier[id]?.from ?? null, earlier[id]?.commit ?? null]) !== JSON.stringify([now[id]?.from ?? null, now[id]?.commit ?? null]);
      const byReceipt = [...new Set([...Object.keys(now), ...Object.keys(earlier)])].filter(differs).sort();
      const byRecord = [
        ...moving.map((m) => m.capability),
        ...added.map((a) => a.capability),
        ...removed.map((r) => r.capability),
      ].sort();
      if (JSON.stringify(byReceipt) !== JSON.stringify(byRecord))
        throw fail("E_UPGRADE_UNDO", `${name}'s own record of its last move (${byRecord.join(", ") || "none"}) is not the kernel's (${byReceipt.join(", ") || "none"}): nothing was undone; retire the instance and spawn it again`);
    }
    const soul = soulPlan?.moved
      ? { ...meta.workspace.soul, repoKey: soulPlan.repoKey, commit: soulPlan.to.commit }
      : meta.workspace.soul;
    const path = soul.package?.path || memberSoulPath(meta.agent);
    let body;
    try {
      body = (
        await remote.readRemoteFile(
          refForKey(soul.repoKey),
          soul.commit,
          `${path}/AGENTS.md`,
          opts.remoteOptions,
        )
      ).bytes.toString("utf8");
    } catch {
      throw fail(
        "E_UPGRADE_SOUL",
        `${name}'s soul body cannot be read at ${soulPlan?.moved ? "commit" : "recorded commit"} ${soul.commit}; restore access to that commit or respawn`,
      );
    }
    const removedSet = new Set(removed.map((r) => r.capability));
    const payloads = Object.fromEntries(
      Object.entries(meta.providers || {}).filter(([k]) => !removedSet.has(k)),
    );
    const payloadOrigins = Object.fromEntries(
      (meta.capabilityRuntime || [])
        .filter((c) => !removedSet.has(c.id))
        .map((c) => [c.id, c.settingsOrigins || {}]),
    );
    // A module that moves records its settings after the move (settingsAfter); an undo, with the
    // origins the previous record gave them.
    for (const [id, settings] of Object.entries(settingsAfter)) {
      payloads[id] = clone(settings);
      const prevRow = opts.undo ? prevHome?.meta?.capabilityRuntime?.find((c) => c.id === id) : null;
      if (prevRow?.settingsOrigins) payloadOrigins[id] = clone(prevRow.settingsOrigins);
    }
    for (const row of added) {
      if (freshResolution?.payloads && Object.hasOwn(freshResolution.payloads, row.capability)) {
        payloads[row.capability] = clone(freshResolution.payloads[row.capability]);
      } else if (prevHome?.meta?.providers && Object.hasOwn(prevHome.meta.providers, row.capability)) {
        payloads[row.capability] = clone(prevHome.meta.providers[row.capability]);
      }
      if (freshResolution?.payloadOrigins && Object.hasOwn(freshResolution.payloadOrigins, row.capability)) {
        payloadOrigins[row.capability] = clone(freshResolution.payloadOrigins[row.capability]);
      } else if (prevHome?.meta?.capabilityRuntime) {
        const prevRow = prevHome.meta.capabilityRuntime.find((c) => c.id === row.capability);
        if (prevRow?.settingsOrigins) payloadOrigins[row.capability] = clone(prevRow.settingsOrigins);
      }
    }
    const resolution = {
      resolutionApi: 1,
      modules,
      instructionOrder: recordedInstructionOrder(meta, modules),
      payloads,
      payloadOrigins,
    };
    resolution.revision = revisionOf({
      modules: modules.map((m) => ({ name: m.name, from: m.from })),
      soul,
    });
    const composition = composeInstanceAgentsMd(
      meta.soulDir,
      meta.repo,
      meta.agent,
      meta.work,
      meta.kind,
      { resolution },
    );
    const blocks = composition.blocks.filter(
      (b) => !b.source.startsWith("capability:"),
    );
    // The work briefing of the capability that carries it, recomposed from its upgraded copy
    // (composeInstanceAgentsMd refused the plan when the core carries none: E_CORE_BRIEFING_MISSING).
    const workBriefing = composition.workBriefing;
    let memberDrift = [];
    if ((!members || !freshResolution) && Object.values(meta.modules).some((m) => m.from.kind === "member")) {
      const local = loadLocal(deployment).local;
      const d = discovery ?? await discoverOrStandalone(local, {
        deployment,
        lock,
        remoteOptions: opts.remoteOptions,
      });
      memberDrift = driftOf(meta, d, { lock }).filter(
        (r) => r.from?.kind === "member" && r.status !== "current",
      );
    }
    const includeMemberFields = members || added.length > 0 || removed.length > 0 || soulPlan?.moved === true;
    const facts = {
      instance: meta.instance,
      createdAt: meta.createdAt,
      undo: !!opts.undo,
      ...(members ? { members: true } : {}),
      modules: meta.modules,
      capabilityMeta: meta.capabilityMeta || {},
      providers: meta.providers || {},
      launch: meta.launch,
      body,
      blocks,
      workBriefing,
      moving,
      ...(includeMemberFields ? { added, removed, soul: soulPlan } : {}),
      ...(threadsPlan ? { topLevelThreads: threadsPlan } : {}),
      ...(staysPlan ? { threadStays: staysPlan } : {}),
      ...(teamThreadsPlan ? { teamTopLevelThreads: teamThreadsPlan } : {}),
      kept,
      lock,
      ...(Object.keys(settingsAfter).length ? { settings: settingsAfter } : {}),
      ...(departing.length ? { departing } : {}),
    };
    const plan = {
      lifecycleApi: 1,
      action: "upgrade",
      instance: name,
      home,
      undo: !!opts.undo,
      ...(members ? { members: true } : {}),
      modules: moving,
      ...(includeMemberFields ? { added, removed, soul: soulPlan } : {}),
      ...(threadsPlan ? { topLevelThreads: threadsPlan } : {}),
      ...(staysPlan ? { threadStays: staysPlan } : {}),
      ...(teamThreadsPlan ? { teamTopLevelThreads: teamThreadsPlan } : {}),
      kept,
      memberDrift,
      homeChangedSinceSpawn,
      planRevision: hash(facts),
    };
    return {
      plan,
      home,
      meta,
      resolution,
      existingModules,
      hookTargets,
      soulAgentsMd: body,
      targetSoul: soulPlan?.moved ? soul : null,
      prevHomeSoul: opts.undo && soulPlan?.moved ? prevHome?.meta?.workspace?.soul ?? null : null,
      threadsPlan,
      staysPlan,
      teamThreadsPlan,
      blocks,
      workBriefing,
      lock,
      clean,
      restored,
      departing,
    };
  } catch (e) {
    clean();
    throw e;
  }
}
export async function planUpgrade(ctx, root, name, opts = {}) {
  const p = await prepare(ctx, root, name, opts, { planOnly: true });
  try {
    return p.plan;
  } finally {
    p.clean();
  }
}

/** Features top-level-threads and thread-stays: the definition of the soul that a home records
 *  (`meta.workspace.soul`: a package soul, which `--members` does not move), from its soul.yaml at the
 *  recorded commit: the file whose AGENTS.md the upgrade reads. A file that cannot be read or parsed is
 *  E_UPGRADE_SOUL. */
async function recordedSoulDefinition(name, soul, remoteOptions) {
  const file = `${soul.package?.path}/soul.yaml`;
  let bytes;
  try { ({ bytes } = await remote.readRemoteFile(refForKey(soul.repoKey), soul.commit, file, remoteOptions)); }
  catch { throw fail("E_UPGRADE_SOUL", `${name}'s soul.yaml cannot be read at recorded commit ${soul.commit}; restore access to that commit or respawn`); }
  try { return parseConfigData(bytes, { format: "yaml" }).value; }
  catch (e) { throw fail("E_UPGRADE_SOUL", `${name}'s soul.yaml at recorded commit ${soul.commit} cannot be read as YAML: ${e.message}`); }
}
export function derivedMetadata(p, tx, receipt) {
  const { meta, resolution, home } = p,
    outcome = tx.outcome;
  const moving = new Set(receipt.modules.map((m) => m.capability));
  const removed = new Set((receipt.removed || []).map((r) => r.capability));
  const rows = toCapabilityRows(resolution, home, {
    moduleDirs: Object.fromEntries(
      resolution.modules.map((m) => [
        m.name,
        join(tx.staging, "modules", m.name),
      ]),
    ),
  });
  for (const row of rows) {
    const stagedDir = join(tx.staging, "modules", row.id);
    row.dir = stagedDir;
    row.hooks = Object.fromEntries(
      Object.entries(materializedHookCommands(row, home)).map(([e, cmd]) => [
        e,
        cmd.split(shq(stagedDir).slice(1, -1)).join(shq(join(home, ".oats/modules", row.id)).slice(1, -1)),
      ]),
    );
    row.skills = outcome.skills
      .filter((s) => s.module === row.id)
      .map((s) => s.path);
    row.inject = row.manifest.inject
      ? join(home, ".oats/modules", row.id, row.manifest.inject)
      : undefined;
  }
  const modules = clone(outcome.instanceJson.modules);
  for (const [id, old] of Object.entries(meta.modules)) {
    if (removed.has(id)) continue;
    if (!moving.has(id)) modules[id] = clone(old);
    else {
      const { previous, ...from } = old;
      modules[id].previous = { ...from, receipt: receipt.receipt };
    }
  }
  const soulSkills = (meta.skills || []).filter((s) => s.source === "soul");
  for (const skill of soulSkills) {
    if (!/^(?!\.+$)[^/\\\0]+$/.test(skill.name))
      throw fail("E_UPGRADE_INTEGRITY", "invalid recorded soul skill name");
    if (
      outcome.skills.some(
        (s) => s.name.toLowerCase() === skill.name.toLowerCase(),
      )
    )
      throw fail(
        "E_SKILL_DUPLICATE",
        `soul skill ${skill.name} collides with a module skill`,
      );
    copyTreeSafe(
      join(home, ".agents/skills", skill.name),
      join(tx.staging, "skills", skill.name),
    );
  }
  const skills = [
    ...soulSkills,
    ...outcome.skills.map((s) => ({
      name: s.name,
      source: `module:${s.module}`,
    })),
  ];
  const instructions = outcome.blocks.map(instructionRecord);
  const capabilities = rows.map((cap) => ({
    id: cap.id,
    layer: cap.layer,
    command: cap.command,
    origin: cap.origin,
    level: cap.level,
    settings: cap.settings,
    settingsOrigins: cap.settingsOrigins,
    provenance: cap.provenance,
    skills: cap.skills,
    hooks: Object.keys(cap.hooks),
    trusted: !!cap.trust?.trusted,
    ...(cap.environment.length ? { environment: cap.environment } : {}),
    ...(cap.environmentNamespaces.length
      ? { environmentNamespaces: cap.environmentNamespaces }
      : {}),
  }));
  const capabilityRuntime = rows.map((cap) => ({
    id: cap.id,
    layer: cap.layer,
    level: cap.level,
    settings: cap.settings,
    settingsOrigins: cap.settingsOrigins,
    hooks: cap.hooks,
    requiredHooks: cap.requiredHooks,
    environment: cap.environment,
    environmentNamespaces: cap.environmentNamespaces,
    missingRequires: cap.missingRequires,
    trust: cap.trust,
    executable: cap.executable,
    ...spawnReceiptMember(cap),
  }));
  const expected = [
    ...(meta.composition?.expected || [])
      .filter((r) => r.source === "soul")
      .map((r) => ({ ...r, path: r.resolved })),
    ...planInstanceResources({
      resolved: {
        capabilities: rows.map((row) => ({ ...row, planned: true })),
      },
      agent: { name: meta.agent },
      contextDir: meta.repo,
      composition: { blocks: p.blocks },
    }),
  ];
  for (const resource of expected) {
    if (resource.deferred !== "materialize") continue;
    const row = rows.find((r) => r.id === resource.module);
    if (resource.type === "injection") resource.path = row.inject;
    if (resource.type === "skill-tree") {
      resource.path = join(home, ".agents/skills");
      resource.entries = row.skills.map((path) => path.split(sep).at(-1));
    }
  }
  for (const block of outcome.blocks.filter((b) =>
    b.source.startsWith("capability:") || typeof b.capability === "string",
  ))
    expected.push({
      type: "instruction-block",
      source: block.source,
      declared: block.file,
      path: block.file,
      materialized: true,
    });
  orderInstructionBlocks(expected, outcome.blocks);
  const composition = {
    ...meta.composition,
    expected: expected.map((r) => ({
      type: r.type,
      source: r.source,
      declared: r.declared,
      resolved: r.path,
      origin: r.origin,
      level: r.level,
      ...(r.deferred ? { deferred: r.deferred } : {}),
    })),
    materialized: {
      ...meta.composition?.materialized,
      skills: [
        ...(meta.composition?.materialized?.skills || []).filter(
          (s) => s.source === "soul",
        ),
        ...outcome.skills.map((s) => ({
          name: s.name,
          source: `module:${s.module}`,
          from: join(home, s.from),
        })),
      ],
      instructions,
    },
  };
  let launch = meta.launch;
  if (launch?.hooks) {
    let contributions = clone(launch.hooks.contributions || []);
    const env = { ...launch.hooks.env };
    for (const row of rows.filter((r) => moving.has(r.id))) {
      const existing = contributions.find((c) => c.capability === row.id);
      // Undo restores the saved contribution as data; no launch hook runs here.
      const restore = p.restored?.[row.id];
      if (restore) {
        for (const name of existing?.env || []) delete env[name];
        contributions = contributions.filter((c) => c.capability !== row.id);
        if (restore.contribution) {
          contributions.push(clone(restore.contribution));
          for (const name of restore.contribution.env || [])
            env[name] = restore.env[name];
        }
      }
      const contribution = contributions.find((c) => c.capability === row.id);
      // A module with no launch hook loses what a launch hook contributed. What its spawn hook
      // contributed stays, as recorded: no start runs a spawn hook again, so the launch has it from
      // this record alone (aweb.messaging's client and seat). Its upgrade hook's apply may set its
      // values (runHook, envNames).
      const spawnMade = !!row.hooks.spawn && !!contribution && contribution.source !== "launch-hook";
      if (!row.hooks.launch && !spawnMade) {
        for (const name of contribution?.env || []) delete env[name];
        contributions = contributions.filter((c) => c.capability !== row.id);
      } else if (contribution) {
        Object.assign(contribution, {
          settings: row.settings,
          settingsOrigins: row.settingsOrigins,
          trust: {
            trusted: !!row.trust?.trusted,
            integrity: row.trust?.integrity || null,
          },
        });
      }
    }
    const args = {},
      owners = new Map();
    for (const c of contributions) {
      for (const name of c.env || []) {
        if (owners.has(name) && owners.get(name) !== c.capability)
          throw fail(
            "E_UPGRADE_REFUSED",
            `${name} would have two launch environment owners; respawn the instance`,
          );
        owners.set(name, c.capability);
      }
      for (const [harness, text] of Object.entries(c.launch || {}))
        if (text)
          args[harness] = `${args[harness] ? args[harness] + " " : ""}${text}`;
    }
    launch = {
      ...launch,
      hooks: { ...launch.hooks, launch: args, env, contributions },
    };
  }
  const workspace = p.targetSoul
    ? {
        ...meta.workspace,
        soul: p.prevHomeSoul
          ? clone(p.prevHomeSoul)
          : {
              ...meta.workspace.soul,
              repoKey: p.targetSoul.repoKey,
              commit: p.targetSoul.commit,
              previous: {
                commit: meta.workspace.soul.commit,
                receipt: receipt.receipt,
              },
            },
      }
    : meta.workspace;
  return {
    // Features top-level-threads and thread-stays: the records this upgrade decided, else the home's as they are.
    ...[
      [p.threadsPlan, withTopLevelThreads],
      [p.staysPlan, threadStays.with],
      [p.teamThreadsPlan, withTeamTopLevelThreads],
    ].reduce((record, [change, write]) => (change ? write(record, change.to) : record), meta),
    workspace,
    modules,
    providers: clone(resolution.payloads ?? meta.providers ?? {}),
    capabilities,
    capabilityRuntime,
    skills,
    instructions,
    composition,
    launch,
    resolutionRevision: resolution.revision,
  };
}
/** The home's capability-block order, from the `instructions` it recorded (its AGENTS.md as
 *  spawned or last upgraded); a module with no recorded block follows, by name. An upgrade
 *  keeps that order, and the work briefing closes the recomposed AGENTS.md. */
/** What a move does to the kernel's own copies of a provider home's modules → `{ before, next }`,
 *  or null for a home on no session provider. `before` is the composition the receipt names now;
 *  `next` the one its ONE write will name:
 *  - an upgrade: a new store, made here, with each moved module copied from the upgrade's staged
 *    copy once that is found to be the one it verified against the lock (`nextMeta`, made in
 *    this process), every other module copied from the kernel's current copy, the rows the
 *    upgrade derived, and `previous` = the pair it replaces;
 *  - an undo: the receipt's `previous` pair, as it is, with nothing copied.
 *  Nothing the receipt names is touched here. */
function kernelMove(home, receipt, tx) {
  const trust = providerHomeTrust(home);
  if (!trust) return null;
  const before = trust.composition;
  // (An undo: target() refused it already when the receipt keeps no previous pair.)
  if (receipt.undo) return { before, next: previousComposition(trust) };
  const meta = receipt.nextMeta,
    moved = new Set([
      ...receipt.modules.map((m) => m.capability),
      ...(receipt.added || []).map((a) => a.capability),
    ]),
    modules = {};
  for (const id of Object.keys(meta.modules).sort()) {
    if (!moved.has(id)) {
      // Not moved: as the receipt recorded it, and nothing the receipt did not record.
      if (!Object.hasOwn(before.modules, id)) throw fail("E_UPGRADE_INTEGRITY", `${id} is not a module ${home}'s receipt records, and this upgrade did not move it; retire the instance and spawn it again`);
      modules[id] = before.modules[id];
      continue;
    }
    if (remote.contentDigest(join(tx.staging, "modules", id), { allowSymlinks: remote.OATS_ALIAS_SYMLINK }) !== meta.modules[id].digest)
      throw fail("E_UPGRADE_INTEGRITY", `${id}'s staged copy is not the one this upgrade verified; retire the instance and spawn it again`);
    modules[id] = { ...(object(meta.modules[id].from) ? { from: clone(meta.modules[id].from) } : {}), ...(typeof meta.modules[id].commit === "string" ? { commit: meta.modules[id].commit } : {}) };
  }
  // The rows: a module that did not move keeps the receipt's row as it is; a moved one takes its
  // hook commands and declarations from the row the upgrade derived of its NEW manifest (the
  // staged copy, verified above), and its settings, their origins, its layer and its level from
  // the receipt's row. Nothing of a row comes from the home's own record or its own copies.
  const derived = new Map((meta.capabilityRuntime ?? []).map((row) => [row?.id, row]));
  const rows = [];
  for (const id of Object.keys(modules)) {
    const kept = trustedRow(trust, id);
    if (!moved.has(id)) { if (kept) rows.push(kept); continue; }
    const fresh = derived.get(id);
    if (fresh) rows.push({ ...fresh, ...(kept ? { settings: kept.settings, settingsOrigins: kept.settingsOrigins, layer: kept.layer, level: kept.level } : {}) });
  }
  const next = upgradedComposition(home, trust, { moved, modules, rows, source: (id) => join(tx.staging, "modules", id) });
  // What was copied is what was verified: the staged copy is in the home, so the kernel's copy
  // of each moved module is digested again where the home cannot write it.
  try {
    for (const id of moved) {
      if (remote.contentDigest(kernelModuleDirIn(home, next.store, id), { allowSymlinks: remote.OATS_ALIAS_SYMLINK }) === meta.modules[id].digest) continue;
      throw fail("E_UPGRADE_INTEGRITY", `the kernel's copy of ${id} is not the one this upgrade verified (its staged copy changed while it was copied); retire the instance and spawn it again`);
    }
  } catch (e) { removeUnnamedStore(home, next.store); throw e; }
  return { before, next, made: next.store };
}
function recordedInstructionOrder(meta, modules) {
  const names = modules.map((m) => m.name),
    order = [];
  for (const row of Array.isArray(meta.instructions) ? meta.instructions : []) {
    const name =
      typeof row?.source === "string" && row.source.startsWith("capability:")
        ? row.source.slice("capability:".length)
        : null;
    if (name && names.includes(name) && !order.includes(name)) order.push(name);
  }
  return [...order, ...names.filter((n) => !order.includes(n)).sort()];
}
function keepPrevious(home, receipt, meta) {
  const root = join(home, ".oats/previous");
  if (existsSync(root)) realDir(root);
  else mkdirSync(root, { mode: 0o700 });
  const dest = join(root, receipt.receipt);
  mkdirSync(join(dest, "modules"), { recursive: true, mode: 0o700 });
  const toSave = [
    ...receipt.modules.map((r) => r.capability),
    ...(receipt.removed || []).map((r) => r.capability),
  ];
  for (const cap of new Set(toSave)) {
    const src = join(home, ".oats/modules", cap),
      to = join(dest, "modules", cap);
    copyTreeSafe(src, to);
    const comparison = treeDisagreement(src, to);
    if (
      remote.contentDigest(to, { allowSymlinks: remote.OATS_ALIAS_SYMLINK }) !==
        meta.modules[cap].digest ||
      !comparison.complete ||
      comparison.entries.length
    )
      throw fail(
        "E_UPGRADE_INTEGRITY",
        `previous copy of ${cap} does not verify`,
      );
  }
  receipt.previousDigests = {};
  for (const file of ["instance.json", "AGENTS.md"]) {
    copyTreeSafe(join(home, file), join(dest, file));
    receipt.previousDigests[file] = fileDigest(join(dest, file));
    if (!readFileSync(join(home, file)).equals(readFileSync(join(dest, file))))
      throw fail(
        "E_UPGRADE_INTEGRITY",
        `previous copy of ${file} does not verify`,
      );
  }
}
/** An answer the upgrade's own handling has already settled: the failure path passes it on as it
 *  is, and never rolls back over it. */
const SETTLED = Symbol("settled");
const settled = (error) => Object.assign(error, { [SETTLED]: true });
const stagingOfReceipt = (home, receipt) => join(home, ".oats", `.staging-upgrade-${receipt.receipt}`);
/** A retry's answer once it has rolled the move back: no original failure is in hand. */
const rolledBackAnswer = (receipt) =>
  fail(
    "E_MATERIALIZE_HOME",
    `the upgrade of ${receipt.instance} was rolled back: its home is as it was before the upgrade; plan it again`,
    {
      why: "rollback",
      rolledBack: true,
      path: receipt.home,
      instance: receipt.instance,
      idempotencyKey: receipt.idempotencyKey,
      receipt: receipt.receipt,
    },
  );
/** The rollback's last two steps, once its terminal checkpoint is saved: the staging goes, and is
 *  seen gone, and only then the receipt. A staging that cannot be removed keeps the receipt, for a
 *  retry that does this and nothing else. */
function finishRolledBack(home, path, receipt) {
  const staging = stagingOfReceipt(home, receipt);
  let problem = null;
  try {
    rmSync(staging, { recursive: true, force: true });
  } catch (error) {
    problem = error.message;
  }
  if (!problem && existsSync(staging)) problem = "it is still there";
  if (!problem) dieAt("upgrade-rollback:staging-removed");
  if (problem)
    throw settled(
      fail(
        "E_UPGRADE_PARTIAL",
        `${receipt.instance}'s upgrade was rolled back, and its staging ${staging} could not be removed (${problem}). Retry oats instance upgrade ${receipt.instance}${receipt.undo ? " --undo" : ""} --plan-revision ${receipt.planRevision} --idempotency-key ${receipt.idempotencyKey} to finish its cleanup`,
        { receipt: receipt.receipt, step: "rollback-cleanup", rolledBack: true },
      ),
    );
  rmSync(path, { force: true });
}
/** The upgrade's own rollback of a move with no effect outside the home, in one order, each step
 *  recorded in the receipt's `rollback` (never in `steps`, which a forward move writes): the
 *  journal's direction and then the receipt's intent, before anything moves back; the rows; the
 *  previous history; the retirement baseline, from the copy taken before any forward rebase; the
 *  terminal `completed`; then the staging, and the receipt last. A retry resumes at the first step
 *  not recorded. Everything it throws is settled. */
function rollBackMove(home, path, receipt, tx, receiptBytes) {
  try {
    try {
      tx.beginRollback();
      dieAt("upgrade-rollback:direction");
      receipt.rollback = { ...(receipt.rollback || {}), intent: true };
      writeJson(path, receipt);
      dieAt("upgrade-rollback:intent");
    } catch (error) {
      throw partial(receipt, error);
    }
    const checkpoint = (name) => {
      receipt.rollback[name] = true;
      writeJson(path, receipt);
      dieAt(`upgrade-rollback:${name}`);
    };
    if (!receipt.rollback.rows) {
      tx.rollback({ keepStaging: true });
      checkpoint("rows");
    }
    if (!receipt.rollback.history) {
      const previous = join(home, ".oats/previous");
      const history = join(tx.staging, "previous-history");
      if (existsSync(history))
        for (const entry of readdirSync(history)) {
          mkdirSync(previous, { recursive: true, mode: 0o700 });
          renameSync(join(history, entry), join(previous, entry));
        }
      rmSync(join(previous, receipt.receipt), { recursive: true, force: true });
      if (existsSync(previous) && readdirSync(previous).length === 0)
        rmSync(previous, { recursive: true });
      checkpoint("history");
    }
    if (!receipt.rollback.baseline) {
      const baseline = join(tx.staging, "retirement-baseline.json");
      // (A provider home's receipt is put back whole from this process's own copy of it.)
      if (receiptBytes) writeFileAtomic(findRetirementBaseline(home), receiptBytes, { mode: 0o600 });
      else if (existsSync(baseline))
        writeFileAtomic(findRetirementBaseline(home), readFileSync(baseline), { mode: 0o600 });
      checkpoint("baseline");
    }
    checkpoint("completed");
  } catch (error) {
    throw settled(error?.code === "E_MATERIALIZE_HOME" || error?.code === "E_UPGRADE_PARTIAL" ? error : partial(receipt, error));
  }
  finishRolledBack(home, path, receipt);
}

function partial(receipt, error) {
  const pending = receipt.modules
    .filter((m) => !receipt.steps.hooks.includes(m.capability))
    .map((m) => m.capability);
  return fail(
    "E_UPGRADE_PARTIAL",
    `${receipt.instance} upgrade is partial at ${receipt.step}${pending.length ? ` (pending modules: ${pending.join(", ")})` : ""}: ${error.message}. Retry oats instance upgrade ${receipt.instance}${receipt.undo ? " --undo" : ""} --plan-revision ${receipt.planRevision} --idempotency-key ${receipt.idempotencyKey}; if it cannot finish, respawn the instance`,
    {
      receipt: receipt.receipt,
      step: receipt.step,
      completed: receipt.steps,
      pending,
    },
  );
}
function reclaimUpgradeMutex(home, name) {
  const path = join(home, ".oats-start.lock");
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  if (stat.isDirectory())
    throw fail(
      "E_SESSION_RUNNING",
      `${name}: ${path} is a start lock left by an earlier OATS; upgrade never removes it. Once no earlier oats is running, remove that directory and retry`,
    );
  if (!stat.isFile())
    throw fail(
      "E_SESSION_RUNNING",
      `${name}: ${path} is neither an upgrade's file nor a start lock left by an earlier OATS; upgrade never removes it. Remove it and retry`,
    );
  rmSync(path);
}
function releaseUpgradeMutex(home, identity) {
  if (!identity) return;
  const path = join(home, ".oats-start.lock");
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  if (stat.isFile() && stat.dev === identity.dev && stat.ino === identity.ino)
    rmSync(path);
}
/** Apply a fenced plan, or continue its exact staged versions after provider adoption.
 * Receipt progress is written before each irreversible operation; hooks must be
 * idempotent so an interrupted invocation can safely be retried. */
export async function applyUpgrade(ctx, root, name, opts = {}) {
  if (
    typeof opts.planRevision !== "string" ||
    !opts.planRevision ||
    typeof opts.idempotencyKey !== "string" ||
    !KEY.test(opts.idempotencyKey)
  )
    throw fail(
      "E_BAD_ARGS",
      "upgrade needs --plan-revision <rev> and --idempotency-key <key> (1–128 safe characters)",
    );
  const { home } = resolveInstance(ctx, root, name, opts);
  realDir(home);
  realDir(join(home, ".oats"));
  const path = receiptPath(home, opts.idempotencyKey);
  let stored =
    readUpgradeReceipts(home).find((row) => row.path === path)?.receipt || null;
  const checkReceipt = () => {
    if (
      stored &&
      (stored.action !== "upgrade" ||
        stored.instance !== name ||
        stored.home !== home ||
        !/^[a-f0-9]{24}$/.test(stored.receipt) ||
        stored.undo !== !!opts.undo ||
        Boolean(stored.members) !== Boolean(opts.members) ||
        stored.planRevision !== opts.planRevision)
    )
      throw fail(
        "E_IDEMPOTENCY_CONFLICT",
        "this idempotency key belongs to another upgrade plan; use its original arguments or another key",
      );
  };
  checkReceipt();
  if (stored?.status !== "partial") target(ctx, root, name, opts);
  if (stored?.status === "complete") {
    const claim = claimHomeFor("upgrade", name, home);
    try {
      // The receipt already records the invocation's final state, so a stale
      // upgrade file may be released even when its harness is running.
      reclaimUpgradeMutex(home, name);
      if (stored.steps?.cleaned === false)
        return { ...finishCleanup(home, path, stored), replayed: true };
      writeJson(path, stored);
      return { ...stored, replayed: true };
    } finally {
      releaseHomeClaim(claim);
    }
  }
  const holding = claimHomeFor("upgrade", name, home);
  // A provider home's move of the kernel's own copies (kernelMove); null for any other home.
  let kernel = null;
  // A provider home's receipt, as this process read it before it moved anything; null otherwise.
  let receiptBytes = null;
  let mutexIdentity,
    p,
    tx,
    receipt = stored,
    forwardOnly = !!(
      stored?.steps?.hooks?.length ||
      stored?.uncertain?.length ||
      stored?.hooks?.inFlight
    );
  try {
    unclaimed(home, name, true);
    finishSwap(home);
    rememberRules(home);
    if (stored?.status === "partial" && stored.hooks?.inFlight) {
      receipt.uncertain = [
        ...new Set([...(receipt.uncertain || []), stored.hooks.inFlight]),
      ];
      forwardOnly = true;
      // Unknown is not a refusal. Make that boundary durable before any retry
      // can inspect staging or run another hook, even if its retry later fails.
      writeJson(path, receipt);
    }
    stopped(home, name, opts, stored?.priorMeta);
    // The upgrade owns an exclusive regular file at this path; a start makes
    // nothing here. Under our lifecycle claim a prior upgrade cannot still run,
    // so even an empty interrupted wx file is reclaimable. A directory (an
    // earlier OATS's start lock) or a symlink is never reclaimed by this act.
    reclaimUpgradeMutex(home, name);
    const startMutex = join(home, ".oats-start.lock");
    let fd;
    try {
      fd = openSync(startMutex, "wx", 0o600);
      mutexIdentity = fstatSync(fd);
      writeFileSync(
        fd,
        JSON.stringify({
          action: "upgrade",
          instance: name,
          home,
          planRevision: opts.planRevision,
          idempotencyKey: opts.idempotencyKey,
          undo: !!opts.undo,
        }) + "\n",
      );
    } catch (error) {
      if (error.code === "EEXIST")
        throw fail(
          "E_SESSION_RUNNING",
          `${name}: ${startMutex} appeared after the upgrade checked it: a start lock left by an earlier OATS, or a file made there between the check and the create. Once no earlier oats is running, remove it and retry`,
        );
      throw error;
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
    stored =
      readUpgradeReceipts(home).find((row) => row.path === path)?.receipt ||
      null;
    checkReceipt();
    receipt = stored;
    if (stored?.status === "complete")
      return {
        ...(stored.steps?.cleaned === false
          ? finishCleanup(home, path, stored)
          : stored),
        replayed: true,
      };
    if (stored?.status === "partial") {
      // (Its journal and its staged copies are in the home, which its agent can write.) Settled:
      // nothing is resumed, rolled back or cleaned up, so its partial journal, staging and history
      // stay as the interruption left them.
      if (providerHomeTrust(home))
        throw settled(fail(
          "E_UPGRADE_PARTIAL",
          `${name} is on a session provider, and its upgrade was interrupted at ${stored.step ?? "an unrecorded step"}: a provider home's upgrade is not resumed from the journal in its home. The kernel still runs its own copies of the modules, the ones its receipt names; retire the instance (${clientCommand()} retire ${name}) and spawn it again`,
        ));
      if (
        !Array.isArray(stored.steps?.hooks) ||
        !object(stored.priorMeta) ||
        !object(stored.resolution) ||
        !Array.isArray(stored.resolution.modules) ||
        !object(stored.nextMeta) ||
        !Array.isArray(stored.modules)
      )
        throw settled(
          fail(
            "E_UPGRADE_PARTIAL",
            "the partial upgrade receipt cannot be resumed safely; inspect its recorded state or respawn the instance",
          ),
        );
      forwardOnly = !!(
        stored.steps.hooks.length ||
        stored.uncertain?.length ||
        stored.hooks?.inFlight
      );
      // A rollback is routed before any hook or forward step. Its marks: the receipt's intent and
      // the journal's direction; either one is enough, and the other is filled in before anything
      // moves. A forward-only move is never rolled back: a mark beside one is not a state this
      // kernel writes, and everything is kept for inspection.
      const contradiction = () =>
        settled(
          fail(
            "E_UPGRADE_PARTIAL",
            `${name}'s upgrade records a rollback and an effect outside the home together; nothing is moved: inspect its receipt and staging, or respawn the instance`,
            { receipt: stored.receipt, step: stored.step, rolledBack: false },
          ),
        );
      const marked = stored.rollback?.intent === true;
      if (marked && forwardOnly) throw contradiction();
      if (stored.rollback?.completed === true) {
        finishRolledBack(home, path, stored);
        throw settled(rolledBackAnswer(stored));
      }
      if (marked && !existsSync(stagingOfReceipt(home, stored)))
        throw settled(
          fail(
            "E_UPGRADE_PARTIAL",
            `${name}'s upgrade was being rolled back and its staging is missing; nothing is moved: inspect its receipt, or respawn the instance`,
            { receipt: stored.receipt, step: stored.step, rolledBack: false },
          ),
        );
      // A journal that cannot be read is not guessed at: the receipt and staging are kept.
      if (!stored.steps.cleaned)
        try {
          tx = await stageMaterialize(null, home, {
            staging: stagingOfReceipt(home, stored),
            resume: true,
          });
        } catch (error) {
          throw settled(
            fail(
              "E_UPGRADE_PARTIAL",
              `the partial upgrade's journal cannot be resumed safely (${error.message}); nothing is moved: inspect its recorded state or respawn the instance`,
              { receipt: stored.receipt, step: stored.step, rolledBack: false },
            ),
          );
        }
      // A move an earlier kernel journalled (api 1) with no effect outside the home is rolled
      // back by policy: its direction is never inferred from the files.
      if (tx && (marked || tx.direction === "rollback" || (tx.api === 1 && !forwardOnly))) {
        if (forwardOnly) throw contradiction();
        rollBackMove(home, path, receipt, tx, null);
        throw settled(rolledBackAnswer(receipt));
      }
    } else {
      p = await prepare(ctx, root, name, opts, { own: true });
      if (p.home !== home)
        throw fail(
          "E_PLAN_STALE",
          "instance address changed; review a fresh plan",
        );
      if (p.plan.planRevision !== opts.planRevision)
        throw Object.assign(
          fail(
            "E_PLAN_STALE",
            `the upgrade plan changed (${opts.planRevision} → ${p.plan.planRevision}); review the fresh plan`,
          ),
          { plan: p.plan },
        );
      const refusals = p.plan.modules.filter(
        (m) => m.provider.decision === "refuse",
      );
      if (refusals.length)
        throw fail(
          "E_UPGRADE_REFUSED",
          refusals
            .map(
              (m) =>
                `${m.capability}: ${m.provider.reason}${m.provider.remedy ? `; ${m.provider.remedy}` : ""}`,
            )
            .join("\n"),
          { modules: refusals },
        );
      const id = hash({
        home,
        key: opts.idempotencyKey,
        revision: opts.planRevision,
      });
      const hasChanges =
        p.plan.modules.length > 0 ||
        (p.plan.added?.length > 0) ||
        (p.plan.removed?.length > 0) ||
        p.plan.soul?.moved === true ||
        p.plan.topLevelThreads !== undefined ||
        p.plan.threadStays !== undefined ||
        p.plan.teamTopLevelThreads !== undefined;
      const memberFields = {
        ...(p.plan.members ? { members: true } : {}),
        ...(p.plan.added !== undefined ? { added: p.plan.added } : {}),
        ...(p.plan.removed !== undefined ? { removed: p.plan.removed } : {}),
        ...(p.plan.soul !== undefined ? { soul: p.plan.soul } : {}),
        ...(p.plan.topLevelThreads !== undefined ? { topLevelThreads: p.plan.topLevelThreads } : {}),
        ...(p.plan.threadStays !== undefined ? { threadStays: p.plan.threadStays } : {}),
        ...(p.plan.teamTopLevelThreads !== undefined ? { teamTopLevelThreads: p.plan.teamTopLevelThreads } : {}),
      };
      if (!hasChanges) {
        const complete = {
          lifecycleApi: 1,
          action: "upgrade",
          status: "complete",
          instance: name,
          home,
          undo: !!opts.undo,
          ...memberFields,
          idempotencyKey: opts.idempotencyKey,
          planRevision: opts.planRevision,
          receipt: id,
          modules: [],
          at: new Date().toISOString(),
        };
        writeJson(path, complete);
        recordUpgraded(home, oldMembers(p.plan));
        return complete;
      }
      // No receipt means no hook was invoked. An interrupted preparation is
      // disposable under this claim; the same key can stage its plan again.
      rmSync(join(home, ".oats", `.staging-upgrade-${id}`), {
        recursive: true,
        force: true,
      });
      rmSync(join(home, ".oats/previous", id), {
        recursive: true,
        force: true,
      });
      receipt = {
        lifecycleApi: 1,
        action: "upgrade",
        status: "partial",
        instance: name,
        home,
        undo: !!opts.undo,
        ...memberFields,
        idempotencyKey: opts.idempotencyKey,
        planRevision: opts.planRevision,
        receipt: id,
        at: new Date().toISOString(),
        modules: p.plan.modules,
        homeChangedSinceSpawn: p.plan.homeChangedSinceSpawn,
        hookTargets: p.hookTargets,
        ...(p.departing?.length ? { departing: p.departing } : {}),
        hooks: { inFlight: null },
        uncertain: [],
        steps: {
          hooks: [],
          metadata: false,
          swapped: false,
          baseline: false,
          event: false,
          cleaned: false,
        },
        step: "stage",
        resolution: p.resolution,
        priorMeta: p.meta,
      };
      tx = await stageMaterialize(p.resolution, home, {
        replace: true,
        staging: join(home, ".oats", `.staging-upgrade-${id}`),
        existingModules: p.existingModules,
        soulAgentsMd: p.soulAgentsMd,
        blocks: p.blocks,
        workBriefing: p.workBriefing,
        lock: p.lock,
      });
      receipt.nextMeta = derivedMetadata(p, tx, receipt);
      tx.updateInstance(receipt.nextMeta);
      receipt.step = "previous";
      keepPrevious(home, receipt, p.meta);
      const baseline = findRetirementBaseline(home);
      if (existsSync(baseline))
        copyTreeSafe(baseline, join(tx.staging, "retirement-baseline.json"));
      // A provider home: the receipt as it is now, kept in this process. A move that fails puts
      // THESE bytes back, never the copy kept in the home's staging, which the home can write:
      // the receipt says whether the home is a provider home at all, where its session is, and
      // what the kernel runs of it.
      if (providerHomeTrust(home)) receiptBytes = readFileSync(baseline);
      // All replacement bytes now belong to the durable staging transaction.
      // Drop temporary planning copies before a killed resumable invocation can
      // strand them outside the receipt's staging tree.
      p.clean();
      // A durable partial fence precedes the hook. If the process dies before
      // recording its success, retry re-runs that idempotent hook, never restores.
      writeJson(path, receipt);
      // A provider home: the kernel's copies for the home as this move leaves it, before any
      // hook runs (each hook then runs from the kernel's copy). The receipt still names the old pair.
      kernel = kernelMove(home, receipt, tx);
      dieAt("upgrade:copies-made");
    }
    const save = () => writeJson(path, receipt);
    for (const row of receipt.modules) {
      if (receipt.steps.hooks.includes(row.capability)) continue;
      const module = receipt.resolution.modules.find(
        (m) => m.name === row.capability,
      );
      // An undo whose hook is the one of the copy the home leaves (adoption): that copy is still the
      // home's own until the swap, and it must be the bytes the record before the move names.
      const leaving = (receipt.departing || []).includes(row.capability);
      if (!leaving && !hookCommand(module.manifest)) continue;
      const moduleDirectory = leaving ? join(home, ".oats/modules", module.name) : join(tx.staging, "modules", module.name);
      // (A provider home: the manifest whose hook is run is the kernel's copy's, as the hook is.)
      const manifest = readJson(join(kernel ? kernelModuleDirIn(home, kernel.next.store, module.name) : moduleDirectory, "oats.json"));
      if (
        manifest.capability !== module.name ||
        remote.contentDigest(moduleDirectory, {
          allowSymlinks: remote.OATS_ALIAS_SYMLINK,
        }) !== (leaving ? receipt.priorMeta.modules[module.name]?.digest : receipt.nextMeta.modules[module.name].digest)
      )
        throw fail(
          "E_UPGRADE_INTEGRITY",
          `${module.name}'s ${leaving ? "copy" : "staged copy"} no longer verifies; respawn if it cannot finish`,
        );
      if (!leaving) module.manifest = manifest;
      const hooked = leaving ? { ...module, manifest } : module;
      if (!hookCommand(hooked.manifest)) continue;
      receipt.step = `hook ${row.capability}`;
      receipt.hooks = { ...(receipt.hooks || {}), inFlight: module.name };
      save();
      // The launch environment names the module's own recorded contribution holds: its apply may set these.
      const envNames = receipt.nextMeta.launch?.hooks?.contributions?.find((c) => c.capability === module.name)?.env || [];
      let answer;
      try {
        answer = runHook("apply", {
          home,
          meta: receipt.priorMeta,
          module: hooked,
          dir: kernel ? kernelModuleDirIn(home, kernel.next.store, module.name) : moduleDirectory,
          ...(kernel ? { moduleDir: kernelModuleDirIn(home, kernel.next.store, module.name) } : {}),
          to: receipt.hookTargets?.[row.capability] ?? row.to,
          root,
          settings: receipt.resolution.payloads?.[module.name],
          envNames,
          undo: !!receipt.undo,
        });
      } catch (error) {
        if (error.hookRefused === true) {
          receipt.hooks.inFlight = null;
          receipt.hooks.refused = module.name;
          try {
            save();
          } catch (writeError) {
            // Without a durable outcome the marker remains authoritative.
            receipt.hooks.inFlight = module.name;
            forwardOnly = true;
            throw writeError;
          }
        } else {
          receipt.uncertain = [
            ...new Set([...(receipt.uncertain || []), module.name]),
          ];
          forwardOnly = true;
          save();
        }
        throw error;
      }
      forwardOnly = true;
      receipt.nextMeta.capabilityMeta = {
        ...receipt.nextMeta.capabilityMeta,
        [module.name]: answer.meta,
      };
      // The launch environment its apply set (only names its own contribution holds: runHook). An
      // undo restores the previous record's launch environment as data (derivedMetadata), with its
      // settings and its copy, in the one swap: an `env` answer changes nothing there.
      if (!receipt.undo && answer.env !== undefined && Object.keys(answer.env).length)
        receipt.nextMeta.launch = {
          ...receipt.nextMeta.launch,
          hooks: { ...receipt.nextMeta.launch.hooks, env: { ...receipt.nextMeta.launch.hooks.env, ...answer.env } },
        };
      if (answer.warning)
        receipt.warnings = [...(receipt.warnings || []), answer.warning];
      receipt.steps.hooks.push(module.name);
      receipt.hooks.inFlight = null;
      delete receipt.hooks.refused;
      save();
    }
    if (!receipt.steps.swapped) {
      receipt.step = "swap";
      save();
      if (!receipt.steps.metadata) {
        tx.updateInstance(receipt.nextMeta);
        receipt.steps.metadata = true;
        save();
      }
      // The upgrade decides any rollback itself, once its marks are written (rollBackMove).
      tx.commit({ preserveOnFailure: true, retainStaging: true });
      // A provider home: the receipt's ONE write names the kernel's new copies and the new rows
      // together (an undo: the previous pair again). Before it the kernel runs the old pair,
      // after it the new one; there is no moment between. A store is removed only after it.
      if (kernel) {
        writeUpgradedComposition(home, kernel.next);
        dieAt("upgrade:receipt-written");
      }
      receipt.steps.swapped = true;
      save();
    }
    // Only one previous move survives. The current backups remain ordinary
    // home content and count against an unchanged dirty retirement baseline.
    const previous = join(home, ".oats/previous");
    const history = tx ? join(tx.staging, "previous-history") : null;
    for (const entry of readdirSync(previous))
      if (entry !== receipt.receipt) {
        if (!/^[a-f0-9]{24}$/.test(entry))
          throw fail(
            "E_UPGRADE_INTEGRITY",
            `unexpected previous-state entry ${entry}; inspect it before retrying`,
          );
        mkdirSync(history, { recursive: true });
        renameSync(join(previous, entry), join(history, entry));
      }
    // A retry reaches this step only by resuming a partial journal. A provider home's journal is
    // never resumed (its partial receipt is refused as settled before any resume), so a provider
    // home rebases its retirement baseline only on the first, uninterrupted pass.
    if (!receipt.steps.baseline) {
      receipt.step = "baseline";
      save();
      rebaseUpgradeRetirementBaseline(home, {
        homeChangedSinceSpawn: receipt.homeChangedSinceSpawn !== false,
      });
      receipt.steps.baseline = true;
      save();
    }
    recordRendered(home);
    const complete = {
      ...receipt,
      status: "complete",
      step: "cleanup",
      steps: { ...receipt.steps, cleaned: false },
      completedAt: new Date().toISOString(),
    };
    delete complete.hookTargets;
    delete complete.resolution;
    delete complete.priorMeta;
    delete complete.nextMeta;
    // Publishing this receipt is the commit. Only committed moves emit success.
    // Garbage collection cannot undo a fully composed home; a same-key retry
    // after this point finishes event publication and staging cleanup only.
    dieAt("upgrade:before-complete");
    writeJson(path, complete);
    dieAt("upgrade:complete-written");
    receipt = complete;
    // A provider home: the move is complete, and nothing can put the earlier receipt back any
    // more. Only now does a store go: the one before the previous (after an undo, the newer one).
    if (kernel) pruneModulesStores(home);
    // What the agent is told when it goes on with its conversation (feature live-rules).
    writeNotice(home, { stopped: true });
    recordUpgraded(home, p ? oldMembers(p.plan) : null);
    return finishCleanup(home, path, receipt);
  } catch (error) {
    if (error?.[SETTLED]) throw error;
    if (receipt?.status === "complete") throw error;
    if (
      receipt?.status === "partial" &&
      (forwardOnly || receipt.steps?.hooks?.length)
    ) {
      // (A provider home: the store this move made goes unless the receipt names it; the move is
      // not resumed, and the kernel runs the pair the receipt names.)
      if (kernel?.made) removeUnnamedStore(home, kernel.made);
      try {
        writeJson(path, receipt);
      } catch {
        /* the pre-hook fence remains authoritative */
      }
      throw partial(receipt, error);
    }
    const rolledBack = !!(tx && existsSync(tx.staging));
    if (rolledBack) rollBackMove(home, path, receipt, tx, receiptBytes);
    else if (receipt?.receipt) {
      rmSync(join(home, ".oats/previous", receipt.receipt), {
        recursive: true,
        force: true,
      });
      rmSync(path, { force: true });
      const previous = join(home, ".oats/previous");
      if (existsSync(previous) && readdirSync(previous).length === 0)
        rmSync(previous, { recursive: true });
    }
    // A provider home: the store this move made goes, unless the receipt names it (a move whose
    // receipt was written and that could not be rolled back). No other store is touched: the
    // earlier pair, and the one before it, are as the receipt names them.
    if (kernel?.made) removeUnnamedStore(home, kernel.made);
    appendEvent(
      home,
      {
        kind: "upgrade-refused",
        data: {
          step: receipt?.step || "plan",
          reason: String(error.message).slice(0, 2048),
        },
      },
      { workspaceOnly: true },
    );
    // The original failure stays the answer; it says that the move was rolled back whole.
    if (rolledBack) error.details = { ...(error.details ?? {}), rolledBack: true };
    throw error;
  } finally {
    if (p) p.clean();
    releaseUpgradeMutex(home, mutexIdentity);
    releaseHomeClaim(holding);
  }
}
