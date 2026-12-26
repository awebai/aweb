// Where each harness keeps its session transcripts, and how a transcript's
// file name says its session.

import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { homedir } from "node:os";
import { nativeDirectory } from "./session-roots.mjs";
import { guardCapturedPath } from "./native-history.mjs";

// One directory's entries, by name (localeCompare).
function directoryEntries(path, optional = false) {
  let entries;
  try { entries = readdirSync(path, { withFileTypes: true }); }
  catch (err) { if (optional && err.code === "ENOENT") return []; throw err; }
  return entries.sort((a, b) => a.name.localeCompare(b.name));
}
function* iterateJsonlFiles(root, maxDepth, { strict = false } = {}, allowCaptured = false) {
  const capturedPi = typeof root === "object" && root !== null ? root.capturedPi : undefined;
  if (typeof root !== "string") {
    if (!allowCaptured || !capturedPi || Object.keys(root).some(k => !["path", "capturedPi"].includes(k))) throw new Error("unsupported protected session inventory");
    root = root.path;
  }
  function* walk(dir, depth) {
    guardCapturedPath(dir, capturedPi);
    for (const entry of directoryEntries(dir, !strict && depth === 0)) {
      const path = join(dir, entry.name);
      guardCapturedPath(path, capturedPi);
      if (entry.name.endsWith(".jsonl") && !entry.isDirectory()) yield capturedPi ? { path, capturedPi } : path;
      else if (entry.isDirectory() || (entry.isSymbolicLink() && statSync(path).isDirectory())) {
        if (depth < maxDepth) yield* walk(path, depth + 1);
      }
    }
  }
  yield* walk(root, 0);
  guardCapturedPath(root, capturedPi);
}
function listJsonlFiles(root, depth, options, allowCaptured) {
  return [...iterateJsonlFiles(root, depth, options, allowCaptured)];
}

// Only absence makes a default root optional. existsSync also hides access
// failures, which would turn an unperformed scan into a false empty result.
function directoryExists(path) {
  try {
    if (!statSync(path).isDirectory()) throw new Error(`session root is not a directory: ${path}`);
    return true;
  } catch (err) {
    if (err.code === "ENOENT") {
      // ENOENT through a dangling directory link is not an absent runtime.
      for (let part = path; ; part = dirname(part)) {
        try {
          if (lstatSync(part).isSymbolicLink()) throw new Error(`unresolvable session root: ${path}`);
          break;
        } catch (e) { if (e.code !== "ENOENT") throw e; }
        if (dirname(part) === part) break;
      }
      return false;
    }
    throw err;
  }
}

// ------------------------------------------------------------ claude code

function configuredRoot(value, suffix, options) {
  const root = join(nativeDirectory(value, options), suffix);
  // Explicitly relocated storage is not an optional absent default. A
  // missing/unreadable root means we cannot certify its evidence inventory.
  if (!directoryExists(root)) throw new Error(`configured session root does not exist: ${root}`);
  return [root];
}

function ccRoots(home = homedir(), env = process.env, options = {}) {
  if (env.CLAUDE_CONFIG_DIR) return configuredRoot(env.CLAUDE_CONFIG_DIR, "projects", { home, ...options });
  const roots = [];
  for (const entry of readdirSync(home, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.name.startsWith(".claude")) continue;
    // ~/.claude.json and its backups are normal config FILES, not roots.
    if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
    if (entry.isSymbolicLink() && !statSync(join(home, entry.name)).isDirectory()) continue;
    const projects = join(home, entry.name, "projects");
    if (directoryExists(projects)) roots.push(projects);
  }
  return roots;
}

// Native Claude child transcripts live at
// projects/<project>/<sessionId>/subagents/agent-*.jsonl, not beside the
// parent's file. Enumerate only this layout, never arbitrary project files.
function* iterateCcFiles(root, { strict = false } = {}) {
  const entries = (dir, optional = false) => {
    guardCapturedPath(dir);
    return directoryEntries(dir, optional);
  };
  const directory = (entry, path) => entry.isDirectory() || (entry.isSymbolicLink() && !entry.name.endsWith(".jsonl") && statSync(path).isDirectory());
  for (const project of entries(root, !strict)) {
    const projectPath = join(root, project.name);
    if (!directory(project, projectPath)) {
      if (project.name.endsWith(".jsonl")) yield projectPath;
      continue;
    }
    for (const entry of entries(projectPath)) {
      const path = join(projectPath, entry.name);
      if (!directory(entry, path)) {
        if (entry.name.endsWith(".jsonl")) yield path;
        continue;
      }
      // Listing the session directory (rather than treating ENOENT at an
      // assumed subagents path as optional) preserves disappearance errors.
      for (const childDir of entries(path)) {
        if (childDir.name !== "subagents") continue;
        const children = join(path, childDir.name);
        if (!directory(childDir, children)) throw new Error(`session subagents root is not a directory: ${children}`);
        for (const child of entries(children)) {
          if (child.name.endsWith(".jsonl")) yield join(children, child.name);
        }
      }
    }
  }
 }
function listCcFiles(root, options) { return [...iterateCcFiles(root, options)]; }

function ccParentId(path) {
  return basename(dirname(path)) === "subagents" ? basename(dirname(dirname(path))) : null;
}
function ccSessionId(path) {
  const parent = ccParentId(path), id = basename(path, ".jsonl");
  return parent ? `${parent}.${id}` : id;
}

// --------------------------------------------------------------------- pi

function piRoots(home = homedir(), env = process.env, options = {}) {
  if (env.PI_CODING_AGENT_SESSION_DIR) return configuredRoot(env.PI_CODING_AGENT_SESSION_DIR, "", { home, ...options, tilde: true });
  if (env.PI_CODING_AGENT_DIR) return configuredRoot(env.PI_CODING_AGENT_DIR, "sessions", { home, ...options, tilde: true });
  const root = join(home, ".pi", "agent", "sessions");
  return directoryExists(root) ? [root] : [];
}

// pi filenames: <iso-ts>_<uuid>.jsonl — the uuid is the session id.
function piSessionId(path) {
  const stem = basename(path, ".jsonl");
  const i = stem.lastIndexOf("_");
  return i >= 0 ? stem.slice(i + 1) : stem;
}

// ------------------------------------------------------------------ codex

function codexRoots(home = homedir(), env = process.env, options = {}) {
  if (env.CODEX_HOME) return configuredRoot(env.CODEX_HOME, "sessions", { home, ...options });
  const root = join(home, ".codex", "sessions");
  return directoryExists(root) ? [root] : [];
}

// codex filenames: rollout-<ts>-<uuid>.jsonl — trailing uuid is the id.
function codexSessionId(path) {
  const stem = basename(path, ".jsonl");
  const tail = stem.slice(-36);
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(tail)
    ? tail
    : stem;
}

// --------------------------------------------------------------- registry

export const SESSION_FORMATS = {
  cc: {
    source: "cc",
    defaultRoots: ccRoots,
    listFiles: (roots, options) => roots.flatMap((r) => listCcFiles(r, options)),
    sessionId: ccSessionId,
  },
  pi: {
    source: "pi",
    defaultRoots: piRoots,
    listFiles: (roots, options) => roots.flatMap((r) => listJsonlFiles(r, 1, options, true)),
    sessionId: piSessionId,
  },
  codex: {
    source: "codex",
    defaultRoots: codexRoots,
    listFiles: (roots, options) => roots.flatMap((r) => listJsonlFiles(r, 3, options)),
    sessionId: codexSessionId,
  },
};
