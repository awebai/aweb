#!/usr/bin/env node
// The framework bundle's release-side packager: stages the link-free runnable
// closure and computes framework.bundle_sha256 by the one form both the
// packager and the native verifier use (docs/design/aweb-cli.md section 2.8.1,
// "The bundle digest"; docs/vectors/framework-bundle-digest-v1.json).
import { createHash } from 'node:crypto';
import {
  chmodSync, closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync,
  readFileSync, readSync, readdirSync, realpathSync, rmSync, writeSync,
} from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const UNSAFE_MODE_BITS = 0o4000 | 0o2000 | 0o020 | 0o002;
const SLASH = Buffer.from('/');
const NUL = Buffer.from([0]);
const utf8 = new TextDecoder('utf-8', { fatal: true });

function refuse(reason, message) {
  const error = new Error(`framework bundle refused (${reason}): ${message}`);
  error.code = 'framework_bundle_refused';
  error.reason = reason;
  return error;
}

function show(path) {
  return Buffer.isBuffer(path) ? path.toString('utf8') : String(path);
}

/** A clean relative path: valid UTF-8, no NUL, no empty, `.` or `..` segment. */
function checkPath(path) {
  const bytes = Buffer.isBuffer(path) ? path : Buffer.from(String(path), 'utf8');
  let text;
  try {
    text = utf8.decode(bytes);
  } catch {
    throw refuse('path', `${show(path)} is not valid UTF-8`);
  }
  if (text.includes('\0')) throw refuse('path', `${JSON.stringify(text)} contains NUL`);
  for (const segment of text.split('/')) {
    if (segment === '' || segment === '.' || segment === '..') {
      throw refuse('path', `${JSON.stringify(text)} is not a clean relative path`);
    }
  }
  return bytes;
}

function checkMode(path, mode) {
  if (mode & UNSAFE_MODE_BITS) {
    throw refuse('unsafe_mode', `${show(path) || '.'} has mode ${(mode & 0o7777).toString(8)} (setuid, setgid, group or other write)`);
  }
}

function absolute(rootBytes, relative) {
  return relative.length ? Buffer.concat([rootBytes, SLASH, relative]) : rootBytes;
}

/**
 * The walk before any read: every entry by lstat, refusing links, special
 * entries, `.git`, empty directories and unsafe modes. Returns the files in
 * full-path byte order, each with the identity its read must match.
 */
export function preflight(root) {
  const rootBytes = Buffer.from(resolve(root), 'utf8');
  const top = lstatSync(rootBytes, { bigint: true });
  if (top.isSymbolicLink()) throw refuse('link', `the bundle root ${root} is a link`);
  if (!top.isDirectory()) throw refuse('special', `the bundle root ${root} is not a directory`);
  checkMode('', Number(top.mode));
  const files = [];
  const walk = relative => {
    const names = readdirSync(absolute(rootBytes, relative), { encoding: 'buffer' });
    if (names.length === 0) throw refuse('empty_directory', `${show(relative) || 'the bundle root'} is empty`);
    for (const name of names) {
      const path = relative.length ? Buffer.concat([relative, SLASH, name]) : name;
      checkPath(path);
      if (name.equals(Buffer.from('.git'))) throw refuse('git', `${show(path)} is a .git entry`);
      const stat = lstatSync(absolute(rootBytes, path), { bigint: true });
      if (stat.isSymbolicLink()) throw refuse('link', `${show(path)} is a symbolic link`);
      if (stat.isDirectory()) {
        checkMode(path, Number(stat.mode));
        walk(path);
      } else if (stat.isFile()) {
        checkMode(path, Number(stat.mode));
        files.push({ path, dev: stat.dev, ino: stat.ino, size: stat.size, mode: stat.mode });
      } else {
        throw refuse('special', `${show(path)} is neither a regular file nor a directory`);
      }
    }
  };
  walk(Buffer.alloc(0));
  return files.sort((a, b) => Buffer.compare(a.path, b.path));
}

function readExactly(fd, size, path) {
  const content = Buffer.alloc(size);
  let offset = 0;
  while (offset < size) {
    const read = readSync(fd, content, offset, size - offset, offset);
    if (read === 0) throw refuse('changed', `${show(path)} ended before its preflight size`);
    offset += read;
  }
  return content;
}

/** Hash the preflight files; each opened without following a link and matched to its preflight identity. */
export function digestEntries(root, entries) {
  const rootBytes = Buffer.from(resolve(root), 'utf8');
  const hash = createHash('sha256');
  for (const entry of entries) {
    let fd;
    try {
      fd = openSync(absolute(rootBytes, entry.path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (error) {
      if (['ELOOP', 'ENOENT', 'EMLINK', 'ENXIO'].includes(error.code)) {
        throw refuse('changed', `${show(entry.path)} is no longer the preflight entry (${error.code})`);
      }
      throw error;
    }
    try {
      const stat = fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.dev !== entry.dev || stat.ino !== entry.ino ||
          stat.size !== entry.size || stat.mode !== entry.mode) {
        throw refuse('changed', `${show(entry.path)} changed or was replaced after preflight`);
      }
      const size = Number(entry.size);
      const content = readExactly(fd, size, entry.path);
      const mode = (Number(entry.mode) & 0o100) ? '755' : '644';
      hash.update('F'); hash.update(NUL);
      hash.update(entry.path); hash.update(NUL);
      hash.update(mode); hash.update(NUL);
      hash.update(String(size)); hash.update(NUL);
      hash.update(content); hash.update(NUL);
    } finally {
      closeSync(fd);
    }
  }
  return `sha256-${hash.digest('hex')}`;
}

export function bundleDigest(root) {
  return digestEntries(root, preflight(root));
}

/** The packager's archive path check: clean relative paths, no duplicate by exact bytes. */
export function checkArchiveEntries(paths) {
  const seen = new Set();
  for (const path of paths) {
    const key = checkPath(path).toString('hex');
    if (seen.has(key)) throw refuse('duplicate', `${show(path)} appears twice`);
    seen.add(key);
  }
}

function inside(path, root) {
  return path === root || path.startsWith(root + sep);
}

/** An input root as the caller names it: itself never a link, named through its real parent. */
function inputRoot(path, label, kind) {
  const given = resolve(path);
  let stat;
  try {
    stat = lstatSync(given);
  } catch (error) {
    throw refuse('missing', `${label} ${path} cannot be read (${error.code})`);
  }
  if (stat.isSymbolicLink()) throw refuse('link', `${label} ${path} is a symbolic link`);
  if (kind === 'directory' ? !stat.isDirectory() : !stat.isFile()) {
    throw refuse('special', `${label} ${path} is not a ${kind === 'directory' ? 'directory' : 'regular file'}`);
  }
  return join(realpathSync(dirname(given)), basename(given));
}

/** Each component of `relative` below `root` by lstat, refusing a link anywhere on the way. */
function entryUnder(root, relative, label) {
  checkPath(relative);
  const segments = relative.split('/');
  let path = root;
  let stat;
  segments.forEach((segment, index) => {
    path = join(path, segment);
    const shown = segments.slice(0, index + 1).join('/');
    try {
      stat = lstatSync(path, { bigint: true });
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR') throw refuse('missing', `${label}: ${shown} is missing`);
      throw error;
    }
    if (stat.isSymbolicLink()) throw refuse('link', `${label}: ${shown} is a symbolic link`);
    if (index < segments.length - 1 && !stat.isDirectory()) throw refuse('special', `${label}: ${shown} is not a directory`);
  });
  return { path, stat };
}

/** A regular file below `root`, planned with the identity its read must match. */
function fileUnder(root, relative, label) {
  const entry = entryUnder(root, relative, label);
  if (!entry.stat.isFile()) throw refuse('special', `${label} is not a regular file`);
  return { label, ...entry };
}

/** Read a planned file, opened without following a link and matched to its planned identity. */
function readPlanned(file) {
  let fd;
  try {
    fd = openSync(file.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if (['ELOOP', 'ENOENT', 'ENOTDIR', 'EMLINK', 'ENXIO'].includes(error.code)) {
      throw refuse('changed', `${file.label} is no longer the planned entry (${error.code})`);
    }
    throw error;
  }
  try {
    const stat = fstatSync(fd, { bigint: true });
    if (!stat.isFile() || stat.dev !== file.stat.dev || stat.ino !== file.stat.ino ||
        stat.size !== file.stat.size || stat.mode !== file.stat.mode) {
      throw refuse('changed', `${file.label} changed or was replaced after planning`);
    }
    return readExactly(fd, Number(file.stat.size), file.label);
  } finally {
    closeSync(fd);
  }
}

function readJson(root, relative, label) {
  const content = readPlanned(fileUnder(root, relative, label));
  try {
    return JSON.parse(utf8.decode(content));
  } catch (error) {
    throw refuse('lock_mismatch', `${label} is not valid UTF-8 JSON (${error.message})`);
  }
}

function outputPath(out, inputs) {
  const target = resolve(out);
  let parent;
  try {
    parent = realpathSync(dirname(target));
  } catch (error) {
    throw refuse('output_parent', `the parent of ${out} cannot be resolved (${error.code})`);
  }
  const real = join(parent, basename(target));
  for (const input of inputs) {
    if (inside(real, input)) throw refuse('output_inside_input', `${out} is inside the input ${input}`);
  }
  try {
    lstatSync(real);
    throw refuse('output_exists', `${out} already exists`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return real;
}

function ensureDirectory(root, relative) {
  let current = root;
  for (const segment of relative.split('/').slice(0, -1)) {
    current = join(current, segment);
    try {
      mkdirSync(current);
      chmodSync(current, 0o755);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (!lstatSync(current).isDirectory()) throw refuse('collision', `${current} exists and is not a directory`);
    }
  }
}

/** Write one planned file exclusively, keeping only the owner execute bit's meaning. */
function writePlanned(out, file) {
  const content = readPlanned(file);
  const mode = file.mode ?? ((Number(file.stat.mode) & 0o100) ? 0o755 : 0o644);
  ensureDirectory(out, file.to);
  let target;
  try {
    target = openSync(join(out, file.to), 'wx', mode);
  } catch (error) {
    if (error.code === 'EEXIST') throw refuse('collision', `${file.to} collides with an entry already staged`);
    throw error;
  }
  try {
    fchmodSync(target, mode);
    let offset = 0;
    while (offset < content.length) offset += writeSync(target, content, offset);
  } finally {
    closeSync(target);
  }
  return content.length;
}

// The dependency fields npm records for a package, both in its manifest and in its lock entry.
const DEPENDENCY_FIELDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];
const PACKAGE_NAME = /^(@[^/.][^/]*\/)?[^/.][^/]*$/;
const CLOSURE_VERIFIED = [
  'lock_v3', 'manifest_dependencies_equal_lock_root', 'lock_graph_complete', 'installed_manifests_equal_lock',
];
// The lock's integrity is the registry tarball's SRI, checked by the npm
// install that produced the supplied tree, not by this stage.
const CLOSURE_NOT_VERIFIED = ['installed_bytes_against_lock_integrity'];

function dependencyFields(object) {
  return JSON.stringify(DEPENDENCY_FIELDS.map(field => {
    const value = object?.[field] ?? {};
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return [field, value];
    return [field, Object.keys(value).sort().map(name => [name, value[name]])];
  }));
}

/** The package name a canonical lock entry path installs; anything else is refused. */
function lockEntryName(key) {
  checkPath(key);
  if (!key.startsWith('node_modules/')) throw refuse('lock_graph', `${key} is not an installed package entry`);
  const names = key.slice('node_modules/'.length).split('/node_modules/');
  for (const name of names) {
    if (!PACKAGE_NAME.test(name) || name === 'node_modules') {
      throw refuse('lock_graph', `${key} is not a canonical installed package path`);
    }
  }
  return names[names.length - 1];
}

function parentEntry(key) {
  const index = key.lastIndexOf('/node_modules/');
  return index === -1 ? '' : key.slice(0, index);
}

/** Node's resolution within the lock: the nearest `node_modules/<name>` at or above `from`. */
function resolveInLock(packages, from, name) {
  for (let base = from; ; base = parentEntry(base)) {
    const candidate = base ? `${base}/node_modules/${name}` : `node_modules/${name}`;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (!base) return null;
  }
}

/**
 * The applicable (non-dev) lock graph, checked whole before any output
 * exists: canonical entry paths, the manifest's dependency fields equal to the
 * lock root's, every runtime dependency resolving to a runtime entry, every
 * runtime entry reached, and each one present in the supplied install with
 * the name, version and dependency fields its lock entry records. Returns the
 * closure and the planned files of each package.
 */
function lockClosure(manifest, lock, nodeModules) {
  const packages = lock?.packages;
  if (lock?.lockfileVersion !== 3 || lock.name !== manifest.name || lock.version !== manifest.version ||
      typeof packages !== 'object' || packages?.['']?.version !== manifest.version) {
    throw refuse('lock_mismatch', `package-lock.json is not lockfile version 3 of ${manifest.name}@${manifest.version}`);
  }
  if (dependencyFields(manifest) !== dependencyFields(packages[''])) {
    throw refuse('lock_mismatch', 'the dependency fields of package.json and of the lock root differ');
  }
  const names = new Map();
  for (const key of Object.keys(packages)) if (key !== '') names.set(key, lockEntryName(key));
  const reached = new Set();
  const queue = [''];
  while (queue.length) {
    const key = queue.shift();
    const entry = packages[key];
    for (const field of DEPENDENCY_FIELDS) {
      for (const name of Object.keys(entry[field] ?? {})) {
        const resolved = resolveInLock(packages, key, name);
        const from = key || 'the package root';
        if (!resolved) {
          if (field === 'peerDependencies' && entry.peerDependenciesMeta?.[name]?.optional === true) continue;
          throw refuse('lock_graph', `${from} depends on ${name}, which the lock does not resolve`);
        }
        if (packages[resolved].dev === true) {
          throw refuse('lock_graph', `${from} depends on ${name}, which the lock resolves only as a dev entry`);
        }
        if (!reached.has(resolved)) {
          reached.add(resolved);
          queue.push(resolved);
        }
      }
    }
  }
  const closure = [];
  const files = [];
  for (const [key, name] of names) {
    const entry = packages[key];
    if (entry.dev === true) continue;
    if (!reached.has(key)) throw refuse('lock_graph', `${key} is not reached from the runtime dependencies`);
    if (entry.link) throw refuse('link', `${key} is a linked package`);
    if (entry.name !== undefined && entry.name !== name) throw refuse('lock_graph', `${key} is an alias of ${entry.name}`);
    if (entry.hasInstallScript) throw refuse('install_script', `${key} needs an install script`);
    if (typeof entry.version !== 'string' || typeof entry.resolved !== 'string' ||
        typeof entry.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity)) {
      throw refuse('lock_mismatch', `${key} has no exact locked version, resolved source and sha512 integrity`);
    }
    const directory = key.slice('node_modules/'.length);
    if (!entryUnder(nodeModules, directory, key).stat.isDirectory()) throw refuse('special', `${key} is not a directory`);
    const installed = readJson(nodeModules, `${directory}/package.json`, `${key}/package.json`);
    if (installed.name !== name || installed.version !== entry.version ||
        dependencyFields(installed) !== dependencyFields(entry)) {
      throw refuse('lock_mismatch', `${key} is installed as ${installed.name}@${installed.version}, ` +
        `not as the lock's ${name}@${entry.version} with the same dependency fields`);
    }
    files.push(...packageFiles(nodeModules, directory, key));
    closure.push({ path: key, name, version: entry.version, resolved: entry.resolved, lock_integrity: entry.integrity });
  }
  return { closure, files };
}

/** A locked package's files; its own nested node_modules are staged as their own lock entries. */
function packageFiles(nodeModules, directory, key) {
  const files = [];
  const walk = relative => {
    for (const name of readdirSync(join(nodeModules, relative))) {
      if (relative === directory && name === 'node_modules') continue;
      const child = `${relative}/${name}`;
      const to = `${key}/${child.slice(directory.length + 1)}`;
      checkPath(child);
      const stat = lstatSync(join(nodeModules, child), { bigint: true });
      if (stat.isSymbolicLink()) throw refuse('link', `${to} is a symbolic link`);
      if (stat.isDirectory()) walk(child);
      else if (stat.isFile()) files.push({ label: to, path: join(nodeModules, child), stat, to });
      else throw refuse('special', `${to} is neither a regular file nor a directory`);
    }
  };
  walk(directory);
  return files;
}

/**
 * Stage one target's bundle at `out`, which must not exist and must not be
 * inside an input: the pack file list from `source`, the locked runtime
 * closure from `nodeModules`, and `launcher` at the bundle root under
 * `launcherName`, which the caller supplies because the launcher's form is
 * decided by the reviewed launch contract, not here. Every input is read only
 * below its own root, never through a link, and the whole plan is checked
 * before the output is created. Returns that target's receipt. A refusal
 * leaves no output behind.
 */
export function stageClosure({ source, nodeModules, launcher, launcherName, files, target }, out) {
  if (typeof target !== 'string' || target === '') throw refuse('target', 'a target is required for the receipt');
  if (typeof launcherName !== 'string' || launcherName === '' || launcherName.includes('/') ||
      launcherName === '.' || launcherName === '..' || launcherName === 'node_modules') {
    throw refuse('launcher', `the launcher name ${JSON.stringify(launcherName)} must be one bundle-root file name`);
  }
  checkPath(launcherName);
  const paths = files.map(file => file.path);
  checkArchiveEntries(paths);
  for (const path of paths) {
    if (path === launcherName || path === 'node_modules' || path.startsWith('node_modules/')) {
      throw refuse('duplicate', `${path} is staged from the launcher or the locked closure, not the pack file list`);
    }
  }
  const sourceRoot = inputRoot(source, 'the source', 'directory');
  const modulesRoot = inputRoot(nodeModules, 'the installed dependency tree', 'directory');
  const launcherFile = inputRoot(launcher, 'the launcher', 'file');
  const real = outputPath(out, [sourceRoot, modulesRoot]);
  const manifest = readJson(sourceRoot, 'package.json', 'package.json');
  const lock = readJson(sourceRoot, 'package-lock.json', 'package-lock.json');
  const { closure, files: closureFiles } = lockClosure(manifest, lock, modulesRoot);
  const plan = [
    ...paths.map(path => ({ ...fileUnder(sourceRoot, path, path), to: path })),
    ...closureFiles,
    { ...fileUnder(dirname(launcherFile), basename(launcherFile), launcherName), to: launcherName, mode: 0o755 },
  ];
  checkArchiveEntries(plan.map(file => file.to));
  try {
    mkdirSync(real);
  } catch (error) {
    if (error.code === 'EEXIST') throw refuse('output_exists', `${out} already exists`);
    throw error;
  }
  try {
    chmodSync(real, 0o755);
    let bytes = 0;
    for (const file of plan) bytes += writePlanned(real, file);
    return {
      target,
      runtime_version: manifest.version,
      launcher: launcherName,
      runtime_closure: closure,
      closure_verified: CLOSURE_VERIFIED,
      closure_not_verified: CLOSURE_NOT_VERIFIED,
      bundle_sha256: bundleDigest(real),
      file_count: plan.length,
      byte_count: bytes,
    };
  } catch (error) {
    rmSync(real, { recursive: true, force: true });
    throw error;
  }
}

function packFiles(packJson) {
  const packed = JSON.parse(readFileSync(packJson, 'utf8'));
  if (!Array.isArray(packed) || packed.length !== 1 || !Array.isArray(packed[0].files)) {
    throw new Error(`${packJson} must be the output of npm pack --dry-run --json for one package`);
  }
  return packed[0].files.map(file => ({ path: file.path }));
}

function main(argv) {
  const [command, ...rest] = argv;
  if (command === 'digest' && rest.length === 1) {
    console.log(bundleDigest(rest[0]));
    return;
  }
  if (command === 'stage') {
    const options = {};
    for (let i = 0; i < rest.length; i += 2) {
      const name = rest[i];
      const value = rest[i + 1];
      if (!['--source', '--node-modules', '--launcher', '--launcher-name', '--pack-json', '--target', '--out'].includes(name) ||
          value === undefined || name.slice(2) in options) {
        throw new Error(`unexpected argument ${name}`);
      }
      options[name.slice(2)] = value;
    }
    const missing = ['source', 'node-modules', 'launcher', 'launcher-name', 'pack-json', 'target', 'out'].filter(name => !(name in options));
    if (missing.length) throw new Error(`missing --${missing.join(', --')}`);
    const receipt = stageClosure({
      source: options.source,
      nodeModules: options['node-modules'],
      launcher: options.launcher,
      launcherName: options['launcher-name'],
      files: packFiles(options['pack-json']),
      target: options.target,
    }, options.out);
    console.log(JSON.stringify(receipt, null, 2));
    return;
  }
  throw new Error('usage: framework-bundle.mjs digest DIR | stage --source DIR --node-modules DIR --launcher FILE --launcher-name NAME --pack-json FILE --target OS/ARCH --out DIR');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exit(error.code === 'framework_bundle_refused' ? 1 : 2);
  }
}
