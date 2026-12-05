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
    if (inside(real, realpathSync(input))) throw refuse('output_inside_input', `${out} is inside the input ${input}`);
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

/** Copy one regular file exclusively, keeping only the owner execute bit's meaning. */
function copyFile(from, to, label) {
  let source;
  try {
    source = openSync(from, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if (error.code === 'ELOOP') throw refuse('link', `${label} is a symbolic link`);
    throw error;
  }
  try {
    const stat = fstatSync(source);
    if (!stat.isFile()) throw refuse('special', `${label} is not a regular file`);
    const content = readExactly(source, stat.size, label);
    const mode = (stat.mode & 0o100) ? 0o755 : 0o644;
    let target;
    try {
      target = openSync(to, 'wx', mode);
    } catch (error) {
      if (error.code === 'EEXIST') throw refuse('collision', `${label} collides with an entry already staged`);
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
  } finally {
    closeSync(source);
  }
}

/** Copy a locked package directory; its own nested node_modules are staged as their own lock entries. */
function copyPackage(from, out, relative) {
  let bytes = 0;
  let count = 0;
  const walk = sub => {
    const directory = sub ? join(from, sub) : from;
    for (const name of readdirSync(directory)) {
      const child = sub ? `${sub}/${name}` : name;
      if (!sub && name === 'node_modules') continue;
      const stat = lstatSync(join(from, child));
      const label = `${relative}/${child}`;
      if (stat.isSymbolicLink()) throw refuse('link', `${label} is a symbolic link`);
      if (stat.isDirectory()) {
        walk(child);
      } else if (stat.isFile()) {
        ensureDirectory(out, label);
        bytes += copyFile(join(from, child), join(out, label), label);
        count += 1;
      } else {
        throw refuse('special', `${label} is neither a regular file nor a directory`);
      }
    }
  };
  walk('');
  return { bytes, count };
}

function runtimeClosure(source, nodeModules) {
  const manifest = JSON.parse(readFileSync(join(source, 'package.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(source, 'package-lock.json'), 'utf8'));
  if (lock.lockfileVersion !== 3 || lock.name !== manifest.name || lock.version !== manifest.version ||
      lock.packages?.['']?.version !== manifest.version) {
    throw refuse('lock_mismatch', `package-lock.json is not lockfile version 3 of ${manifest.name}@${manifest.version}`);
  }
  const closure = [];
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (!key.startsWith('node_modules/') || entry.dev === true) continue;
    if (entry.link) throw refuse('link', `${key} is a linked package`);
    if (entry.hasInstallScript) throw refuse('install_script', `${key} needs an install script`);
    if (typeof entry.version !== 'string' || typeof entry.resolved !== 'string' ||
        typeof entry.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity)) {
      throw refuse('lock_mismatch', `${key} has no exact locked version, resolved source and sha512 integrity`);
    }
    const directory = join(nodeModules, key.slice('node_modules/'.length));
    let installed;
    try {
      installed = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')).version;
    } catch (error) {
      throw refuse('lock_mismatch', `${key} is not resolved in ${nodeModules} (${error.code ?? error.message})`);
    }
    if (installed !== entry.version) {
      throw refuse('lock_mismatch', `${key} is ${installed}, the lock names ${entry.version}`);
    }
    closure.push({ path: key, version: entry.version, resolved: entry.resolved, integrity: entry.integrity, directory });
  }
  return { runtimeVersion: manifest.version, closure };
}

/**
 * Stage one target's bundle at `out`, which must not exist and must not be
 * inside an input: the pack file list from `source`, the locked runtime
 * closure from `nodeModules`, and `launcher` at the bundle root under
 * `launcherName`, which the caller supplies because the launcher's form is
 * decided by the reviewed launch contract, not here. Returns that target's
 * receipt. A refusal leaves no output behind.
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
  const real = outputPath(out, [source, nodeModules]);
  const { runtimeVersion, closure } = runtimeClosure(source, nodeModules);
  try {
    mkdirSync(real);
  } catch (error) {
    if (error.code === 'EEXIST') throw refuse('output_exists', `${out} already exists`);
    throw error;
  }
  try {
    chmodSync(real, 0o755);
    let bytes = 0;
    let count = 0;
    for (const path of paths) {
      ensureDirectory(real, path);
      bytes += copyFile(join(source, path), join(real, path), path);
      count += 1;
    }
    for (const entry of closure) {
      const copied = copyPackage(entry.directory, real, entry.path);
      bytes += copied.bytes;
      count += copied.count;
    }
    bytes += copyFile(launcher, join(real, launcherName), launcherName);
    chmodSync(join(real, launcherName), 0o755);
    count += 1;
    return {
      target,
      runtime_version: runtimeVersion,
      launcher: launcherName,
      runtime_closure: closure.map(({ path, version, resolved, integrity }) => ({ path, version, resolved, integrity })),
      bundle_sha256: bundleDigest(real),
      file_count: count,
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
