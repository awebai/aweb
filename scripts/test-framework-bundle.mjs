import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync, chownSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync,
  renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  bundleDigest, checkArchiveEntries, digestEntries, preflight, stageClosure,
} from './framework-bundle.mjs';

const vector = JSON.parse(readFileSync(
  fileURLToPath(new URL('../docs/vectors/framework-bundle-digest-v1.json', import.meta.url)), 'utf8'));

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'aweb-framework-bundle-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function writeEntry(root, { path, content_utf8: content, executable }) {
  const file = join(root, path);
  mkdirSync(dirname(file), { recursive: true, mode: 0o755 });
  writeFileSync(file, content, { flag: 'wx' });
  chmodSync(file, executable ? 0o755 : 0o644);
}

function bundleFrom(t, entries, { remove = [] } = {}) {
  const root = join(scratch(t), 'framework');
  mkdirSync(root, { mode: 0o755 });
  const removed = new Set(remove);
  const byPath = new Map();
  for (const entry of entries) if (!removed.has(entry.path)) byPath.set(entry.path, entry);
  for (const entry of byPath.values()) writeEntry(root, entry);
  return root;
}

function controlEntries(control) {
  const set = new Map(control.set.map(entry => [entry.path, entry]));
  return [...vector.tree.filter(entry => !set.has(entry.path)), ...control.set];
}

function refusal(reason) {
  return error => {
    assert.equal(error.code, 'framework_bundle_refused');
    assert.equal(error.reason, reason, error.message);
    return true;
  };
}

// A filesystem that holds both names of a pair gives the vector's digest; one
// that folds them refuses the second exclusive create, never merging it.
function holdsBoth(t, first, second) {
  const root = scratch(t);
  writeFileSync(join(root, first), '');
  try {
    writeFileSync(join(root, second), '', { flag: 'wx' });
    return true;
  } catch (error) {
    if (error.code === 'EEXIST') return false;
    throw error;
  }
}

test('the vector tree digests to the expected value, in full-path byte order', t => {
  const root = bundleFrom(t, vector.tree);
  assert.equal(bundleDigest(root), vector.expected);
  assert.notEqual(bundleDigest(root), vector.order_witness.utf16_default_sort_digest);
  assert.deepEqual(preflight(root).map(entry => entry.path.toString('utf8')), vector.order_witness.byte_order);
});

for (const control of vector.controls.filter(control => typeof control.expected === 'string' && control.expected.startsWith('sha256-'))) {
  test(`digest control: ${control.name}`, t => {
    const root = bundleFrom(t, controlEntries(control), { remove: control.remove });
    assert.equal(bundleDigest(root), control.expected);
  });
}

test('a link inside the tree is refused', t => {
  const control = vector.controls.find(control => control.name === 'link inside the tree');
  const root = bundleFrom(t, vector.tree);
  symlinkSync(control.link.target, join(root, control.link.path));
  assert.throws(() => bundleDigest(root), refusal('link'));
});

test('a link leaving the tree is refused', t => {
  const control = vector.controls.find(control => control.name === 'link leaving the tree');
  const root = bundleFrom(t, vector.tree);
  symlinkSync(control.link.target, join(root, control.link.path));
  assert.throws(() => bundleDigest(root), refusal('link'));
});

test('a bundle root that is a link is refused', t => {
  const root = bundleFrom(t, vector.tree);
  const link = join(dirname(root), 'linked');
  symlinkSync(root, link);
  assert.throws(() => bundleDigest(link), refusal('link'));
});

test('.git below the root is refused, as a directory and as a file', t => {
  const control = vector.controls.find(control => control.name === '.git below the root');
  const root = bundleFrom(t, vector.tree);
  mkdirSync(join(root, control.directory), { mode: 0o755 });
  writeFileSync(join(root, control.directory, 'HEAD'), 'ref\n');
  chmodSync(join(root, control.directory, 'HEAD'), 0o644);
  assert.throws(() => bundleDigest(root), refusal('git'));

  const other = bundleFrom(t, vector.tree);
  writeEntry(other, { path: 'bin/.git', content_utf8: 'gitdir: x\n', executable: false });
  assert.throws(() => bundleDigest(other), refusal('git'));
});

test('an empty directory is refused', t => {
  const control = vector.controls.find(control => control.name === 'empty directory');
  const root = bundleFrom(t, vector.tree);
  mkdirSync(join(root, control.directory), { mode: 0o755 });
  assert.throws(() => bundleDigest(root), refusal('empty_directory'));
});

test('an empty bundle is refused', t => {
  const root = join(scratch(t), 'framework');
  mkdirSync(root, { mode: 0o755 });
  assert.throws(() => bundleDigest(root), refusal('empty_directory'));
});

test('a named pipe is refused', t => {
  const control = vector.controls.find(control => control.name === 'named pipe');
  const root = bundleFrom(t, vector.tree);
  execFileSync('mkfifo', [join(root, control.fifo)]);
  chmodSync(join(root, control.fifo), 0o644);
  assert.throws(() => bundleDigest(root), refusal('special'));
});

// The replacement is written beside the entry and renamed over it, so the
// replaced path names a new file while the old one still exists. Removing the
// entry first would let the filesystem hand the freed inode to the new file
// (Linux does), which the contract's identity (device, inode, size, mode)
// cannot tell from the preflight entry.
test('an entry replaced after preflight is refused, not hashed', t => {
  const control = vector.controls.find(control => control.name === 'entry replaced after preflight');
  const root = bundleFrom(t, vector.tree);
  const entries = preflight(root);
  const file = join(root, control.replace);
  writeEntry(root, { path: `${control.replace}.next`, content_utf8: 'console.log("oats");\n', executable: true });
  renameSync(`${file}.next`, file);
  assert.throws(() => digestEntries(root, entries), refusal('changed'));
});

test('an entry grown after preflight is refused', t => {
  const root = bundleFrom(t, vector.tree);
  const entries = preflight(root);
  writeFileSync(join(root, 'lib/empty'), 'grown');
  assert.throws(() => digestEntries(root, entries), refusal('changed'));
});

test('an entry replaced by a link after preflight is refused', t => {
  const root = bundleFrom(t, vector.tree);
  const entries = preflight(root);
  rmSync(join(root, 'a-c'));
  symlinkSync('a/b', join(root, 'a-c'));
  assert.throws(() => digestEntries(root, entries), refusal('changed'));
});

test('unsafe modes are refused one at a time although the bytes digest to the expected value', t => {
  const control = vector.controls.find(control => control.name === 'unsafe modes with the digest unchanged');
  const bits = { setuid: 0o4000, setgid: 0o2000, 'group write': 0o020, 'other write': 0o002 };
  for (const { path, add } of control.modes) {
    const root = bundleFrom(t, vector.tree);
    assert.equal(bundleDigest(root), control.digest_of_the_bytes);
    const target = join(root, path);
    // BSD clears setgid for a non-member of the file's group; use the caller's own group.
    chownSync(target, process.getuid(), process.getgid());
    const mode = lstatSync(target).mode & 0o7777;
    chmodSync(target, mode | bits[add]);
    assert.equal(lstatSync(target).mode & bits[add], bits[add], `${add} was not applied to ${path}`);
    assert.throws(() => bundleDigest(root), refusal('unsafe_mode'), `${add} on ${path}`);
  }
});

test('a group-writable bundle root is refused', t => {
  const root = bundleFrom(t, vector.tree);
  chmodSync(root, 0o775);
  assert.throws(() => bundleDigest(root), refusal('unsafe_mode'));
});

for (const name of ['case pair', 'normalization pair']) {
  test(`${name}: digested where both names exist, refused where the filesystem folds them`, t => {
    const control = vector.controls.find(control => control.name === name);
    const [first, second] = name === 'case pair'
      ? ['a-c', 'A-C'] : control.set.map(entry => entry.path.split('/').pop());
    if (holdsBoth(t, first, second)) {
      const root = bundleFrom(t, controlEntries(control));
      assert.equal(bundleDigest(root), control.expected_where_both_names_exist);
    } else {
      assert.throws(() => bundleFrom(t, controlEntries(control)), error => error.code === 'EEXIST');
      const names = name === 'case pair' ? ['a-c', 'A-C'] : control.set.map(entry => entry.path);
      const fixture = stageFixture(t, { files: [], sourceFiles: [[names[0], 'first\n']] });
      fixture.files = names.map(path => ({ path }));
      assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('collision'));
    }
  });
}

test('a duplicate archive path is refused by the packager', () => {
  const control = vector.controls.find(control => control.name === 'duplicate archive path');
  assert.throws(() => checkArchiveEntries(control.archive_entries), refusal('duplicate'));
  assert.doesNotThrow(() => checkArchiveEntries(vector.order_witness.byte_order));
});

test('archive paths that are not clean relative UTF-8 paths are refused', () => {
  for (const bad of ['', '/abs', 'a//b', './a', 'a/../b', 'a/.', 'nul\0x', Buffer.from([0x61, 0xff])]) {
    assert.throws(() => checkArchiveEntries([bad]), refusal('path'), JSON.stringify(String(bad)));
  }
});

// Staging: a fixture package, its lock and its resolved node_modules.
const DEP_RESOLVED = 'https://registry.npmjs.org/dep/-/dep-1.2.3.tgz';
const DEP_INTEGRITY = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function stageFixture(t, {
  files = ['bin/', 'lib/', 'package.json', 'README.md'],
  sourceFiles = null,
  lock = null,
  dependencies = { dep: '1.2.3' },
  depVersion = '1.2.3',
  depExtra = null,
} = {}) {
  const base = scratch(t);
  const source = join(base, 'framework');
  mkdirSync(source, { mode: 0o755 });
  const write = (root, path, content, executable = false) =>
    writeEntry(root, { path, content_utf8: content, executable });
  if (sourceFiles) {
    for (const [path, content] of sourceFiles) write(source, path, content);
  } else {
    write(source, 'bin/oats.mjs', 'console.log("oats");\n', true);
    write(source, 'lib/core.mjs', 'export const x = 1;\n');
    write(source, 'lib/nested/deep.mjs', 'export const y = 2;\n');
    write(source, 'README.md', '# fixture\n');
    write(source, 'test/not-shipped.mjs', 'nope\n');
  }
  write(source, 'package.json', JSON.stringify({ name: '@fixture/oats', version: '9.8.7', type: 'module', dependencies }) + '\n');
  const nodeModules = join(source, 'node_modules');
  write(nodeModules, 'dep/package.json', JSON.stringify({ name: 'dep', version: depVersion }) + '\n');
  write(nodeModules, 'dep/index.js', 'module.exports = 1;\n');
  write(nodeModules, 'devonly/package.json', JSON.stringify({ name: 'devonly', version: '0.0.1' }) + '\n');
  mkdirSync(join(nodeModules, '.bin'), { mode: 0o755 });
  symlinkSync('../dep/index.js', join(nodeModules, '.bin', 'dep'));
  if (depExtra) depExtra(join(nodeModules, 'dep'));
  write(source, 'package-lock.json', JSON.stringify(lock ?? {
    name: '@fixture/oats', version: '9.8.7', lockfileVersion: 3,
    packages: {
      '': { name: '@fixture/oats', version: '9.8.7', dependencies },
      'node_modules/dep': { version: '1.2.3', resolved: DEP_RESOLVED, integrity: DEP_INTEGRITY },
      'node_modules/devonly': { version: '0.0.1', dev: true },
    },
  }) + '\n');
  const launcher = join(base, 'launcher');
  write(base, 'launcher', 'import "./bin/oats.mjs";\n');
  return {
    source, nodeModules, launcher, launcherName: 'aweb-framework', files: listPackFiles(source, files), target: 'darwin/arm64',
  };
}

// The npm pack file list the caller supplies, as `npm pack --dry-run --json` names it.
function listPackFiles(source, patterns) {
  const out = [];
  const walk = relative => {
    for (const name of readdirSync(join(source, relative))) {
      const path = relative ? `${relative}/${name}` : name;
      if (lstatSync(join(source, path)).isDirectory()) walk(path);
      else out.push(path);
    }
  };
  for (const pattern of patterns) {
    if (pattern.endsWith('/')) walk(pattern.slice(0, -1));
    else out.push(pattern);
  }
  return out.map(path => ({ path }));
}

test('staging copies the pack file list, the locked runtime closure and the launcher, link-free', t => {
  const fixture = stageFixture(t);
  const out = join(scratch(t), 'stage');
  const receipt = stageClosure(fixture, out);
  const staged = preflight(out).map(entry => entry.path.toString('utf8'));
  assert.deepEqual(staged, [
    'README.md', 'aweb-framework', 'bin/oats.mjs', 'lib/core.mjs', 'lib/nested/deep.mjs',
    'node_modules/dep/index.js', 'node_modules/dep/package.json', 'package.json',
  ]);
  assert.equal(lstatSync(join(out, 'aweb-framework')).mode & 0o777, 0o755);
  assert.equal(lstatSync(join(out, 'lib/core.mjs')).mode & 0o777, 0o644);
  assert.equal(lstatSync(join(out, 'bin/oats.mjs')).mode & 0o777, 0o755);
  assert.equal(receipt.bundle_sha256, bundleDigest(out));
  assert.equal(receipt.target, 'darwin/arm64');
  assert.equal(receipt.runtime_version, '9.8.7');
  assert.equal(receipt.launcher, 'aweb-framework');
  assert.deepEqual(receipt.runtime_closure, [
    { path: 'node_modules/dep', name: 'dep', version: '1.2.3', resolved: DEP_RESOLVED, lock_integrity: DEP_INTEGRITY },
  ]);
  assert.deepEqual(receipt.closure_verified, [
    'lock_v3', 'manifest_dependencies_equal_lock_root', 'lock_graph_complete', 'installed_manifests_equal_lock',
  ]);
  assert.deepEqual(receipt.closure_not_verified, ['installed_bytes_against_lock_integrity']);
  assert.equal(receipt.file_count, staged.length);
  assert.equal(receipt.byte_count, staged.reduce((sum, path) => sum + lstatSync(join(out, path)).size, 0));
});

test('two stages of the same inputs give the same digest, each in its own receipt', t => {
  const fixture = stageFixture(t);
  const first = stageClosure({ ...fixture, target: 'darwin/arm64' }, join(scratch(t), 'a'));
  const second = stageClosure({ ...fixture, target: 'linux/amd64' }, join(scratch(t), 'b'));
  assert.equal(first.bundle_sha256, second.bundle_sha256);
  assert.notEqual(first.target, second.target);
});

test('staging refuses an existing output and an output inside its inputs', t => {
  const fixture = stageFixture(t);
  const existing = scratch(t);
  assert.throws(() => stageClosure(fixture, existing), refusal('output_exists'));
  assert.throws(() => stageClosure(fixture, join(fixture.source, 'stage')), refusal('output_inside_input'));
  assert.equal(existsSync(join(fixture.source, 'stage')), false);
});

test('staging refuses a resolved dependency whose version differs from the lock', t => {
  const fixture = stageFixture(t, { depVersion: '1.2.4' });
  assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('lock_mismatch'));
});

test('staging refuses a locked runtime dependency that needs an install script', t => {
  const fixture = stageFixture(t, {
    lock: {
      name: '@fixture/oats', version: '9.8.7', lockfileVersion: 3,
      packages: {
        '': { name: '@fixture/oats', version: '9.8.7', dependencies: { dep: '1.2.3' } },
        'node_modules/dep': { version: '1.2.3', resolved: DEP_RESOLVED, integrity: DEP_INTEGRITY, hasInstallScript: true },
      },
    },
  });
  assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('install_script'));
});

test('staging refuses a lock that is not lockfile version 3 or names another package', t => {
  const wrongVersion = stageFixture(t, { lock: { name: '@fixture/oats', version: '9.8.7', lockfileVersion: 2, packages: { '': {} } } });
  assert.throws(() => stageClosure(wrongVersion, join(scratch(t), 'stage')), refusal('lock_mismatch'));
  const wrongRoot = stageFixture(t, {
    lock: { name: '@fixture/oats', version: '9.8.6', lockfileVersion: 3, packages: { '': { version: '9.8.6' } } },
  });
  assert.throws(() => stageClosure(wrongRoot, join(scratch(t), 'stage')), refusal('lock_mismatch'));
});

test('staging refuses a link inside a locked dependency', t => {
  const fixture = stageFixture(t, { depExtra: dir => symlinkSync('index.js', join(dir, 'alias.js')) });
  assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('link'));
});

test('staging refuses a link named by the pack file list', t => {
  const fixture = stageFixture(t);
  symlinkSync('core.mjs', join(fixture.source, 'lib', 'alias.mjs'));
  fixture.files.push({ path: 'lib/alias.mjs' });
  assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('link'));
});

test('staging refuses a duplicate or unclean pack path, and a pack path that is the launcher', t => {
  const duplicate = stageFixture(t);
  duplicate.files.push({ path: 'lib/core.mjs' });
  assert.throws(() => stageClosure(duplicate, join(scratch(t), 'stage')), refusal('duplicate'));
  const escaping = stageFixture(t);
  escaping.files.push({ path: '../outside' });
  assert.throws(() => stageClosure(escaping, join(scratch(t), 'stage')), refusal('path'));
  const launcher = stageFixture(t);
  writeEntry(launcher.source, { path: 'aweb-framework', content_utf8: 'x\n', executable: true });
  launcher.files.push({ path: 'aweb-framework' });
  assert.throws(() => stageClosure(launcher, join(scratch(t), 'stage')), refusal('duplicate'));
  const modules = stageFixture(t);
  modules.files.push({ path: 'node_modules/dep/index.js' });
  assert.throws(() => stageClosure(modules, join(scratch(t), 'stage')), refusal('duplicate'));
});

test('staging leaves no partial output after a refusal', t => {
  const fixture = stageFixture(t, { depVersion: '1.2.4' });
  const out = join(scratch(t), 'stage');
  assert.throws(() => stageClosure(fixture, out), refusal('lock_mismatch'));
  assert.equal(existsSync(out), false);
});

test('staging refuses a locked runtime dependency without its lock integrity', t => {
  const fixture = stageFixture(t, {
    lock: {
      name: '@fixture/oats', version: '9.8.7', lockfileVersion: 3,
      packages: {
        '': { name: '@fixture/oats', version: '9.8.7', dependencies: { dep: '1.2.3' } },
        'node_modules/dep': { version: '1.2.3', resolved: DEP_RESOLVED },
      },
    },
  });
  assert.throws(() => stageClosure(fixture, join(scratch(t), 'stage')), refusal('lock_mismatch'));
});

test('the launcher name is the caller\'s input, never assumed by the packager', t => {
  const fixture = stageFixture(t);
  const out = join(scratch(t), 'stage');
  const receipt = stageClosure({ ...fixture, launcherName: 'aweb-framework.mjs' }, out);
  assert.equal(receipt.launcher, 'aweb-framework.mjs');
  assert.equal(lstatSync(join(out, 'aweb-framework.mjs')).mode & 0o777, 0o755);
  assert.equal(existsSync(join(out, 'aweb-framework')), false);
  for (const launcherName of [undefined, '', 'bin/x', '..', 'node_modules']) {
    assert.throws(() => stageClosure({ ...fixture, launcherName }, join(scratch(t), 'stage')), refusal('launcher'),
      String(launcherName));
  }
  const clash = stageFixture(t);
  assert.throws(() => stageClosure({ ...clash, launcherName: 'README.md' }, join(scratch(t), 'stage')), refusal('duplicate'));
});

// Every entry below `root`, with type, mode, size, content digest and link
// target: a refusal must leave the surroundings of its inputs and output as
// they were, not only leave the output absent.
function snapshot(root) {
  const out = [];
  const walk = relative => {
    for (const name of readdirSync(join(root, relative)).sort()) {
      const path = relative ? `${relative}/${name}` : name;
      const full = join(root, path);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) out.push([path, 'link', readlinkSync(full)]);
      else if (stat.isDirectory()) { out.push([path, 'dir', stat.mode]); walk(path); }
      else out.push([path, 'file', stat.mode, createHash('sha256').update(readFileSync(full)).digest('hex')]);
    }
  };
  walk('');
  return out;
}

// Stage a fixture whose surroundings all live in one scratch directory, and
// require the refusal, an absent output and unchanged surroundings.
function refusedWithoutTrace(t, fixture, reason) {
  // The fixture's own scratch directory holds the source, the launcher, any
  // decoy and the output's parent.
  const surroundings = dirname(fixture.source);
  const out = join(surroundings, 'stage');
  const before = snapshot(surroundings);
  assert.throws(() => stageClosure(fixture, out), refusal(reason));
  assert.equal(existsSync(out), false);
  assert.deepEqual(snapshot(surroundings), before);
}

function lockWith(packages, dependencies = { dep: '1.2.3' }) {
  return {
    name: '@fixture/oats', version: '9.8.7', lockfileVersion: 3,
    packages: { '': { name: '@fixture/oats', version: '9.8.7', dependencies }, ...packages },
  };
}

function installed(nodeModules, directory, manifest) {
  writeEntry(nodeModules, { path: `${directory}/package.json`, content_utf8: JSON.stringify(manifest) + '\n' });
  writeEntry(nodeModules, { path: `${directory}/index.js`, content_utf8: `module.exports = ${JSON.stringify(manifest.name)};\n` });
}

const locked = version => ({ version, resolved: DEP_RESOLVED, integrity: DEP_INTEGRITY });

test('scoped and nested locked entries are staged at their canonical paths', t => {
  const dependencies = { dep: '1.2.3', '@scope/pkg': '^4.0.0' };
  const fixture = stageFixture(t, {
    dependencies,
    lock: lockWith({
      'node_modules/dep': { ...locked('1.2.3'), dependencies: { inner: '^2.0.0' } },
      'node_modules/dep/node_modules/inner': locked('2.0.1'),
      'node_modules/@scope/pkg': locked('4.1.0'),
    }, dependencies),
  });
  installed(fixture.nodeModules, 'dep/node_modules/inner', { name: 'inner', version: '2.0.1' });
  installed(fixture.nodeModules, '@scope/pkg', { name: '@scope/pkg', version: '4.1.0' });
  writeFileSync(join(fixture.nodeModules, 'dep/package.json'),
    JSON.stringify({ name: 'dep', version: '1.2.3', dependencies: { inner: '^2.0.0' } }) + '\n');
  const out = join(scratch(t), 'stage');
  const receipt = stageClosure(fixture, out);
  const staged = preflight(out).map(entry => entry.path.toString('utf8')).filter(path => path.startsWith('node_modules/'));
  assert.deepEqual(staged, [
    'node_modules/@scope/pkg/index.js', 'node_modules/@scope/pkg/package.json',
    'node_modules/dep/index.js', 'node_modules/dep/node_modules/inner/index.js',
    'node_modules/dep/node_modules/inner/package.json', 'node_modules/dep/package.json',
  ]);
  assert.deepEqual(receipt.runtime_closure.map(entry => [entry.path, entry.name]), [
    ['node_modules/dep', 'dep'], ['node_modules/dep/node_modules/inner', 'inner'], ['node_modules/@scope/pkg', '@scope/pkg'],
  ]);
});

test('a lock entry path that leaves the installed tree is refused before any read or write', t => {
  for (const key of ['node_modules/../../escape', 'node_modules/dep/../../../escape']) {
    const fixture = stageFixture(t, { lock: lockWith({ 'node_modules/dep': locked('1.2.3'), [key]: locked('1.0.0') }) });
    // A decoy the escaping entry would name, so that following it would succeed.
    installed(dirname(fixture.source), 'escape', { name: 'escape', version: '1.0.0' });
    refusedWithoutTrace(t, fixture, 'path');
  }
});

test('lock entries that are not canonical installed package paths are refused', t => {
  for (const key of ['packages/workspace', 'node_modules/dep/lib', 'node_modules/.bin', 'node_modules/@scope',
    'node_modules/dep/node_modules', 'node_modules/@scope/pkg/extra']) {
    const fixture = stageFixture(t, { lock: lockWith({ 'node_modules/dep': locked('1.2.3'), [key]: locked('1.0.0') }) });
    refusedWithoutTrace(t, fixture, 'lock_graph');
  }
});

test('a source, installed tree or launcher root that is a link is refused', t => {
  for (const root of ['source', 'nodeModules', 'launcher']) {
    const fixture = stageFixture(t);
    const real = `${fixture[root]}-real`;
    renameSync(fixture[root], real);
    symlinkSync(real, fixture[root]);
    if (root === 'source') {
      fixture.nodeModules = join(real, 'node_modules');
    }
    refusedWithoutTrace(t, fixture, 'link');
  }
});

test('a linked intermediate component of a pack path is refused before its content is read', t => {
  const fixture = stageFixture(t);
  const elsewhere = join(dirname(fixture.source), 'elsewhere');
  renameSync(join(fixture.source, 'lib'), elsewhere);
  symlinkSync(elsewhere, join(fixture.source, 'lib'));
  refusedWithoutTrace(t, fixture, 'link');
});

test('a linked source metadata file is refused before it is read', t => {
  const fixture = stageFixture(t);
  const lock = join(fixture.source, 'package-lock.json');
  const elsewhere = join(dirname(fixture.source), 'lock-elsewhere.json');
  renameSync(lock, elsewhere);
  symlinkSync(elsewhere, lock);
  refusedWithoutTrace(t, fixture, 'link');
});

test('an installed package directory that is a link is refused before its metadata is read', t => {
  const fixture = stageFixture(t);
  const elsewhere = join(dirname(fixture.source), 'dep-elsewhere');
  renameSync(join(fixture.nodeModules, 'dep'), elsewhere);
  symlinkSync(elsewhere, join(fixture.nodeModules, 'dep'));
  refusedWithoutTrace(t, fixture, 'link');
});

test('the manifest runtime dependencies must equal the lock root', t => {
  const fixture = stageFixture(t, { lock: lockWith({ 'node_modules/dep': locked('1.2.3') }, { dep: '^1.0.0' }) });
  refusedWithoutTrace(t, fixture, 'lock_mismatch');
});

test('a runtime dependency the lock does not resolve is refused', t => {
  const fixture = stageFixture(t, {
    lock: lockWith({ 'node_modules/dep': { ...locked('1.2.3'), dependencies: { inner: '^2.0.0' } } }),
  });
  writeFileSync(join(fixture.nodeModules, 'dep/package.json'),
    JSON.stringify({ name: 'dep', version: '1.2.3', dependencies: { inner: '^2.0.0' } }) + '\n');
  refusedWithoutTrace(t, fixture, 'lock_graph');
});

test('a runtime dependency that resolves only to a dev entry is refused', t => {
  const fixture = stageFixture(t, {
    lock: lockWith({
      'node_modules/dep': { ...locked('1.2.3'), dependencies: { devonly: '0.0.1' } },
      'node_modules/devonly': { version: '0.0.1', dev: true },
    }),
  });
  writeFileSync(join(fixture.nodeModules, 'dep/package.json'),
    JSON.stringify({ name: 'dep', version: '1.2.3', dependencies: { devonly: '0.0.1' } }) + '\n');
  refusedWithoutTrace(t, fixture, 'lock_graph');
});

test('a runtime lock entry no runtime dependency reaches is refused', t => {
  const fixture = stageFixture(t, { lock: lockWith({ 'node_modules/dep': locked('1.2.3'), 'node_modules/stray': locked('1.0.0') }) });
  installed(fixture.nodeModules, 'stray', { name: 'stray', version: '1.0.0' });
  refusedWithoutTrace(t, fixture, 'lock_graph');
});

test('an applicable lock entry missing from the supplied install is refused', t => {
  const fixture = stageFixture(t);
  rmSync(join(fixture.nodeModules, 'dep'), { recursive: true });
  refusedWithoutTrace(t, fixture, 'missing');
});

test('an installed package whose name or declared dependencies differ from the lock is refused', t => {
  const renamed = stageFixture(t);
  writeFileSync(join(renamed.nodeModules, 'dep/package.json'), JSON.stringify({ name: 'other', version: '1.2.3' }) + '\n');
  refusedWithoutTrace(t, renamed, 'lock_mismatch');
  const declares = stageFixture(t);
  writeFileSync(join(declares.nodeModules, 'dep/package.json'),
    JSON.stringify({ name: 'dep', version: '1.2.3', dependencies: { inner: '^2.0.0' } }) + '\n');
  refusedWithoutTrace(t, declares, 'lock_mismatch');
});

test('an aliased lock entry is refused', t => {
  const fixture = stageFixture(t, { lock: lockWith({ 'node_modules/dep': { ...locked('1.2.3'), name: 'real-dep' } }) });
  refusedWithoutTrace(t, fixture, 'lock_graph');
});
