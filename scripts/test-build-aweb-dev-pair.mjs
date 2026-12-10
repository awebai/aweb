// The development pair builder, scripts/build-aweb-dev-pair.sh, for a target
// other than the host's: the pair a stage container installs is built on the
// build host, with the same installer the container runs. Builds from the
// committed HEAD, so it needs a clean framework/ and cli/go and a Node on PATH
// that runs npm. Slow: it installs the framework's runtime closure and builds
// two Go executables.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const BUILDER = fileURLToPath(new URL('./build-aweb-dev-pair.sh', import.meta.url));

// The builder installs into its --out, whose parent chain must pass the
// bundle ownership rule: a shared /tmp does not, so the scratch is under the
// real path of the home directory.
function scratch(t) {
  const root = mkdtempSync(join(realpathSync(homedir()), '.aweb-dev-pair-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

// A Linux target that is not this host's, and its ELF e_machine.
const TARGET = process.platform === 'linux' && process.arch === 'x64'
  ? { name: 'linux/arm64', file: 'linux-arm64', machine: 0xb7 }
  : { name: 'linux/amd64', file: 'linux-amd64', machine: 0x3e };

const sha256 = path => createHash('sha256').update(readFileSync(path)).digest('hex');

// An ELF executable's class and machine (e_ident[EI_CLASS], e_machine).
function elf(path) {
  const head = readFileSync(path).subarray(0, 20);
  assert.equal(head.subarray(0, 4).toString('latin1'), '\x7fELF', `${path} is not an ELF executable`);
  return { class64: head[4] === 2, machine: head.readUInt16LE(18) };
}

test(`a ${TARGET.name} pair built on another host: the receipt, the executable and its installer are for that target`, t => {
  const out = join(scratch(t), 'pair');
  const run = spawnSync('bash', [BUILDER, '--version', '0.0.0-test', '--target', TARGET.name, '--out', out], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);

  const receipt = JSON.parse(readFileSync(join(out, 'build-receipt.json'), 'utf8'));
  assert.equal(receipt.target, TARGET.name);
  // The staged catalog names the pair's own commit, and is otherwise the committed one.
  const { source_revision: revision, component_version: component } = receipt.framework;
  const catalog = JSON.parse(readFileSync(join(ROOT, 'framework', 'package-catalog.json'), 'utf8'));
  catalog.packages['oats.framework'].pair = { version: `${component}+${revision.slice(0, 12)}`, commit: revision };
  assert.deepEqual(JSON.parse(readFileSync(join(out, 'stage', 'framework', 'package-catalog.json'), 'utf8')), catalog);
  assert.equal(receipt.archive, `aweb-0.0.0-test-${TARGET.file}.tar.gz`);
  assert.equal(receipt.archive_sha256, sha256(join(out, receipt.archive)));
  assert.deepEqual(elf(join(out, 'stage', 'aweb')), { class64: true, machine: TARGET.machine });
  assert.equal(receipt.executable_sha256, sha256(join(out, 'stage', 'aweb')));
  assert.equal(receipt.installer, 'aweb-release-pair');
  assert.deepEqual(elf(join(out, 'aweb-release-pair')), { class64: true, machine: TARGET.machine });
  assert.equal(receipt.installer_sha256, sha256(join(out, 'aweb-release-pair')));
});

// What a person is given (docs/native-aweb-install.md), installed as they install it.
test('install.sh installs the pair beside it for this user, and a rerun changes nothing', t => {
  const root = scratch(t), out = join(root, 'pair'), packet = join(root, 'packet'), home = join(root, 'home');
  const built = spawnSync('bash', [BUILDER, '--version', '0.0.0-test', '--out', out], { encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const receipt = JSON.parse(readFileSync(join(out, 'build-receipt.json'), 'utf8'));
  mkdirSync(packet, { mode: 0o700 });
  mkdirSync(home, { mode: 0o700 });
  for (const name of [receipt.archive, receipt.installer, 'build-receipt.json']) copyFileSync(join(out, name), join(packet, name));
  copyFileSync(join(ROOT, 'scripts', 'install-aweb.sh'), join(packet, 'install.sh'));
  const env = { HOME: home, PATH: process.env.PATH };
  const install = () => spawnSync('sh', [join(packet, 'install.sh')], { encoding: 'utf8', cwd: '/', env });

  const link = join(home, '.local', 'bin', 'aweb');
  for (const time of ['first', 'again']) {
    const run = install();
    assert.equal(run.status, 0, `${time}: ${run.stderr}`);
    assert.match(run.stdout, /export PATH=/);
    assert.equal(realpathSync(link), join(home, '.local', 'share', 'aweb', '0.0.0-test', 'aweb'));
    const version = spawnSync(link, ['version', '--json'], { encoding: 'utf8', env });
    assert.equal(JSON.parse(version.stdout).commit, receipt.framework.source_revision);
  }

  rmSync(link);
  writeFileSync(link, 'mine');
  const refused = install();
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /is not a link/);
  assert.equal(readFileSync(link, 'utf8'), 'mine');
});

test('a target that is not GOOS/GOARCH is refused before anything is made', t => {
  const out = join(scratch(t), 'pair');
  for (const target of ['linux', 'linux/amd64/v2', '../x/amd64', '']) {
    const run = spawnSync('bash', [BUILDER, '--version', '0.0.0-test', '--target', target, '--out', out], { encoding: 'utf8' });
    assert.equal(run.status, 2, `${JSON.stringify(target)}: ${run.stderr}`);
    assert.match(run.stderr, /--target must be GOOS\/GOARCH/);
    assert.equal(existsSync(out), false);
  }
});
