// The aweb client release, scripts/build-aweb-release.sh: one pair for each
// supported platform, gathered into one directory with checksums.txt over
// every file, and its --verify, which refuses a release that does not match.
// Builds from the committed HEAD, so it needs a clean framework/ and cli/go
// and a Node on PATH that runs npm. Slow: it builds two pairs.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const BUILDER = fileURLToPath(new URL('./build-aweb-release.sh', import.meta.url));
const VERSION = '0.0.0-rc.1';
const PLATFORMS = [
  { target: 'darwin/arm64', file: 'darwin-arm64', magic: 'cffaedfe' },
  { target: 'linux/amd64', file: 'linux-amd64', magic: '7f454c46' },
];

// The pair builder installs into its output, whose parent chain must pass
// the bundle ownership rule: a shared /tmp does not.
function scratch(t) {
  const root = mkdtempSync(join(realpathSync(homedir()), '.aweb-release-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

const sha256 = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const build = (...args) => spawnSync('bash', [BUILDER, ...args], { encoding: 'utf8' });

test('a release holds a verified pair for each platform, and --verify refuses any other set of bytes', t => {
  const out = join(scratch(t), 'release');
  const run = build('--version', VERSION, '--out', out);
  assert.equal(run.status, 0, run.stderr);

  const expected = PLATFORMS.flatMap(({ file }) => [
    `aweb-${VERSION}-${file}.tar.gz`, `aweb-release-pair-${file}`, `build-receipt-${file}.json`,
  ]);
  assert.deepEqual(readdirSync(out).sort(), [...expected, 'checksums.txt'].sort());

  // checksums.txt is sha256sum's format, sorted by name, one line per other file.
  const lines = readFileSync(join(out, 'checksums.txt'), 'utf8').split('\n');
  assert.equal(lines.pop(), '');
  assert.deepEqual(lines, [...expected].sort().map(name => `${sha256(join(out, name))}  ${name}`));

  for (const { target, file, magic } of PLATFORMS) {
    const receipt = JSON.parse(readFileSync(join(out, `build-receipt-${file}.json`), 'utf8'));
    assert.equal(receipt.version, VERSION);
    assert.equal(receipt.target, target);
    assert.equal(receipt.archive, `aweb-${VERSION}-${file}.tar.gz`);
    assert.equal(receipt.archive_sha256, sha256(join(out, receipt.archive)));
    assert.equal(receipt.installer, `aweb-release-pair-${file}`);
    assert.equal(receipt.installer_sha256, sha256(join(out, receipt.installer)));
    assert.equal(readFileSync(join(out, receipt.installer)).subarray(0, 4).toString('hex'), magic, `${receipt.installer} is not for ${target}`);
  }

  const verify = () => build('--verify', out);
  assert.equal(verify().status, 0, verify().stderr);
  const refused = (change, reason) => {
    const keep = join(out, '..', 'keep');
    rmSync(keep, { recursive: true, force: true });
    spawnSync('cp', ['-R', out, keep]);
    change();
    const run = verify();
    assert.equal(run.status, 1, `${reason}: ${run.stdout}`);
    assert.match(run.stderr, reason);
    rmSync(out, { recursive: true });
    renameSync(keep, out);
    assert.equal(verify().status, 0);
  };
  const archive = join(out, `aweb-${VERSION}-linux-amd64.tar.gz`);
  refused(() => appendFileSync(archive, 'x'), /aweb-0\.0\.0-rc\.1-linux-amd64\.tar\.gz does not match checksums\.txt/);
  refused(() => rmSync(archive), /aweb-0\.0\.0-rc\.1-linux-amd64\.tar\.gz is missing/);
  refused(() => writeFileSync(join(out, 'extra'), ''), /extra is not in checksums\.txt/);
  refused(() => rmSync(join(out, 'checksums.txt')), /checksums\.txt is missing/);
  refused(() => appendFileSync(join(out, 'checksums.txt'), `${'0'.repeat(64)}  aweb-release-pair-linux-amd64\n`), /aweb-release-pair-linux-amd64 is listed twice/);
  refused(() => appendFileSync(join(out, 'checksums.txt'), 'not a line\n'), /line 7 of checksums\.txt is not "SHA256  NAME"/);
  refused(() => copyFileSync(join(out, 'checksums.txt'), join(out, 'checksums.txt.bak')), /checksums\.txt\.bak is not in checksums\.txt/);
  assert.equal(existsSync(join(out, '..', 'keep')), false);
});

test('a version that is not a release version, or an output that exists, is refused before anything is built', t => {
  const root = scratch(t);
  for (const version of ['', 'dev', '1.2', 'v1.2.3', '1.2.3-beta', '1.2.3-rc.0']) {
    const run = build('--version', version, '--out', join(root, 'release'));
    assert.equal(run.status, 2, `${JSON.stringify(version)}: ${run.stderr}`);
    assert.match(run.stderr, /--version must be X\.Y\.Z or X\.Y\.Z-rc\.N/);
    assert.equal(existsSync(join(root, 'release')), false);
  }
  const run = build('--version', VERSION, '--out', root);
  assert.equal(run.status, 1);
  assert.match(run.stderr, /already exists/);
});
