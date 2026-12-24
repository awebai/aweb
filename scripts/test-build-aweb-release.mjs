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
const TAG_COMMIT = fileURLToPath(new URL('./aweb-release-tag-commit.sh', import.meta.url));
const VERSION = '0.0.0-rc.1';
// Each installer's format and architecture: a 64-bit Mach-O's magic and
// cputype (CPU_TYPE_ARM64), an ELF's magic and e_machine (EM_X86_64,
// EM_AARCH64).
const PLATFORMS = [
  { target: 'darwin/arm64', file: 'darwin-arm64', arch: head => [head.toString('hex', 0, 4), head.readUInt32LE(4)], want: ['cffaedfe', 0x0100000c] },
  { target: 'linux/amd64', file: 'linux-amd64', arch: head => [head.toString('hex', 0, 4), head.readUInt16LE(18)], want: ['7f454c46', 0x3e] },
  { target: 'linux/arm64', file: 'linux-arm64', arch: head => [head.toString('hex', 0, 4), head.readUInt16LE(18)], want: ['7f454c46', 0xb7] },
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
  ]).concat('install-aweb.sh');
  assert.deepEqual(readdirSync(out).sort(), [...expected, 'checksums.txt', 'release-manifest.json', 'release-statement.txt'].sort());

  // checksums.txt is sha256sum's format, sorted by name, one line per other file.
  const lines = readFileSync(join(out, 'checksums.txt'), 'utf8').split('\n');
  assert.equal(lines.pop(), '');
  assert.deepEqual(lines, [...expected].sort().map(name => `${sha256(join(out, name))}  ${name}`));

  const revision = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
  for (const { target, file, arch, want } of PLATFORMS) {
    const receipt = JSON.parse(readFileSync(join(out, `build-receipt-${file}.json`), 'utf8'));
    assert.equal(receipt.version, VERSION);
    assert.equal(receipt.target, target);
    assert.equal(receipt.archive, `aweb-${VERSION}-${file}.tar.gz`);
    assert.equal(receipt.archive_sha256, sha256(join(out, receipt.archive)));
    assert.equal(receipt.installer, `aweb-release-pair-${file}`);
    assert.equal(receipt.installer_sha256, sha256(join(out, receipt.installer)));
    assert.deepEqual(arch(readFileSync(join(out, receipt.installer)).subarray(0, 20)), want, `${receipt.installer} is not for ${target}`);
    assert.equal(receipt.framework.source_revision, revision);
  }
  // The release carries the commit's own installer, so that
  // releases/latest/download/install-aweb.sh is the newest release's.
  const committed = spawnSync('git', ['show', `${revision}:scripts/install-aweb.sh`]).stdout;
  assert.ok(committed.length > 0);
  assert.ok(readFileSync(join(out, 'install-aweb.sh')).equals(committed));

  const verify = (version = VERSION, commit = revision) => build('--verify', out, '--version', version, '--commit', commit);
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
  // The manifest and statement are these files', this version's and this commit's.
  refused(() => rmSync(join(out, 'release-manifest.json')), /release-manifest\.json is missing/);
  refused(() => writeFileSync(join(out, 'release-manifest.json'), readFileSync(join(out, 'release-manifest.json'), 'utf8').replace(/"size":\d+/, '"size":1')),
    /release-manifest\.json is not the manifest of these files/);
  refused(() => appendFileSync(join(out, 'release-statement.txt'), 'x'), /release-statement\.txt is not the statement/);
  refused(() => appendFileSync(join(out, 'checksums.txt'), `${'0'.repeat(64)}  aweb-release-pair-linux-amd64\n`), /aweb-release-pair-linux-amd64 is listed twice/);
  refused(() => appendFileSync(join(out, 'checksums.txt'), 'not a line\n'), /line 11 of checksums\.txt is not "SHA256  NAME"/);
  refused(() => copyFileSync(join(out, 'checksums.txt'), join(out, 'checksums.txt.bak')), /checksums\.txt\.bak is not in checksums\.txt/);
  // An installer other than the commit's is refused even when checksums.txt
  // and the manifest name it: a release carries only the reviewed installer.
  refused(() => {
    const installer = join(out, 'install-aweb.sh');
    appendFileSync(installer, 'echo other\n');
    const list = join(out, 'checksums.txt');
    writeFileSync(list, readFileSync(list, 'utf8').replace(/^[0-9a-f]{64}  install-aweb\.sh$/m, `${sha256(installer)}  install-aweb.sh`));
  }, /install-aweb\.sh is not scripts\/install-aweb\.sh at /);
  refused(() => rmSync(join(out, 'install-aweb.sh')), /install-aweb\.sh is missing/);
  // A smaller set whose checksums.txt matches it is still not the release.
  const only = (names) => {
    for (const name of readdirSync(out)) if (name !== 'checksums.txt' && !names.includes(name)) rmSync(join(out, name));
    const list = join(out, 'checksums.txt');
    writeFileSync(list, readFileSync(list, 'utf8').split('\n').filter(line => names.some(name => line.endsWith(`  ${name}`))).map(line => `${line}\n`).join(''));
  };
  refused(() => only([]), /checksums\.txt does not list aweb-0\.0\.0-rc\.1-darwin-arm64\.tar\.gz/);
  refused(() => only([`aweb-${VERSION}-darwin-arm64.tar.gz`]), /checksums\.txt does not list aweb-release-pair-darwin-arm64/);
  refused(() => only(expected.filter(name => !name.includes('linux'))), /checksums\.txt does not list aweb-0\.0\.0-rc\.1-linux-amd64\.tar\.gz/);
  // Another version's or another commit's release.
  const other = (version, commit, reason) => {
    const run = verify(version, commit);
    assert.equal(run.status, 1, run.stdout);
    assert.match(run.stderr, reason);
  };
  other('0.0.0-rc.2', revision, /checksums\.txt does not list aweb-0\.0\.0-rc\.2-darwin-arm64\.tar\.gz/);
  other(VERSION, 'f'.repeat(40), new RegExp(`build-receipt-darwin-arm64\\.json was built from ${revision}, not f{40}`));
  for (const args of [[out], [out, '--version', VERSION], [out, '--commit', revision], [out, '--version', 'dev', '--commit', revision], [out, '--version', VERSION, '--commit', 'HEAD']]) {
    assert.equal(build('--verify', ...args).status, 2, JSON.stringify(args));
  }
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

test("the release tag's commit is the one origin names now, through an annotated tag, and an absent tag is refused", t => {
  const root = scratch(t), origin = join(root, 'origin.git'), work = join(root, 'work');
  const git = (cwd, ...args) => {
    const run = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd, encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    return run.stdout.trim();
  };
  git(root, 'init', '-q', '--bare', origin);
  git(root, 'init', '-q', work);
  git(work, 'commit', '-q', '--allow-empty', '-m', 'first');
  const first = git(work, 'rev-parse', 'HEAD');
  git(work, 'commit', '-q', '--allow-empty', '-m', 'second');
  const second = git(work, 'rev-parse', 'HEAD');
  git(work, 'remote', 'add', 'origin', origin);
  git(work, 'tag', '-a', 'aweb-v1.2.3', '-m', 'release', first);
  git(work, 'tag', 'aweb-v1.2.4', second);
  git(work, 'push', '-q', origin, '--tags');
  const tagged = tag => spawnSync('bash', [TAG_COMMIT, tag], { cwd: work, encoding: 'utf8' });
  assert.equal(tagged('aweb-v1.2.3').stdout, `${first}\n`, 'an annotated tag names its commit');
  assert.equal(tagged('aweb-v1.2.4').stdout, `${second}\n`, 'a lightweight tag is its commit');
  // Moved on origin after this checkout was made.
  git(work, 'tag', '-f', '-a', 'aweb-v1.2.3', '-m', 'moved', second);
  git(work, 'push', '-q', '-f', origin, 'refs/tags/aweb-v1.2.3');
  git(work, 'tag', '-f', '-a', 'aweb-v1.2.3', '-m', 'release', first);
  assert.equal(tagged('aweb-v1.2.3').stdout, `${second}\n`, "origin's tag, not this checkout's");
  const absent = tagged('aweb-v9.9.9');
  assert.equal(absent.status, 1);
  assert.match(absent.stderr, /origin has no tag aweb-v9\.9\.9/);
  assert.equal(tagged('server-v1.2.3').status, 2);
});
