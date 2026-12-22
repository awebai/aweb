// The machine guide runs the script it pins, and says what that script
// installs: docs/machine-install.md downloads scripts/aweb-machine.sh from one
// full commit and checks one SHA-256 before running it as root. That commit
// must be in this branch's history and its script must have that digest
// (scripts/test-aweb-install-pin.mjs holds the install page to the same). The
// guide may pin an earlier reviewed script than this tree's on purpose: a newer
// one goes on the guide in its own change.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const GUIDE = readFileSync(join(ROOT, 'docs', 'machine-install.md'), 'utf8');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const show = spec => spawnSync('git', ['show', spec], { cwd: ROOT, maxBuffer: 1 << 24 });
const pinnedCommit = () => /https:\/\/raw\.githubusercontent\.com\/awebai\/aweb\/([0-9a-f]{40})\/scripts\/aweb-machine\.sh/.exec(GUIDE)?.[1];
const pinnedScript = () => show(`${pinnedCommit()}:scripts/aweb-machine.sh`).stdout;
// NAME=value at the start of a line of the script, as its pins are written.
const pin = (script, name) => new RegExp(`^${name}=(\\S+)$`, 'm').exec(script)?.[1];

test('the guide pins the digest of a script in this branch\'s history', () => {
  const urls = [...GUIDE.matchAll(/https:\/\/raw\.githubusercontent\.com\/awebai\/aweb\/([^/\s]+)\/scripts\/aweb-machine\.sh/g)].map(m => m[1]);
  assert.ok(urls.length > 0, 'the guide downloads no script');
  assert.equal(new Set(urls).size, 1, `the guide names more than one script: ${urls}`);
  const [commit] = urls;
  assert.match(commit, /^[0-9a-f]{40}$/, `the script is not pinned to a full commit: ${commit}`);
  const digests = [...GUIDE.matchAll(/echo "([0-9a-f]{64})  aweb-machine\.sh" \| sha256sum -c/g)].map(m => m[1]);
  assert.ok(digests.length > 0, 'the guide checks no digest');
  assert.equal(new Set(digests).size, 1, 'the checks name different digests');

  const pinned = show(`${commit}:scripts/aweb-machine.sh`);
  assert.equal(pinned.status, 0, `the pinned commit ${commit} is not in this repository: ${pinned.stderr}`);
  assert.equal(sha256(pinned.stdout), digests[0], 'the guide names another digest than its pinned script has');
  const ancestor = spawnSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: ROOT });
  assert.equal(ancestor.status, 0, `the guide pins ${commit}, which is not in this branch's history`);
});

// The guide's install block, pasted into a shell: the script runs, as root,
// only when the download succeeded and the checksum matched. A stand-in curl
// writes the chosen bytes, or fails; a stand-in sudo records what it was asked
// to run. The block is for GNU coreutils' sha256sum, as Ubuntu has it.
test('the guide\'s install block runs the script only after a successful download and a matching checksum', t => {
  if (spawnSync('/bin/sh', ['-c', 'sha256sum --version 2>/dev/null | grep -q GNU']).status !== 0) {
    t.skip('needs GNU sha256sum on PATH, as Ubuntu has it');
    return;
  }
  const blocks = [...GUIDE.matchAll(/```sh\n([\s\S]*?)```/g)].map(m => m[1]).filter(block => block.includes('raw.githubusercontent.com'));
  assert.equal(blocks.length, 1, 'the guide has one block that downloads the script');
  const [block] = blocks;
  const script = pinnedScript();
  assert.ok(script.length > 0, 'the pinned script could not be read');
  const root = mkdtempSync(join(tmpdir(), 'aweb-machine-guide-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'curl'), `#!/bin/sh
out=""; while [ $# -gt 0 ]; do case "$1" in -*o) out="$2"; shift 2 ;; *) shift ;; esac; done
[ -n "$FAKE_CURL_FAIL" ] && exit 22
cat "$FAKE_CURL_BYTES" > "$out"
`, { mode: 0o755 });
  writeFileSync(join(bin, 'sudo'), '#!/bin/sh\necho "sudo $*" >> "$RECORD"\n', { mode: 0o755 });
  const good = join(root, 'good');
  writeFileSync(good, script);
  const changed = join(root, 'changed');
  writeFileSync(changed, Buffer.concat([script, Buffer.from('\n# changed\n')]));

  const paste = (bytes, { fail = false, leftover = null } = {}) => {
    const dir = mkdtempSync(join(root, 'paste-'));
    if (leftover) writeFileSync(join(dir, 'aweb-machine.sh'), readFileSync(leftover));
    const record = join(dir, 'record');
    const env = { PATH: `${bin}:${process.env.PATH}`, RECORD: record, FAKE_CURL_BYTES: bytes, ...(fail ? { FAKE_CURL_FAIL: '1' } : {}) };
    const run = spawnSync('/bin/sh', ['-c', block], { cwd: dir, env, encoding: 'utf8' });
    return { status: run.status, record: existsSync(record) ? readFileSync(record, 'utf8') : '' };
  };
  const ok = paste(good);
  assert.equal(ok.status, 0);
  assert.equal(ok.record, 'sudo bash aweb-machine.sh\n', 'the block did not run the script as root');
  for (const [why, run] of [
    ['a changed script', paste(changed)],
    ['a failed download, with a good script left on disk', paste(good, { fail: true, leftover: good })],
  ]) {
    assert.notEqual(run.status, 0, `${why}: the block succeeded`);
    assert.equal(run.record, '', `${why}: the script ran`);
  }
});

// The script installs aweb with the installer the install page pins, and
// that installer checks the release it downloads. The commit must be in this
// branch's history and its installer must have the digest the script checks.
test('the script pins the digest of an aweb installer in this branch\'s history', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'aweb-machine.sh'), 'utf8');
  const commit = pin(script, 'AWEB_INSTALLER_COMMIT'), digest = pin(script, 'AWEB_INSTALLER_SHA256');
  assert.match(commit ?? '', /^[0-9a-f]{40}$/, 'the aweb installer is not pinned to a full commit');
  const installer = show(`${commit}:scripts/install-aweb.sh`);
  assert.equal(installer.status, 0, `the pinned commit ${commit} is not in this repository: ${installer.stderr}`);
  assert.equal(sha256(installer.stdout), digest, 'the script checks another digest than its pinned installer has');
  assert.equal(spawnSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: ROOT }).status, 0, `${commit} is not in this branch's history`);
  assert.match(pin(script, 'AWEB_VERSION') ?? '', /^\d+\.\d+\.\d+$/, 'the script names no aweb release');
});

// Every download has a version and a digest for both machines the script
// accepts, and nothing it runs is fetched without one.
test('every download the script makes is pinned for x86-64 and arm64', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'aweb-machine.sh'), 'utf8');
  for (const name of ['NODE', 'CLAUDE', 'CODEX', 'PI', 'OPENCODE']) {
    assert.match(pin(script, `${name}_VERSION`) ?? '', /^\d+\.\d+\.\d+$/, `${name}_VERSION`);
    const digests = ['x64', 'arm64'].map(arch => pin(script, `${name}_SHA256_${arch}`));
    for (const digest of digests) assert.match(digest ?? '', /^[0-9a-f]{64}$/, `${name} has no digest for each machine`);
    assert.notEqual(digests[0], digests[1], `${name} names one digest for two machines`);
  }
  assert.equal(spawnSync('bash', ['-n', join(ROOT, 'scripts', 'aweb-machine.sh')]).status, 0, 'the script is not valid bash');
  assert.doesNotMatch(script, /\|\s*(sudo\s+)?(ba)?sh\b/, 'the script pipes something into a shell');
});

// The guide's table of what the script installs is read from the script it
// pins, so the two cannot drift apart.
test('the guide names the versions its pinned script installs', () => {
  const script = pinnedScript().toString();
  for (const [label, name] of [['Node.js', 'NODE'], ['aweb', 'AWEB'], ['Claude Code', 'CLAUDE'], ['Codex', 'CODEX'], ['pi', 'PI'], ['opencode', 'OPENCODE']]) {
    const row = new RegExp(`^\\| ${label} \\| (\\S+) \\|`, 'm').exec(GUIDE);
    assert.ok(row, `the guide's table has no row for ${label}`);
    assert.equal(row[1], pin(script, `${name}_VERSION`), `the guide names another ${label} than its pinned script installs`);
  }
});
