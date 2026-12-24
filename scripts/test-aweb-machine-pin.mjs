// The machine guide runs the script it pins, and says what that script
// installs: docs/machine-install.md downloads scripts/aweb-machine.sh from one
// full commit and checks one SHA-256 before running it as root. That commit
// must be in this branch's history and its script must have that digest
// (scripts/test-aweb-install-pin.mjs holds the install page to the same). The
// guide may pin an earlier reviewed script than this tree's on purpose: a newer
// one goes on the guide in its own change.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { ROOT, blocks, gnuSha256sum, pagePin, pasting, pinnedScript } from './pinned-script.mjs';

const GUIDE = readFileSync(join(ROOT, 'docs', 'machine-install.md'), 'utf8');
// NAME=value at the start of a line of the script, as its pins are written.
const pin = (script, name) => new RegExp(`^${name}=(\\S+)$`, 'm').exec(script)?.[1];

test('the guide pins the digest of a script in this branch\'s history', () => {
  assert.deepEqual(pagePin(GUIDE, 'aweb-machine.sh').tools, ['sha256sum'], 'the guide checks the script as Ubuntu does');
});

// The guide's install block, pasted into a shell: the script runs, as root,
// only when the download succeeded and the checksum matched. The stand-in
// sudo records what it was asked to run.
test('the guide\'s install block runs the script only after a successful download and a matching checksum', t => {
  if (!gnuSha256sum()) {
    t.skip('needs GNU sha256sum on PATH, as Ubuntu has it');
    return;
  }
  const install = blocks(GUIDE, 'raw.githubusercontent.com');
  assert.equal(install.length, 1, 'the guide has one block that downloads the script');
  const holds = pasting(t, 'aweb-machine.sh', pagePin(GUIDE, 'aweb-machine.sh').bytes, { name: 'sudo', echo: 'sudo $*' });
  holds(install[0], 'sudo bash aweb-machine.sh\n', 'the install block');
});

// The script installs aweb with the installer the install page pins, and
// that installer checks the release it downloads. The commit must be in this
// branch's history and its installer must have the digest the script checks.
test('the script pins the digest of an aweb installer in this branch\'s history', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'aweb-machine.sh'), 'utf8');
  pinnedScript('install-aweb.sh', pin(script, 'AWEB_INSTALLER_COMMIT'), pin(script, 'AWEB_INSTALLER_SHA256'));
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
  const script = pagePin(GUIDE, 'aweb-machine.sh').bytes.toString();
  for (const [label, name] of [['Node.js', 'NODE'], ['aweb', 'AWEB'], ['Claude Code', 'CLAUDE'], ['Codex', 'CODEX'], ['pi', 'PI'], ['opencode', 'OPENCODE']]) {
    const row = new RegExp(`^\\| ${label} \\| (\\S+) \\|`, 'm').exec(GUIDE);
    assert.ok(row, `the guide's table has no row for ${label}`);
    assert.equal(row[1], pin(script, `${name}_VERSION`), `the guide names another ${label} than its pinned script installs`);
  }
});
