// The install page runs the installer it pins: docs/native-aweb-install.md
// downloads scripts/install-aweb.sh from one full commit and checks one
// SHA-256 before running it. That commit must be in this branch's history and
// its installer must have that digest. The page may pin an earlier reviewed
// installer than this tree's on purpose: a newer one goes on the page in its
// own change (an installer that refuses every release never does).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const PAGE = readFileSync(join(ROOT, 'docs', 'native-aweb-install.md'), 'utf8');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const pinnedCommit = () => /https:\/\/raw\.githubusercontent\.com\/awebai\/aweb\/([0-9a-f]{40})\/scripts\/install-aweb\.sh/.exec(PAGE)?.[1];

test('the install page pins the digest of an installer in this branch\'s history', () => {
  const urls = [...PAGE.matchAll(/https:\/\/raw\.githubusercontent\.com\/awebai\/aweb\/([^/\s]+)\/scripts\/install-aweb\.sh/g)].map(m => m[1]);
  assert.ok(urls.length > 0, 'the page downloads no installer');
  assert.deepEqual([...new Set(urls)].length, 1, `the page names more than one installer: ${urls}`);
  const [commit] = urls;
  assert.match(commit, /^[0-9a-f]{40}$/, `the installer is not pinned to a full commit: ${commit}`);
  const checks = [...PAGE.matchAll(/echo "([0-9a-f]{64})  install-aweb\.sh" \| (shasum -a 256|sha256sum) -c/g)];
  assert.deepEqual([...new Set(checks.map(m => m[2]))].sort(), ['sha256sum', 'shasum -a 256'], 'the page checks the installer on macOS and on Linux');
  const digests = checks.map(m => m[1]);
  assert.equal(new Set(digests).size, 1, 'the checks name different digests');

  const pinned = spawnSync('git', ['show', `${commit}:scripts/install-aweb.sh`], { cwd: ROOT, maxBuffer: 1 << 24 });
  assert.equal(pinned.status, 0, `the pinned commit ${commit} is not in this repository: ${pinned.stderr}`);
  assert.equal(sha256(pinned.stdout), digests[0], 'the page names another digest than its pinned installer has');
  const ancestor = spawnSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: ROOT });
  assert.equal(ancestor.status, 0, `the page pins ${commit}, which is not in this branch's history`);
});

// Each command block on the page, pasted into a shell: the installer runs
// only when the download succeeded and the checksum matched. A stand-in curl
// writes the chosen bytes, or fails; a stand-in sh records that the installer
// was run, and with which AWEB_VERSION.
test('the page\'s command blocks run the installer only after a successful download and a matching checksum', t => {
  const blocks = [...PAGE.matchAll(/```sh\n([\s\S]*?)```/g)].map(m => m[1]).filter(block => block.includes('install-aweb.sh'));
  assert.ok(blocks.length >= 2, 'the page has no install blocks');
  // The bytes the page pins, which the good download serves.
  const installer = spawnSync('git', ['show', `${pinnedCommit()}:scripts/install-aweb.sh`], { cwd: ROOT, maxBuffer: 1 << 24 }).stdout;
  assert.ok(installer.length > 0, 'the pinned installer could not be read');
  const root = mkdtempSync(join(tmpdir(), 'aweb-install-page-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'curl'), `#!/bin/sh
out=""; while [ $# -gt 0 ]; do case "$1" in -*o) out="$2"; shift 2 ;; *) shift ;; esac; done
[ -n "$FAKE_CURL_FAIL" ] && exit 22
cat "$FAKE_CURL_BYTES" > "$out"
`, { mode: 0o755 });
  writeFileSync(join(bin, 'sh'), `#!/bin/sh\necho "ran $1 AWEB_VERSION=\${AWEB_VERSION:-}" >> "$RECORD"\n`, { mode: 0o755 });
  const changed = join(root, 'changed');
  writeFileSync(changed, Buffer.concat([installer, Buffer.from('\n# changed\n')]));
  const good = join(root, 'good');
  writeFileSync(good, installer);

  let checked = 0;
  for (const [i, block] of blocks.entries()) {
    const tool = /\| (shasum -a 256|sha256sum) -c/.exec(block)?.[1].split(' ')[0];
    assert.ok(tool, `block ${i} checks nothing:\n${block}`);
    // The Linux blocks are for GNU coreutils' sha256sum, which reads the
    // check from standard input; macOS ships a BSD sha256sum that does not.
    const probe = tool === 'sha256sum' ? 'sha256sum --version 2>/dev/null | grep -q GNU' : `command -v ${tool}`;
    if (spawnSync('/bin/sh', ['-c', probe]).status !== 0) continue;
    checked++;
    const paste = (bytes, { fail = false, leftover = null } = {}) => {
      const dir = mkdtempSync(join(root, 'paste-'));
      if (leftover) writeFileSync(join(dir, 'install-aweb.sh'), readFileSync(leftover));
      const record = join(dir, 'record');
      const env = { PATH: `${bin}:${process.env.PATH}`, RECORD: record, FAKE_CURL_BYTES: bytes, ...(fail ? { FAKE_CURL_FAIL: '1' } : {}) };
      const run = spawnSync('/bin/sh', ['-c', block], { cwd: dir, env, encoding: 'utf8' });
      return { status: run.status, record: existsSync(record) ? readFileSync(record, 'utf8') : '' };
    };
    const version = /AWEB_VERSION=(\S+) sh install-aweb\.sh/.exec(block)?.[1] ?? '';
    const ok = paste(good);
    assert.equal(ok.status, 0, `block ${i}`);
    assert.equal(ok.record, `ran install-aweb.sh AWEB_VERSION=${version}\n`, `block ${i} did not run the installer`);
    for (const [why, run] of [
      ['a changed installer', paste(changed)],
      ['a failed download, with a good installer left on disk', paste(good, { fail: true, leftover: good })],
    ]) {
      assert.notEqual(run.status, 0, `block ${i}, ${why}: the block succeeded`);
      assert.equal(run.record, '', `block ${i}, ${why}: the installer ran:\n${block}`);
    }
  }
  assert.ok(checked >= 2, `only ${checked} blocks could be run here`);
});

// The page's attestation check names this repository, the workflow that attests every released file and the
// release's tag. That workflow attests in a job of its own, on the tag run only, before anything is drafted; the
// signing permissions are in no other job, so no job that runs a pull request's code holds them.
test('the page checks a release file against the release workflow and tag that attest it', () => {
  const line = /^gh attestation verify aweb-(\S+)-darwin-arm64\.tar\.gz --repo (\S+) --signer-workflow (\S+) --source-ref (\S+)$/m.exec(PAGE);
  assert.ok(line, 'the page has no gh attestation verify line');
  assert.equal(line[2], 'awebai/aweb');
  assert.equal(line[3], 'awebai/aweb/.github/workflows/aweb-release.yml');
  assert.equal(line[4], `refs/tags/aweb-v${line[1]}`, 'the source ref is not the file\'s release tag');
  const workflow = readFileSync(join(ROOT, '.github', 'workflows', 'aweb-release.yml'), 'utf8');
  const jobs = Object.fromEntries([...workflow.split('\njobs:\n')[1].matchAll(/^ {2}([a-z]+):\n([\s\S]*?)(?=^ {2}[a-z]+:\n|(?![\s\S]))/gm)].map(m => [m[1], m[2]]));
  assert.deepEqual(Object.keys(jobs), ['build', 'attest', 'publish']);
  for (const [name, body] of Object.entries(jobs)) {
    if (name !== 'attest') assert.doesNotMatch(body, /id-token|attestations:/, `${name} holds a signing permission`);
  }
  assert.doesNotMatch(workflow.split('\njobs:\n')[0], /id-token|attestations:/, 'the workflow grants a signing permission to every job');
  const attest = jobs.attest;
  assert.match(attest, /\n {4}if: github\.event_name == 'push'\n {4}needs: build\n/);
  assert.match(attest, /\n {6}id-token: write\n/);
  assert.match(attest, /\n {6}attestations: write\n/);
  assert.match(attest, /- uses: actions\/attest@v4\n {8}with:\n {10}subject-path: release\/\*\n/);
  assert.match(jobs.publish, /\n {4}needs: \[build, attest\]\n/, 'a release can be drafted before it is attested');
});
