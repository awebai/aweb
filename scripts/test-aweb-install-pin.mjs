// The install page runs the installer it pins: docs/native-aweb-install.md
// downloads scripts/install-aweb.sh from one full commit and checks one
// SHA-256 before running it. That commit must be in this branch's history and
// its installer must have that digest. The page may pin an earlier reviewed
// installer than this tree's on purpose: a newer one goes on the page in its
// own change (an installer that refuses every release never does).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { ROOT, blocks, gnuSha256sum, pagePin, pasting } from './pinned-script.mjs';

const PAGE = readFileSync(join(ROOT, 'docs', 'native-aweb-install.md'), 'utf8');

test('the install page pins the digest of an installer in this branch\'s history', () => {
  assert.deepEqual(pagePin(PAGE, 'install-aweb.sh').tools, ['sha256sum', 'shasum -a 256'], 'the page checks the installer on macOS and on Linux');
});

// Each command block on the page, pasted into a shell: the installer runs
// only when the download succeeded and the checksum matched. The stand-in sh
// records that the installer was run, and with which AWEB_VERSION.
test('the page\'s command blocks run the installer only after a successful download and a matching checksum', t => {
  const install = blocks(PAGE, 'install-aweb.sh');
  assert.ok(install.length >= 2, 'the page has no install blocks');
  const holds = pasting(t, 'install-aweb.sh', pagePin(PAGE, 'install-aweb.sh').bytes, { name: 'sh', echo: 'ran $1 AWEB_VERSION=${AWEB_VERSION:-}' });
  let checked = 0;
  for (const [i, block] of install.entries()) {
    const tool = /\| (shasum -a 256|sha256sum) -c/.exec(block)?.[1].split(' ')[0];
    assert.ok(tool, `block ${i} checks nothing:\n${block}`);
    // The Linux blocks are for GNU coreutils' sha256sum.
    if (!(tool === 'sha256sum' ? gnuSha256sum() : spawnSync('/bin/sh', ['-c', `command -v ${tool}`]).status === 0)) continue;
    checked++;
    const version = /AWEB_VERSION=(\S+) sh install-aweb\.sh/.exec(block)?.[1] ?? '';
    holds(block, `ran install-aweb.sh AWEB_VERSION=${version}\n`, `block ${i}`);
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
