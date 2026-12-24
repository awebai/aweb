// What a page that downloads a script of this repository and runs it is held
// to, once, for every such page: the script is named by one full commit of
// this branch's history and by the SHA-256 it has there, and the page's
// command runs it only when the download succeeded and that digest matched.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('..', import.meta.url));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const escaped = text => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The bytes scripts/NAME has at a commit, which must be a full commit of this
// branch's history where the script has that digest.
export function pinnedScript(name, commit, digest) {
  assert.match(commit ?? '', /^[0-9a-f]{40}$/, `${name} is not pinned to a full commit: ${commit}`);
  const pinned = spawnSync('git', ['show', `${commit}:scripts/${name}`], { cwd: ROOT, maxBuffer: 1 << 24 });
  assert.equal(pinned.status, 0, `the pinned commit ${commit} is not in this repository: ${pinned.stderr}`);
  assert.equal(sha256(pinned.stdout), digest, `${name} at ${commit} has another digest than the one pinned`);
  const ancestor = spawnSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: ROOT });
  assert.equal(ancestor.status, 0, `${commit} is not in this branch's history`);
  return pinned.stdout;
}

// The one commit and the one digest a page names for scripts/NAME, the tools
// its commands check the digest with, and the script's bytes at that commit.
export function pagePin(page, name) {
  const file = escaped(name);
  const commits = [...page.matchAll(new RegExp(`https://raw\\.githubusercontent\\.com/awebai/aweb/([^/\\s]+)/scripts/${file}`, 'g'))].map(m => m[1]);
  assert.ok(commits.length > 0, `the page downloads no ${name}`);
  assert.equal(new Set(commits).size, 1, `the page names more than one ${name}: ${commits}`);
  const checks = [...page.matchAll(new RegExp(`echo "([0-9a-f]{64})  ${file}" \\| (shasum -a 256|sha256sum) -c`, 'g'))];
  assert.ok(checks.length > 0, `the page checks no digest of ${name}`);
  assert.equal(new Set(checks.map(m => m[1])).size, 1, 'the checks name different digests');
  const [commit] = commits, digest = checks[0][1];
  return { commit, digest, tools: [...new Set(checks.map(m => m[2]))].sort(), bytes: pinnedScript(name, commit, digest) };
}

// The page's command blocks that contain a text.
export const blocks = (page, containing) => [...page.matchAll(/```sh\n([\s\S]*?)```/g)].map(m => m[1]).filter(block => block.includes(containing));

// A place to paste a page's block into a shell, with a stand-in curl that
// writes the chosen bytes or fails, and a stand-in for the command that would
// run the script, which records its arguments instead (`standIn` is its name
// and what it echoes). paste answers the block's exit and that record.
export function pasting(t, name, bytes, standIn) {
  const root = mkdtempSync(join(tmpdir(), 'aweb-pinned-script-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'curl'), `#!/bin/sh
out=""; while [ $# -gt 0 ]; do case "$1" in -*o) out="$2"; shift 2 ;; *) shift ;; esac; done
[ -n "$FAKE_CURL_FAIL" ] && exit 22
cat "$FAKE_CURL_BYTES" > "$out"
`, { mode: 0o755 });
  writeFileSync(join(bin, standIn.name), `#!/bin/sh\necho "${standIn.echo}" >> "$RECORD"\n`, { mode: 0o755 });
  const good = join(root, 'good'), changed = join(root, 'changed');
  writeFileSync(good, bytes);
  writeFileSync(changed, Buffer.concat([bytes, Buffer.from('\n# changed\n')]));
  const paste = (block, served, { fail = false, leftover = null } = {}) => {
    const dir = mkdtempSync(join(root, 'paste-'));
    if (leftover) writeFileSync(join(dir, name), readFileSync(leftover));
    const record = join(dir, 'record');
    const env = { PATH: `${bin}:${process.env.PATH}`, RECORD: record, FAKE_CURL_BYTES: served, ...(fail ? { FAKE_CURL_FAIL: '1' } : {}) };
    const run = spawnSync('/bin/sh', ['-c', block], { cwd: dir, env, encoding: 'utf8' });
    return { status: run.status, record: existsSync(record) ? readFileSync(record, 'utf8') : '' };
  };
  // What every block is held to: it runs the script when the download is the
  // pinned one, and not when it was changed or failed with a good one on disk.
  const holds = (block, ran, label) => {
    const ok = paste(block, good);
    assert.equal(ok.status, 0, label);
    assert.equal(ok.record, ran, `${label}: the block did not run the script`);
    for (const [why, run] of [
      ['a changed script', paste(block, changed)],
      ['a failed download, with a good script left on disk', paste(block, good, { fail: true, leftover: good })],
    ]) {
      assert.notEqual(run.status, 0, `${label}, ${why}: the block succeeded`);
      assert.equal(run.record, '', `${label}, ${why}: the script ran:\n${block}`);
    }
  };
  return holds;
}

// Whether GNU coreutils' sha256sum is on PATH: it reads the check from
// standard input, and macOS ships a BSD sha256sum that does not.
export const gnuSha256sum = () => spawnSync('/bin/sh', ['-c', 'sha256sum --version 2>/dev/null | grep -q GNU']).status === 0;
