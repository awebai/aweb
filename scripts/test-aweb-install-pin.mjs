// The install page runs the installer it pins: docs/native-aweb-install.md
// downloads scripts/install-aweb.sh from one full commit and checks one
// SHA-256 before running it. That commit's installer must be this tree's,
// byte for byte, with that digest. A change to the installer therefore needs
// a following commit that pins it, before the head passes.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const PAGE = readFileSync(join(ROOT, 'docs', 'native-aweb-install.md'), 'utf8');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

test('the install page pins the commit and digest of this tree\'s installer', () => {
  const urls = [...PAGE.matchAll(/https:\/\/raw\.githubusercontent\.com\/awebai\/aweb\/([^/\s]+)\/scripts\/install-aweb\.sh/g)].map(m => m[1]);
  assert.ok(urls.length > 0, 'the page downloads no installer');
  assert.deepEqual([...new Set(urls)].length, 1, `the page names more than one installer: ${urls}`);
  const [commit] = urls;
  assert.match(commit, /^[0-9a-f]{40}$/, `the installer is not pinned to a full commit: ${commit}`);
  const digests = [...PAGE.matchAll(/echo "([0-9a-f]{64})  install-aweb\.sh" \| (?:shasum -a 256|sha256sum) -c/g)].map(m => m[1]);
  assert.equal(digests.length, 2, 'the page checks the installer on macOS and on Linux');
  assert.equal(new Set(digests).size, 1, 'the two checks name different digests');

  const pinned = spawnSync('git', ['show', `${commit}:scripts/install-aweb.sh`], { cwd: ROOT, maxBuffer: 1 << 24 });
  assert.equal(pinned.status, 0, `the pinned commit ${commit} is not in this repository: ${pinned.stderr}`);
  assert.equal(sha256(pinned.stdout), digests[0], 'the page names another digest than its pinned installer has');
  assert.equal(sha256(pinned.stdout), sha256(readFileSync(join(ROOT, 'scripts', 'install-aweb.sh'))),
    `the page pins ${commit}, whose installer is not this tree's; pin the commit that last changed scripts/install-aweb.sh`);
});
