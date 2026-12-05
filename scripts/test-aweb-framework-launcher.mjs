// The private framework bundle's launcher, framework/aweb-framework
// (docs/design/aweb-cli.md section 2.8.1, The release layout), staged by the
// release packager and run as aweb runs it: the pinned interpreter with the
// launcher as its first argument, with no oats on PATH. Needs the framework's
// runtime closure installed (npm ci --omit=dev in framework/).
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { bundleDigest, stageClosure } from './framework-bundle.mjs';

const FRAMEWORK = fileURLToPath(new URL('../framework', import.meta.url));
const LAUNCHER = join(FRAMEWORK, 'aweb-framework');

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'aweb-framework-launcher-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function write(path, content, mode = 0o644) {
  writeFileSync(path, content, { flag: 'wx' });
  chmodSync(path, mode);
}

// A PATH whose only oats records that it ran.
function poisonedPath(root) {
  const bin = join(root, 'poisoned-bin');
  mkdirSync(bin);
  const ran = join(root, 'poisoned-oats-ran');
  write(join(bin, 'oats'), `#!/bin/sh\ntouch '${ran}'\nexit 97\n`, 0o755);
  return { path: bin, ran };
}

function packFiles() {
  const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: FRAMEWORK, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return JSON.parse(out)[0].files.map(file => ({ path: file.path }));
}

test('the staged launcher runs the bundle\'s own CLI on the pinned interpreter, with no oats on PATH', t => {
  const root = scratch(t);
  const out = join(root, 'framework');
  const receipt = stageClosure({
    source: FRAMEWORK, nodeModules: join(FRAMEWORK, 'node_modules'), launcher: LAUNCHER,
    launcherName: 'aweb-framework', files: packFiles(), target: `${process.platform}/${process.arch}`,
  }, out);
  assert.equal(receipt.launcher, 'aweb-framework');
  assert.equal(receipt.bundle_sha256, bundleDigest(out));
  assert.deepEqual(receipt.runtime_closure.map(entry => entry.name).sort(), ['croner', 'yaml']);
  assert.equal(readFileSync(join(out, 'aweb-framework'), 'utf8'), readFileSync(LAUNCHER, 'utf8'));

  const poisoned = poisonedPath(root);
  const cwd = join(root, 'elsewhere');
  mkdirSync(cwd);
  const run = spawnSync(process.execPath, [join(out, 'aweb-framework'), 'version', '--json'], {
    cwd, encoding: 'utf8', env: { PATH: poisoned.path, HOME: root },
  });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stderr, '');
  const answer = JSON.parse(run.stdout);
  const manifest = JSON.parse(readFileSync(join(FRAMEWORK, 'package.json'), 'utf8'));
  assert.equal(answer.name, manifest.name);
  assert.equal(answer.version, manifest.version);
  assert.equal(answer.version, receipt.runtime_version);
  assert.equal(existsSync(poisoned.ran), false, 'an oats from PATH ran');
});

// The launcher's own bytes, in a scope whose Node check refuses: the refusal
// is oats's two renderings, and the CLI is never imported.
test('the launcher refuses an unsupported Node before it imports the CLI', t => {
  const root = scratch(t);
  const scope = join(root, 'framework');
  for (const dir of [scope, join(scope, 'lib'), join(scope, 'bin')]) mkdirSync(dir);
  write(join(scope, 'package.json'), '{"type":"module"}\n');
  copyFileSync(LAUNCHER, join(scope, 'aweb-framework'));
  const failure = { schemaVersion: 1, ok: false, error: { code: 'E_NODE_UNSUPPORTED', message: 'oats needs Node.js ^22.13.0 || >=23.4.0; this is Node.js 20.0.0', details: { found: '20.0.0', range: '^22.13.0 || >=23.4.0' } } };
  write(join(scope, 'lib', 'node-version.mjs'), `export function nodeVersionFailure() { return ${JSON.stringify(failure)}; }\n`);
  const imported = join(root, 'imported');
  write(join(scope, 'bin', 'oats.mjs'), `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(imported)}, "x");\n`);

  const json = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version', '--json'], { encoding: 'utf8' });
  assert.equal(json.status, 1);
  assert.deepEqual(JSON.parse(json.stdout), failure);
  const human = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version'], { encoding: 'utf8' });
  assert.equal(human.status, 1);
  assert.equal(human.stdout, '');
  assert.equal(human.stderr, `${failure.error.message}\n`);
  assert.equal(existsSync(imported), false, 'the CLI was imported after the Node check refused');
});

// The neighbour: with a supported Node the same scope imports the CLI.
test('the launcher imports the CLI when the Node check passes', t => {
  const root = scratch(t);
  const scope = join(root, 'framework');
  for (const dir of [scope, join(scope, 'lib'), join(scope, 'bin')]) mkdirSync(dir);
  write(join(scope, 'package.json'), '{"type":"module"}\n');
  copyFileSync(LAUNCHER, join(scope, 'aweb-framework'));
  write(join(scope, 'lib', 'node-version.mjs'), 'export function nodeVersionFailure() { return null; }\n');
  const imported = join(root, 'imported');
  write(join(scope, 'bin', 'oats.mjs'), `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(imported)}, process.argv.slice(2).join(" "));\n`);
  const run = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version', '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(readFileSync(imported, 'utf8'), 'version --json');
});
