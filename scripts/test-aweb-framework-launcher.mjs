// The private framework bundle's launcher, framework/aweb-framework
// (docs/design/aweb-cli.md section 2.8.1, The release layout), staged by the
// release packager and run as aweb runs it: the pinned interpreter with the
// launcher as its first argument, with no oats on PATH. Needs the framework's
// runtime closure installed (npm ci --omit=dev in framework/).
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

  // In the kernel the staged launcher started, read at its exit: it is under
  // the pair, and its interpreter for every Node child is the one running it,
  // even with a link to that same file first on PATH, with no warning.
  const links = join(root, 'links');
  mkdirSync(links);
  symlinkSync(process.execPath, join(links, 'node'));
  const report = join(root, 'kernel-node.json');
  const probe = join(root, 'probe.mjs');
  write(probe, [
    'import { writeFileSync } from "node:fs";',
    `import { isFrameworkPair } from ${JSON.stringify(pathToFileURL(join(out, 'lib', 'framework-pair.mjs')).href)};`,
    `import { kernelNode } from ${JSON.stringify(pathToFileURL(join(out, 'lib', 'stable-node.mjs')).href)};`,
    `process.on("exit", () => writeFileSync(${JSON.stringify(report)}, JSON.stringify({ pair: isFrameworkPair(), kernel: kernelNode() })));`,
  ].join('\n') + '\n');
  const probed = spawnSync(process.execPath, ['--import', pathToFileURL(probe).href, join(out, 'aweb-framework'), 'version', '--json'], {
    cwd, encoding: 'utf8', env: { PATH: `${links}:${poisoned.path}`, HOME: root },
  });
  assert.equal(probed.status, 0, probed.stderr);
  assert.deepEqual(JSON.parse(readFileSync(report, 'utf8')), { pair: true, kernel: { node: process.execPath } });
});

// A scope holding the launcher's own bytes and the bundle's real pair flag,
// with a stand-in CLI that records whether it was started under the pair.
function pairScope(root) {
  const scope = join(root, 'framework');
  for (const dir of [scope, join(scope, 'lib'), join(scope, 'bin')]) mkdirSync(dir);
  write(join(scope, 'package.json'), '{"type":"module"}\n');
  copyFileSync(LAUNCHER, join(scope, 'aweb-framework'));
  copyFileSync(join(FRAMEWORK, 'lib', 'framework-pair.mjs'), join(scope, 'lib', 'framework-pair.mjs'));
  const seen = join(root, 'seen');
  write(join(scope, 'bin', 'oats.mjs'), `import { writeFileSync } from "node:fs";\nimport { isFrameworkPair } from "../lib/framework-pair.mjs";\nwriteFileSync(${JSON.stringify(seen)}, JSON.stringify({ pair: isFrameworkPair(), argv: process.argv.slice(2) }));\n`);
  return { scope, seen };
}

// The launcher enters the pair before it imports the CLI, and hands the CLI
// its arguments unchanged.
test('the launcher marks the pair, then imports the CLI with its arguments', t => {
  const root = scratch(t);
  const { scope, seen } = pairScope(root);
  const run = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version', '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(readFileSync(seen, 'utf8')), { pair: true, argv: ['version', '--json'] });
});

// The neighbour: the same CLI started directly, not through the launcher, is
// not under the pair.
test('the CLI started without the launcher is not under the pair', t => {
  const root = scratch(t);
  const { scope, seen } = pairScope(root);
  const run = spawnSync(process.execPath, [join(scope, 'bin', 'oats.mjs'), 'version'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(readFileSync(seen, 'utf8')), { pair: false, argv: ['version'] });
});

// Through the launcher, an unsupported Node is refused by the real CLI's own
// check before it loads any other framework module: the launcher adds no check
// of its own and hides none. The scope holds the real launcher, pair flag and
// bin/oats.mjs, and a node-version.mjs that refuses; any module the CLI loaded
// after its check would be missing here.
test('through the launcher, the real CLI refuses an unsupported Node with E_NODE_UNSUPPORTED', t => {
  const root = scratch(t);
  const scope = join(root, 'framework');
  for (const dir of [scope, join(scope, 'lib'), join(scope, 'bin')]) mkdirSync(dir);
  write(join(scope, 'package.json'), '{"type":"module"}\n');
  copyFileSync(LAUNCHER, join(scope, 'aweb-framework'));
  copyFileSync(join(FRAMEWORK, 'lib', 'framework-pair.mjs'), join(scope, 'lib', 'framework-pair.mjs'));
  copyFileSync(join(FRAMEWORK, 'bin', 'oats.mjs'), join(scope, 'bin', 'oats.mjs'));
  const failure = { schemaVersion: 1, ok: false, error: { code: 'E_NODE_UNSUPPORTED', message: 'oats needs Node.js ^22.13.0 || >=23.4.0; this is Node.js 20.0.0', details: { found: '20.0.0', range: '^22.13.0 || >=23.4.0' } } };
  write(join(scope, 'lib', 'node-version.mjs'), `export function nodeVersionFailure() { return ${JSON.stringify(failure)}; }\n`);

  const json = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version', '--json'], { encoding: 'utf8' });
  assert.equal(json.status, 1, json.stderr);
  assert.deepEqual(JSON.parse(json.stdout), failure);
  const human = spawnSync(process.execPath, [join(scope, 'aweb-framework'), 'version'], { encoding: 'utf8' });
  assert.equal(human.status, 1);
  assert.equal(human.stdout, '');
  assert.equal(human.stderr, `${failure.error.message}\n`);
});
