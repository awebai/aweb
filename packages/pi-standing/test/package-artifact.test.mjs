import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const packageRoot = fileURLToPath(new URL('../', import.meta.url));

// Inspect the actual npm artifact, not a mirror of the source manifest.
test('the standing edition packs its runtime alone: no skills, no aw, no runtime dependencies', () => {
  const destination = mkdtempSync(join(tmpdir(), 'aweb-pi-standing-pack-'));
  try {
    const [result] = JSON.parse(execFileSync('npm', [
      'pack', '--ignore-scripts', '--json', '--pack-destination', destination,
    ], { cwd: packageRoot, encoding: 'utf8' }));
    const archive = join(destination, result.filename);
    const manifest = JSON.parse(execFileSync('tar', ['-xOf', archive, 'package/package.json'], { encoding: 'utf8' }));
    const files = result.files.map(file => file.path);
    assert.equal(manifest.name, '@awebai/pi-standing');
    assert.deepEqual(manifest.pi.skills, []);
    assert.deepEqual(manifest.pi.extensions, ['./dist/index.js']);
    assert.ok(files.includes('dist/index.js'), 'build the runtime before testing its artifact');
    assert.ok(!files.some(path => path.startsWith('skills/')));
    assert.equal(manifest.dependencies, undefined);
  } finally {
    rmSync(destination, { recursive: true, force: true });
  }
});
