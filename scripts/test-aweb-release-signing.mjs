// The signed aweb release manifest: scripts/aweb-release-verify.cjs, the one
// verifier the installer carries; scripts/aweb-release-manifest.mjs, which
// writes and verifies the manifest; and scripts/generate-aweb-install-verifier.mjs,
// which puts the verifier and pins into the installer. Test keys stand in for
// the release keys; the release is a few small files.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const script = (name) => fileURLToPath(new URL(`./${name}`, import.meta.url));
const VERIFIER = script('aweb-release-verify.cjs'), PUBLISHER = script('aweb-release-manifest.mjs'), GENERATOR = script('generate-aweb-install-verifier.mjs');
const root = mkdtempSync(join(tmpdir(), 'aweb-release-signing-'));
after(() => rmSync(root, { recursive: true, force: true }));

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const keypair = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { privateKey, raw: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
};
const active = keypair(), successor = keypair(), stranger = keypair();
const COMMIT = 'a'.repeat(40);
const pinsFile = (name, pins) => { const file = join(root, `${name}.json`); writeFileSync(file, JSON.stringify(pins)); return file; };
const PINS = pinsFile('pins', { keys: { 'aweb-active': active.raw, 'aweb-successor': successor.raw }, minimum_version: '0.0.1' });
const canonical = (value) => {
  const sort = (v) => Array.isArray(v) ? v.map(sort) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(value)) + '\n';
};

let releases = 0;
// A release as the build leaves it (files, checksums.txt, manifest and
// statement), signed through the publisher.
function release({ version = '0.1.0', key = active, keyId = 'aweb-active' } = {}) {
  const dir = join(root, `release-${++releases}`);
  mkdirSync(dir);
  writeFileSync(join(dir, 'aweb-x.tar.gz'), `archive ${releases}`);
  writeFileSync(join(dir, 'build-receipt-x.json'), '{}\n');
  writeFileSync(join(dir, 'checksums.txt'), ['aweb-x.tar.gz', 'build-receipt-x.json'].map((n) => `${sha256(readFileSync(join(dir, n)))}  ${n}\n`).join(''));
  const created = spawnSync(process.execPath, [PUBLISHER, 'create', '--dir', dir, '--version', version, '--commit', COMMIT], { encoding: 'utf8' });
  assert.equal(created.status, 0, created.stderr);
  signWith(dir, key, keyId);
  return dir;
}
function signWith(dir, key, keyId, pins = PINS) {
  const raw = join(dir, '..', `raw-${releases}`);
  writeFileSync(raw, sign(null, readFileSync(join(dir, 'release-statement.txt')), key.privateKey));
  rmSync(join(dir, 'release-manifest.sig'), { force: true });
  return spawnSync(process.execPath, [PUBLISHER, 'attach-signature', '--dir', dir, '--key-id', keyId, '--raw-signature', raw, '--pins', pins], { encoding: 'utf8' });
}
// Replace the manifest or statement and sign the result, as a publisher bug
// or a forger holding the key would.
function resign(dir, { manifest, statement, key = active, keyId = 'aweb-active' }) {
  if (manifest !== undefined) writeFileSync(join(dir, 'release-manifest.json'), manifest);
  const bytes = readFileSync(join(dir, 'release-manifest.json'));
  writeFileSync(join(dir, 'release-statement.txt'), statement ?? `aweb-release-statement-v1\nversion=0.1.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(bytes)}\n`);
  return signWith(dir, key, keyId);
}
const envelope = (dir) => JSON.parse(readFileSync(join(dir, 'release-manifest.sig'), 'utf8'));
const verify = (dir, { version = '0.1.0', pins = PINS, mode = 'files', names = ['aweb-x.tar.gz', 'build-receipt-x.json'], node = [] } = {}) =>
  spawnSync(process.execPath, [...node, VERIFIER, '--pins', pins, mode, dir, version, ...names], { encoding: 'utf8' });
function refused(run, reason) {
  assert.equal(run.status, 1, `expected a refusal: ${run.stdout}${run.stderr}`);
  assert.match(run.stderr, reason);
}

test('a release signed by a pinned key verifies, with either the active or the successor key', () => {
  const dir = release();
  assert.equal(verify(dir).status, 0, verify(dir).stderr);
  assert.equal(verify(dir, { mode: 'authenticate', names: [] }).status, 0);
  const listed = spawnSync(process.execPath, [PUBLISHER, 'verify', '--dir', dir, '--version', '0.1.0', '--pins', PINS], { encoding: 'utf8' });
  assert.equal(listed.status, 0, listed.stderr);
  assert.equal(verify(release({ key: successor, keyId: 'aweb-successor' })).status, 0);
  // The canonical envelope the publisher writes.
  assert.deepEqual(Object.keys(envelope(dir)), ['key_id', 'signature', 'statement']);
  assert.equal(readFileSync(join(dir, 'release-manifest.sig'), 'utf8'), canonical(envelope(dir)));
});

test('a signature by another key, or a key id the installer does not pin, or no pins at all, is refused', () => {
  refused(verify(release({ key: stranger })), /not signed by pinned key aweb-active/);
  const unknown = release();
  writeFileSync(join(unknown, 'release-manifest.sig'), canonical({ ...envelope(unknown), key_id: 'aw-active' }));
  refused(verify(unknown), /signed with key "aw-active", which this installer does not pin/);
  refused(verify(release(), { pins: pinsFile('empty', { keys: {}, minimum_version: '0.0.0' }) }), /pins no release key/);
  // The publisher refuses to attach a signature that does not verify.
  const dir = release();
  refused(signWith(dir, stranger, 'aweb-active'), /not signed by pinned key/);
});

test('the signed statement decides: another schema, another version, a release below the minimum or a long statement is refused', () => {
  const dir = release();
  const bytes = readFileSync(join(dir, 'release-manifest.json'));
  // aw's statement, signed by a pinned key, is not aweb's.
  refused(resign(dir, { statement: `aw-release-statement-v1\nversion=0.1.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(bytes)}\n` }), /not an aweb-release-statement-v1 statement/);
  refused(verify(dir), /not an aweb-release-statement-v1 statement/);
  refused(verify(release(), { version: '0.1.1' }), /signed as aweb 0\.1\.0, not 0\.1\.1/);
  refused(verify(release({ version: '0.0.0' }), { version: '0.0.0' }), /aweb 0\.0\.0 is older than 0\.0\.1/);
  refused(verify(release({ version: '0.0.1-rc.1' }), { version: '0.0.1-rc.1' }), /older than 0\.0\.1/);
  const long = release();
  resign(long, { statement: `aweb-release-statement-v1\nversion=0.1.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(bytes)}\n${'x'.repeat(200)}\n` });
  refused(verify(long), /longer than 256 bytes/);
});

test('a manifest the statement does not sign, or that is not canonical, or names a path, is refused', () => {
  const tampered = release();
  writeFileSync(join(tampered, 'release-manifest.json'), readFileSync(join(tampered, 'release-manifest.json'), 'utf8').replace('"size":', '"size":1'));
  refused(verify(tampered), /not the manifest the release statement signs/);

  const manifest = JSON.parse(readFileSync(join(release(), 'release-manifest.json'), 'utf8'));
  const spaced = release();
  resign(spaced, { manifest: JSON.stringify(manifest, null, 1) + '\n' });
  refused(verify(spaced), /release-manifest\.json is not in canonical form/);
  const reordered = release();
  resign(reordered, { manifest: JSON.stringify({ version: manifest.version, schema: manifest.schema, source_commit: manifest.source_commit, artifacts: manifest.artifacts }) + '\n' });
  refused(verify(reordered), /not in canonical form/);
  const duplicated = release();
  resign(duplicated, { manifest: canonical(manifest).replace('"version":', '"version":"9.9.9","version":') });
  refused(verify(duplicated), /not in canonical form/);
  const path = release();
  resign(path, { manifest: canonical({ ...manifest, artifacts: { ...manifest.artifacts, '../aweb-x.tar.gz': manifest.artifacts['aweb-x.tar.gz'] } }) });
  refused(verify(path), /names the artifact "\.\.\/aweb-x\.tar\.gz"/);
  const schema = release();
  resign(schema, { manifest: canonical({ ...manifest, schema: 'aw-release-manifest-v1' }) });
  refused(verify(schema), /not an aweb-release-manifest-v1 manifest/);
});

test('a file or checksums.txt that does not match the signed manifest is refused', () => {
  const sums = release();
  writeFileSync(join(sums, 'checksums.txt'), `${'0'.repeat(64)}  aweb-x.tar.gz\n`);
  refused(verify(sums, { mode: 'authenticate', names: [] }), /checksums\.txt does not match the signed manifest/);
  const file = release();
  writeFileSync(join(file, 'aweb-x.tar.gz'), 'another archive');
  refused(verify(file), /aweb-x\.tar\.gz does not match the signed manifest/);
  refused(verify(release(), { names: ['aweb-y.tar.gz'] }), /no entry for aweb-y\.tar\.gz/);
});

test('an envelope that is not canonical, not strict base64, or not a 64-byte signature is refused', () => {
  const spaced = release();
  writeFileSync(join(spaced, 'release-manifest.sig'), JSON.stringify(envelope(spaced), null, 1) + '\n');
  refused(verify(spaced), /release-manifest\.sig is not in canonical form/);
  const loose = release();
  writeFileSync(join(loose, 'release-manifest.sig'), canonical({ ...envelope(loose), signature: envelope(loose).signature.replace(/=*$/, '') }));
  refused(verify(loose), /the signature is not strict base64/);
  const short = release();
  writeFileSync(join(short, 'release-manifest.sig'), canonical({ ...envelope(short), signature: Buffer.alloc(63).toString('base64') }));
  refused(verify(short), /the signature is 63 bytes, not 64/);
  const extra = release();
  writeFileSync(join(extra, 'release-manifest.sig'), canonical({ ...envelope(extra), comment: 'x' }));
  refused(verify(extra), /has the fields comment,key_id,signature,statement/);
});

test('a Node.js below the verifier\'s floor is refused with a message', () => {
  const old = join(root, 'old-node.cjs');
  writeFileSync(old, "Object.defineProperty(process.versions, 'node', { value: '14.21.3' });\n");
  refused(verify(release(), { node: ['-r', old] }), /needs Node\.js 16 or later; this is 14\.21\.3/);
});

test('the installer carries this verifier and these pins, and --check fails when they differ', () => {
  const check = (...args) => spawnSync(process.execPath, [GENERATOR, '--check', ...args], { encoding: 'utf8' });
  assert.equal(check().status, 0, check().stderr);
  refused(check('--pins', PINS), /does not carry the current verifier and pins/);
  const output = join(root, 'install-aweb.sh');
  assert.equal(spawnSync(process.execPath, [GENERATOR, '--pins', PINS, '--output', output]).status, 0);
  const installer = readFileSync(output, 'utf8');
  assert.match(installer, /const AWEB_RELEASE_PINS = \{"keys":\{"aweb-active":/);
  assert.ok(installer.includes(readFileSync(VERIFIER, 'utf8')), 'the installer does not carry the verifier verbatim');
  refused(spawnSync(process.execPath, [GENERATOR, '--check', '--pins', pinsFile('bad', { keys: { 'aweb-active': 'AAAA' }, minimum_version: '0.0.1' })], { encoding: 'utf8' }),
    /key aweb-active is not a base64 32-byte Ed25519 public key/);
  refused(spawnSync(process.execPath, [GENERATOR, '--check', '--pins', pinsFile('nofloor', { keys: {} })], { encoding: 'utf8' }), /not keys and minimum_version/);
});
