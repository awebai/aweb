// The signed aweb release manifest: scripts/aweb-release-verify.cjs, the one
// verifier the installer carries; scripts/aweb-release-manifest.mjs, which
// writes and verifies the manifest; and scripts/generate-aweb-install-verifier.mjs,
// which puts the verifier and pins into the installer. Test keys stand in for
// the release keys; the release is a few small files at a real commit, whose
// tag is on a local origin; a local HTTPS server serves it for readback.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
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
// A repository with two commits whose origin tags aweb-v0.1.0 at the first
// (COMMIT) and aweb-v0.2.0 at the second, so a release of 0.2.0 at COMMIT
// meets a tag that names another commit.
const git = (cwd, ...args) => {
  const run = spawnSync('git', ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', ...args], { cwd, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.trim();
};
const checkout = join(root, 'checkout'), origin = join(root, 'origin.git');
mkdirSync(checkout);
git(root, 'init', '-q', '--bare', origin);
git(checkout, 'init', '-q');
git(checkout, 'commit', '-q', '--allow-empty', '-m', 'first');
const COMMIT = git(checkout, 'rev-parse', 'HEAD');
git(checkout, 'commit', '-q', '--allow-empty', '-m', 'second');
const LATER = git(checkout, 'rev-parse', 'HEAD');
git(checkout, 'tag', 'aweb-v0.1.0', COMMIT);
git(checkout, 'tag', 'aweb-v0.2.0', LATER);
git(checkout, 'remote', 'add', 'origin', origin);
git(checkout, 'push', '-q', 'origin', '--tags');
// The publisher, run from the checkout so its tag checks read that origin.
const publisher = (args, env = {}) => spawnSync(process.execPath, [PUBLISHER, ...args],
  { cwd: checkout, encoding: 'utf8', env: { ...process.env, ...env } });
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
  const created = publisher(['create', '--dir', dir, '--version', version, '--commit', COMMIT]);
  assert.equal(created.status, 0, created.stderr);
  signWith(dir, key, keyId);
  return dir;
}
// The envelope a signer writes, whether or not the release then verifies.
function signWith(dir, key, keyId) {
  const statement = readFileSync(join(dir, 'release-statement.txt'));
  writeFileSync(join(dir, 'release-manifest.sig'), canonical({
    key_id: keyId, signature: sign(null, statement, key.privateKey).toString('base64'), statement: statement.toString('base64'),
  }));
}
// The publisher's attach-signature, with a raw signature by key.
function attach(dir, key, keyId) {
  const raw = join(root, `raw-${releases}-${keyId}`);
  writeFileSync(raw, sign(null, readFileSync(join(dir, 'release-statement.txt')), key.privateKey));
  return publisher(['attach-signature', '--dir', dir, '--key-id', keyId, '--raw-signature', raw, '--pins', PINS]);
}
// Replace the manifest or statement and sign the result, as a publisher bug
// or a forger holding the key would.
function resign(dir, { manifest, statement, key = active, keyId = 'aweb-active' }) {
  if (manifest !== undefined) writeFileSync(join(dir, 'release-manifest.json'), manifest);
  const bytes = readFileSync(join(dir, 'release-manifest.json'));
  writeFileSync(join(dir, 'release-statement.txt'), statement ?? `aweb-release-statement-v1\nversion=0.1.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(bytes)}\n`);
  signWith(dir, key, keyId);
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
  const listed = publisher(['verify', '--dir', dir, '--version', '0.1.0', '--commit', COMMIT, '--pins', PINS]);
  assert.equal(listed.status, 0, listed.stderr);
  refused(publisher(['verify', '--dir', dir, '--version', '0.1.0', '--commit', LATER, '--pins', PINS]), /signed at [0-9a-f]{40}, not [0-9a-f]{40}/);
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
  // The publisher writes the envelope only once it verifies: a bad signature
  // leaves none behind, and the good one then attaches.
  const dir = release();
  rmSync(join(dir, 'release-manifest.sig'));
  refused(attach(dir, stranger, 'aweb-active'), /not signed by pinned key/);
  assert.equal(existsSync(join(dir, 'release-manifest.sig')), false, 'a refused signature left release-manifest.sig');
  const attached = attach(dir, active, 'aweb-active');
  assert.equal(attached.status, 0, attached.stderr);
  assert.equal(verify(dir).status, 0);
  refused(attach(dir, active, 'aweb-active'), /already holds release-manifest\.sig/);
});

test('the signed statement decides: another schema, another version, a release below the minimum or a long statement is refused', () => {
  const dir = release();
  const bytes = readFileSync(join(dir, 'release-manifest.json'));
  // aw's statement, signed by a pinned key, is not aweb's.
  resign(dir, { statement: `aw-release-statement-v1\nversion=0.1.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(bytes)}\n` });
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

// A local HTTPS server for readback: it serves root/served/NAME/FILE and
// logs each requested path, one per line.
let server, base, ca;
const served = join(root, 'served'), requests = join(root, 'requests.log');
before(async () => {
  mkdirSync(served);
  writeFileSync(requests, '');
  ca = join(root, 'cert.pem');
  const key = join(root, 'key.pem');
  const cert = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', ca], { encoding: 'utf8' });
  assert.equal(cert.status, 0, cert.stderr);
  server = spawn(process.execPath, ['-e', `
const https = require('https'), fs = require('fs'), path = require('path');
const [root, key, cert, log] = process.argv.slice(1);
https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
  fs.appendFileSync(log, req.url + '\\n');
  const file = path.join(root, decodeURIComponent(new URL(req.url, 'https://x').pathname));
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  res.writeHead(200); res.end(fs.readFileSync(file));
}).listen(0, '127.0.0.1', function () { console.log(this.address().port); });
`, served, key, ca, requests], { stdio: ['ignore', 'pipe', 'inherit'] });
  const port = await new Promise((resolve, reject) => {
    server.stdout.once('data', (data) => resolve(String(data).trim()));
    server.once('exit', (code) => reject(new Error(`the release server stopped: ${code}`)));
  });
  base = `https://127.0.0.1:${port}`;
});
after(() => server?.kill());

// Read the release in dir back from the server, as name, with its own TMPDIR;
// returns the run, the paths it requested and what it left in TMPDIR.
function readback(dir, name, { version = '0.1.0', commit = COMMIT } = {}) {
  cpSync(dir, join(served, name), { recursive: true });
  const scratch = mkdtempSync(join(root, 'tmp-'));
  const before = readFileSync(requests, 'utf8').length;
  const run = publisher(['readback', '--url', `${base}/${name}`, '--version', version, '--commit', commit, '--pins', PINS],
    { NODE_EXTRA_CA_CERTS: ca, TMPDIR: scratch });
  const asked = readFileSync(requests, 'utf8').slice(before).split('\n').filter(Boolean).map((path) => path.replace(`/${name}/`, ''));
  return { ...run, asked, left: readdirSync(scratch) };
}

test('readback authenticates the signed metadata before it asks for any file, and leaves nothing behind', () => {
  const good = readback(release(), 'good');
  assert.equal(good.status, 0, good.stderr);
  assert.deepEqual(good.asked.slice(0, 3), ['release-manifest.json', 'release-manifest.sig', 'checksums.txt']);
  assert.deepEqual(good.asked.slice(3).sort(), ['aweb-x.tar.gz', 'build-receipt-x.json']);
  assert.deepEqual(good.left, []);

  // Another key's signature: refused on the metadata, no file asked for.
  const forged = readback(release({ key: stranger }), 'forged');
  refused(forged, /not signed by pinned key aweb-active/);
  assert.deepEqual(forged.asked, ['release-manifest.json', 'release-manifest.sig', 'checksums.txt']);
  assert.deepEqual(forged.left, [], 'a refused readback left its scratch directory');

  // A manifest naming a path, signed: the verifier refuses it before any
  // request is made for that name.
  const pathDir = release();
  const manifest = JSON.parse(readFileSync(join(pathDir, 'release-manifest.json'), 'utf8'));
  resign(pathDir, { manifest: canonical({ ...manifest, artifacts: { ...manifest.artifacts, '..%2Fescape': manifest.artifacts['aweb-x.tar.gz'] } }) });
  const escaped = readback(pathDir, 'escaped');
  refused(escaped, /names the artifact/);
  assert.deepEqual(escaped.asked, ['release-manifest.json', 'release-manifest.sig', 'checksums.txt']);

  // The live tag must name the commit the release was approved at, and the
  // signed statement must too.
  const moved = readback(release({ version: '0.2.0' }), 'moved', { version: '0.2.0' });
  refused(moved, /aweb-v0\.2\.0 now names [0-9a-f]{40}, not [0-9a-f]{40}; the release was not read back/);
  assert.deepEqual(moved.asked, []);
  const absent = readback(release({ version: '0.3.0' }), 'absent', { version: '0.3.0' });
  refused(absent, /cannot read origin's aweb-v0\.3\.0/);
  // Tag and commit agree, but the release is signed at another commit.
  const elsewhere = release({ version: '0.2.0' });
  const otherManifest = JSON.parse(readFileSync(join(elsewhere, 'release-manifest.json'), 'utf8'));
  writeFileSync(join(elsewhere, 'release-manifest.json'), canonical({ ...otherManifest, source_commit: COMMIT }));
  resign(elsewhere, { statement: `aweb-release-statement-v1\nversion=0.2.0\nsource_commit=${COMMIT}\nmanifest_sha256=${sha256(readFileSync(join(elsewhere, 'release-manifest.json')))}\n` });
  const signedElsewhere = readback(elsewhere, 'elsewhere', { version: '0.2.0', commit: LATER });
  refused(signedElsewhere, /signed at [0-9a-f]{40}, not [0-9a-f]{40}/);
  assert.deepEqual(signedElsewhere.asked, ['release-manifest.json', 'release-manifest.sig', 'checksums.txt']);
});

// A host double for gh: the release's state (GH_DRAFT) and its hosted files
// (GH_HOSTED), which upload adds to and download copies. Every call is logged.
const ghBin = join(root, 'gh-bin'), ghCalls = join(root, 'gh-calls.log');
mkdirSync(ghBin);
writeFileSync(join(ghBin, 'gh'), `#!/bin/sh
echo "$*" >> '${ghCalls}'
case "$1 $2" in
  "release view") echo "{\\"isDraft\\":$GH_DRAFT}" ;;
  "release upload") cp "$4" "$GH_HOSTED"/ ;;
  "release download") while [ $# -gt 0 ]; do [ "$1" = --dir ] && dir="$2"; shift; done; mkdir -p "$dir"; cp "$GH_HOSTED"/* "$dir"/ ;;
  "release edit") ;;
  *) exit 1 ;;
esac
`);
chmodSync(join(ghBin, 'gh'), 0o755);

let drafts = 0;
// Publish dir; the hosted draft holds dir's files without the signature,
// changed by `host`.
function publish(dir, version, commit, { draft = true, host = () => {} } = {}) {
  const hosted = join(root, `hosted-${++drafts}`);
  mkdirSync(hosted);
  for (const name of readdirSync(dir)) if (name !== 'release-manifest.sig') cpSync(join(dir, name), join(hosted, name));
  host(hosted);
  writeFileSync(ghCalls, '');
  const result = publisher(['publish', '--dir', dir, '--version', version, '--commit', commit, '--pins', PINS],
    { PATH: `${ghBin}:${process.env.PATH}`, GH_DRAFT: String(draft), GH_HOSTED: hosted });
  return { ...result, calls: readFileSync(ghCalls, 'utf8').split('\n').filter(Boolean).map((call) => call.split(' ').slice(0, 2).join(' ')) };
}

test('publish promotes only a draft that holds exactly the verified release, while its tag names its commit', () => {
  const published = publish(release(), '0.1.0', COMMIT);
  assert.equal(published.status, 0, published.stderr);
  assert.deepEqual(published.calls, ['release view', 'release upload', 'release download', 'release edit']);

  const moved = publish(release({ version: '0.2.0' }), '0.2.0', COMMIT);
  refused(moved, /aweb-v0\.2\.0 now names [0-9a-f]{40}, not [0-9a-f]{40}; nothing was uploaded/);
  assert.deepEqual(moved.calls, []);
  const unsigned = release();
  rmSync(join(unsigned, 'release-manifest.sig'));
  const refusedUnsigned = publish(unsigned, '0.1.0', COMMIT);
  refused(refusedUnsigned, /the release has no release-manifest\.sig/);
  assert.deepEqual(refusedUnsigned.calls, []);

  // Already public: nothing is uploaded.
  const open = publish(release(), '0.1.0', COMMIT, { draft: false });
  refused(open, /aweb-v0\.1\.0's release is not a draft; nothing was uploaded/);
  assert.deepEqual(open.calls, ['release view']);
  // A draft missing a file, or holding a changed one, or an extra one: it
  // stays a draft.
  for (const [why, host, reason] of [
    ['missing', (hosted) => rmSync(join(hosted, 'aweb-x.tar.gz')), /the draft holds .*, not .*; it stays a draft/],
    ['changed', (hosted) => writeFileSync(join(hosted, 'aweb-x.tar.gz'), 'another archive'), /the draft's aweb-x\.tar\.gz is not the approved one; it stays a draft/],
    ['extra', (hosted) => writeFileSync(join(hosted, 'extra.txt'), 'x'), /the draft holds .*, not .*; it stays a draft/],
  ]) {
    const incomplete = publish(release(), '0.1.0', COMMIT, { host });
    refused(incomplete, reason);
    assert.deepEqual(incomplete.calls, ['release view', 'release upload', 'release download'], why);
  }
});
