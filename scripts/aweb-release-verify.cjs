// The aweb release verifier: the one implementation of the signed release
// manifest check (docs/release.md, "Signing the aweb client"). scripts/install-aweb.sh
// carries it, with the pins of scripts/aweb-release-pins.json, between its
// generated markers (scripts/generate-aweb-install-verifier.mjs); the
// publisher (scripts/aweb-release-manifest.mjs) runs this file.
//
//   node aweb-release-verify.cjs --pins FILE authenticate DIR VERSION
//   node aweb-release-verify.cjs --pins FILE files DIR VERSION NAME...
//   node aweb-release-verify.cjs --pins FILE pinned
//
// authenticate: DIR/release-manifest.sig is a canonical envelope whose
// statement is signed by a pinned key; the statement is aweb VERSION, at or
// above the pinned minimum; DIR/release-manifest.json is the canonical
// manifest the statement names; and DIR/checksums.txt matches its entry.
// files: authenticate, then each NAME in DIR matches its manifest entry,
// size and digest. Any failure prints one line and exits 1.
// pinned: prints "signed" when the pins name a release key, so a release
// must be signed and verified, or "checksums" when they name none, so the
// release is checked against its checksums.txt only, as aweb 0.1.0 was. The
// installer and the release workflow both ask it, from the same pins; any
// other answer is a refusal. Once a key is pinned there is no fallback.
//
// Re-cut from the aw release verifier (cli/go/internal/releaseverify,
// agents/aweb-protocol-expert-install 46533bce5e) for aweb, with its own
// schema names so that an aw signature never verifies as aweb's.
'use strict';

const MANIFEST_SCHEMA = 'aweb-release-manifest-v1';
const STATEMENT_SCHEMA = 'aweb-release-statement-v1';
const MAX_STATEMENT_BYTES = 256;
const NODE_FLOOR = 16; // crypto.createPublicKey with a JWK
const VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]*))?$/;
const ARTIFACT = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

class Refusal extends Error {}
const refuse = (why) => { throw new Refusal(why); };

// X.Y.Z-rc.N sorts before X.Y.Z.
function versionKey(version) {
  const m = VERSION.exec(version);
  if (!m) refuse(`${JSON.stringify(version)} is not a release version`);
  return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : 0, Number(m[4] || 0)];
}
function compareVersions(a, b) {
  const [x, y] = [versionKey(a), versionKey(b)];
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

// The one serialization the publisher writes: keys sorted at every level, no
// whitespace, one trailing newline. Comparing the bytes with it refuses
// duplicate keys, reordering and any second reading of the same bytes.
function canonical(value) {
  const sort = (v) => Array.isArray(v) ? v.map(sort)
    : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])]))
      : v;
  return JSON.stringify(sort(value)) + '\n';
}
function parseCanonical(bytes, name) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { refuse(`${name} is not JSON`); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) refuse(`${name} is not a JSON object`);
  if (canonical(value) !== bytes.toString('utf8')) refuse(`${name} is not in canonical form`);
  return value;
}

function strictBase64(value, name) {
  if (typeof value !== 'string' || value === '') refuse(`${name} is not base64`);
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value) refuse(`${name} is not strict base64`);
  return bytes;
}

function parseStatement(statement) {
  if (statement.length > MAX_STATEMENT_BYTES) refuse(`the release statement is longer than ${MAX_STATEMENT_BYTES} bytes`);
  const m = /^aweb-release-statement-v1\nversion=([0-9.]+(?:-rc\.[0-9]+)?)\nsource_commit=([0-9a-f]{40}|[0-9a-f]{64})\nmanifest_sha256=([0-9a-f]{64})\n$/
    .exec(statement.toString('latin1'));
  if (!m || !VERSION.test(m[1])) refuse(`the release statement is not an ${STATEMENT_SCHEMA} statement`);
  return { version: m[1], commit: m[2], manifestSHA256: m[3] };
}

function checkPinsShape(pins) {
  if (!pins || typeof pins !== 'object' || typeof pins.keys !== 'object' || !pins.keys) refuse('the release pins have no keys');
  versionKey(pins.minimum_version);
}

function checkPins(pins) {
  checkPinsShape(pins);
  if (Object.keys(pins.keys).length === 0) refuse('this installer pins no release key, so no release can be verified');
}

function authenticate(fs, path, crypto, pins, dir, version) {
  const major = Number(process.versions.node.split('.')[0]);
  if (!(major >= NODE_FLOOR)) refuse(`verifying a release needs Node.js ${NODE_FLOOR} or later; this is ${process.versions.node}`);
  checkPins(pins);
  versionKey(version);
  const read = (name) => {
    const file = path.join(dir, name);
    if (!fs.existsSync(file)) refuse(`the release has no ${name}`);
    return fs.readFileSync(file);
  };

  const envelope = parseCanonical(read('release-manifest.sig'), 'release-manifest.sig');
  const fields = Object.keys(envelope).join(',');
  if (fields !== 'key_id,signature,statement') refuse(`release-manifest.sig has the fields ${fields}, not key_id, signature and statement`);
  if (typeof envelope.key_id !== 'string' || !Object.prototype.hasOwnProperty.call(pins.keys, envelope.key_id)) {
    refuse(`release-manifest.sig is signed with key ${JSON.stringify(envelope.key_id)}, which this installer does not pin`);
  }
  const statement = strictBase64(envelope.statement, 'the signed statement');
  const signature = strictBase64(envelope.signature, 'the signature');
  if (signature.length !== 64) refuse(`the signature is ${signature.length} bytes, not 64`);
  const raw = strictBase64(pins.keys[envelope.key_id], `pinned key ${envelope.key_id}`);
  if (raw.length !== 32) refuse(`pinned key ${envelope.key_id} is not a 32-byte Ed25519 key`);
  const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
  if (statement.length > MAX_STATEMENT_BYTES) refuse(`the release statement is longer than ${MAX_STATEMENT_BYTES} bytes`);
  if (!crypto.verify(null, statement, key, signature)) refuse(`the release statement is not signed by pinned key ${envelope.key_id}`);

  // The signed statement decides; nothing in the manifest is used before it.
  const signed = parseStatement(statement);
  if (signed.version !== version) refuse(`the release is signed as aweb ${signed.version}, not ${version}`);
  if (compareVersions(version, pins.minimum_version) < 0) {
    refuse(`aweb ${version} is older than ${pins.minimum_version}, the oldest release this installer installs`);
  }
  const manifestBytes = read('release-manifest.json');
  if (crypto.createHash('sha256').update(manifestBytes).digest('hex') !== signed.manifestSHA256) {
    refuse('release-manifest.json is not the manifest the release statement signs');
  }
  const manifest = parseCanonical(manifestBytes, 'release-manifest.json');
  if (manifest.schema !== MANIFEST_SCHEMA) refuse(`release-manifest.json is not an ${MANIFEST_SCHEMA} manifest`);
  if (manifest.version !== signed.version || manifest.source_commit !== signed.commit) {
    refuse('release-manifest.json names another version or commit than the signed statement');
  }
  if (!manifest.artifacts || typeof manifest.artifacts !== 'object' || Array.isArray(manifest.artifacts)) refuse('release-manifest.json has no artifacts');
  for (const [name, entry] of Object.entries(manifest.artifacts)) {
    if (!ARTIFACT.test(name)) refuse(`release-manifest.json names the artifact ${JSON.stringify(name)}`);
    if (!entry || !/^[0-9a-f]{64}$/.test(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size < 0) {
      refuse(`release-manifest.json's entry for ${name} is not a digest and a size`);
    }
  }
  checkFile(fs, path, crypto, manifest, dir, 'checksums.txt');
  return manifest;
}

function checkFile(fs, path, crypto, manifest, dir, name) {
  const entry = Object.prototype.hasOwnProperty.call(manifest.artifacts, name) ? manifest.artifacts[name] : null;
  if (!entry) refuse(`the signed manifest has no entry for ${name}`);
  const file = path.join(dir, name);
  if (!fs.existsSync(file)) refuse(`the release has no ${name}`);
  const bytes = fs.readFileSync(file);
  if (bytes.length !== entry.size || crypto.createHash('sha256').update(bytes).digest('hex') !== entry.sha256) {
    refuse(`${name} does not match the signed manifest`);
  }
}

function run(pins, argv) {
  const fs = require('fs'), path = require('path'), crypto = require('crypto');
  const [mode, dir, version, ...names] = argv;
  try {
    if (mode === 'pinned') {
      if (argv.length !== 1) refuse('pinned takes no arguments');
      checkPinsShape(pins);
      console.log(Object.keys(pins.keys).length > 0 ? 'signed' : 'checksums');
      return;
    }
    if (mode !== 'authenticate' && mode !== 'files') refuse(`unknown mode ${JSON.stringify(mode)}`);
    if (!dir || !version) refuse('a directory and a version are required');
    const manifest = authenticate(fs, path, crypto, pins, dir, version);
    if (mode === 'files') for (const name of names) checkFile(fs, path, crypto, manifest, dir, name);
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    console.error(`aweb release: ${error.message}`);
    process.exit(1);
  }
}

module.exports = { canonical, compareVersions, MANIFEST_SCHEMA, STATEMENT_SCHEMA, MAX_STATEMENT_BYTES, run };

if (typeof AWEB_RELEASE_PINS !== 'undefined') {
  // Carried by install-aweb.sh, with its pins.
  run(AWEB_RELEASE_PINS, process.argv.slice(2)); // eslint-disable-line no-undef
} else if (require.main === module) {
  const argv = process.argv.slice(2);
  if (argv[0] !== '--pins' || !argv[1]) { console.error('usage: aweb-release-verify.cjs --pins FILE authenticate|files DIR VERSION [NAME...] | --pins FILE pinned'); process.exit(2); }
  run(JSON.parse(require('fs').readFileSync(argv[1], 'utf8')), argv.slice(2));
}
