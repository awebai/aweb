#!/usr/bin/env node
// The aweb release publisher's manifest commands (docs/release.md, "The aweb
// client"). Re-cut from the aw publisher (cli/go/release_manifest.py,
// agents/aweb-protocol-expert-install 46533bce5e) for aweb: Node, one
// verifier (scripts/aweb-release-verify.cjs), canonical JSON.
//
//   create --dir DIR --version V --commit SHA
//       writes DIR/release-manifest.json over every other file in DIR, and
//       DIR/release-statement.txt, the statement the release key signs
//   attach-signature --dir DIR --key-id ID --raw-signature FILE [--pins FILE]
//       writes DIR/release-manifest.sig from the 64-byte raw signature of
//       DIR/release-statement.txt, then verifies the release
//   verify --dir DIR --version V [--pins FILE]
//       the release is signed by a pinned key and every artifact matches
//   readback --url URL --version V [--pins FILE]
//       downloads the release from URL/NAME into a new directory and
//       verifies it there
// --pins defaults to scripts/aweb-release-pins.json, the installer's.
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const verifier = require('./aweb-release-verify.cjs');
const PINS = fileURLToPath(new URL('./aweb-release-pins.json', import.meta.url));
const VERIFIER = fileURLToPath(new URL('./aweb-release-verify.cjs', import.meta.url));
const OWN = new Set(['release-manifest.json', 'release-statement.txt', 'release-manifest.sig']);

const stop = (why, code = 1) => { console.error(`aweb-release-manifest: ${why}`); process.exit(code); };
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function options(argv, allowed) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i]?.replace(/^--/, '');
    if (!allowed.includes(name) || argv[i + 1] === undefined) stop(`unexpected argument ${argv[i]}`, 2);
    out[name] = argv[i + 1];
  }
  for (const name of allowed.filter((n) => n !== 'pins')) if (!(name in out)) stop(`--${name} is required`, 2);
  return out;
}

function create({ dir, version, commit }) {
  verifier.compareVersions(version, version);
  if (!/^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(commit)) stop('--commit must be a full commit SHA', 2);
  const artifacts = {};
  for (const name of readdirSync(dir).sort()) {
    if (OWN.has(name)) stop(`${dir} already holds ${name}`);
    const bytes = readFileSync(join(dir, name));
    artifacts[name] = { sha256: sha256(bytes), size: bytes.length };
  }
  if (!artifacts['checksums.txt']) stop(`${dir} has no checksums.txt`);
  const manifest = Buffer.from(verifier.canonical({ artifacts, schema: verifier.MANIFEST_SCHEMA, source_commit: commit, version }));
  const statement = `${verifier.STATEMENT_SCHEMA}\nversion=${version}\nsource_commit=${commit}\nmanifest_sha256=${sha256(manifest)}\n`;
  if (Buffer.byteLength(statement) > verifier.MAX_STATEMENT_BYTES) stop('the statement is too long');
  writeFileSync(join(dir, 'release-manifest.json'), manifest, { flag: 'wx' });
  writeFileSync(join(dir, 'release-statement.txt'), statement, { flag: 'wx' });
}

function verify(dir, version, pins) {
  const manifest = JSON.parse(readFileSync(join(dir, 'release-manifest.json'), 'utf8'));
  const names = Object.keys(manifest.artifacts ?? {});
  for (const name of readdirSync(dir)) if (!OWN.has(name) && !names.includes(name)) stop(`${name} is not in the signed manifest`);
  const { spawnSync } = require('node:child_process');
  const run = spawnSync(process.execPath, [VERIFIER, '--pins', pins, 'files', dir, version, ...names], { encoding: 'utf8' });
  if (run.status !== 0) stop((run.stderr || run.stdout).trim().replace(/^aweb release: /, ''));
  console.log(`${dir}: aweb ${version}, ${names.length} files, signed by a pinned key`);
}

function attach({ dir, 'key-id': keyId, 'raw-signature': raw, pins = PINS }) {
  const signature = readFileSync(raw);
  if (signature.length !== 64) stop(`${raw} is ${signature.length} bytes, not a raw 64-byte Ed25519 signature`);
  const statement = readFileSync(join(dir, 'release-statement.txt'));
  const version = /^version=(.+)$/m.exec(statement.toString('latin1'))?.[1];
  if (existsSync(join(dir, 'release-manifest.sig'))) stop(`${dir} already holds release-manifest.sig`);
  writeFileSync(join(dir, 'release-manifest.sig'),
    verifier.canonical({ key_id: keyId, signature: signature.toString('base64'), statement: statement.toString('base64') }), { flag: 'wx' });
  verify(dir, version, pins);
}

async function readback({ url, version, pins = PINS }) {
  if (!url.startsWith('https://')) stop('--url must be an https:// URL', 2);
  const dir = mkdtempSync(join(tmpdir(), 'aweb-readback-'));
  try {
    const get = async (name) => {
      const response = await fetch(`${url}/${name}`);
      if (!response.ok) stop(`${url}/${name}: HTTP ${response.status}`);
      writeFileSync(join(dir, name), Buffer.from(await response.arrayBuffer()));
    };
    await get('release-manifest.json');
    await get('release-manifest.sig');
    const manifest = JSON.parse(readFileSync(join(dir, 'release-manifest.json'), 'utf8'));
    for (const name of Object.keys(manifest.artifacts ?? {})) await get(name);
    verify(dir, version, pins);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const [command, ...rest] = process.argv.slice(2);
switch (command) {
  case 'create': create(options(rest, ['dir', 'version', 'commit'])); break;
  case 'attach-signature': attach(options(rest, ['dir', 'key-id', 'raw-signature', 'pins'])); break;
  case 'verify': { const o = options(rest, ['dir', 'version', 'pins']); verify(o.dir, o.version, o.pins ?? PINS); break; }
  case 'readback': await readback(options(rest, ['url', 'version', 'pins'])); break;
  default: stop('usage: aweb-release-manifest.mjs create|attach-signature|verify|readback ...', 2);
}
