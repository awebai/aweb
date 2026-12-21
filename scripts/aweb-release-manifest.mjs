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
//       DIR/release-statement.txt, only once the release verifies with it
//   verify --dir DIR --version V --commit SHA [--pins FILE]
//       the release is signed by a pinned key, for V at SHA, and every file
//       matches the signed manifest
//   publish --dir DIR --version V --commit SHA [--repo OWNER/NAME] [--pins FILE]
//       while origin's tag aweb-vV names SHA and its release is a draft:
//       verifies DIR, uploads its release-manifest.sig to the draft, downloads
//       the draft and requires exactly DIR's files, byte for byte, verified,
//       checks the tag again and publishes the draft
//   readback --url URL --version V --commit SHA [--pins FILE]
//       while origin's tag names SHA: downloads the signed metadata from
//       URL/NAME into a new directory, authenticates it for V at SHA, then
//       downloads and verifies the files the authenticated manifest names
// --pins defaults to scripts/aweb-release-pins.json, the installer's. The tag
// checks read origin of the repository this runs in
// (scripts/aweb-release-tag-commit.sh).
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const verifier = require('./aweb-release-verify.cjs');
const here = (name) => fileURLToPath(new URL(name, import.meta.url));
const PINS = here('./aweb-release-pins.json');
const VERIFIER = here('./aweb-release-verify.cjs');
const TAG_COMMIT = here('./aweb-release-tag-commit.sh');
const SIGNED = ['release-manifest.json', 'release-manifest.sig', 'checksums.txt'];
const OWN = new Set(['release-manifest.json', 'release-statement.txt', 'release-manifest.sig']);
const COMMIT = /^[0-9a-f]{40}$|^[0-9a-f]{64}$/;

// A refusal: printed once at the top, after every cleanup has run.
class Stop extends Error {
  constructor(why, code = 1) { super(why); this.code = code; }
}
const stop = (why, code = 1) => { throw new Stop(why, code); };
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function options(argv, required, optional = []) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i]?.replace(/^--/, '');
    if (![...required, ...optional].includes(name) || argv[i + 1] === undefined) stop(`unexpected argument ${argv[i]}`, 2);
    out[name] = argv[i + 1];
  }
  for (const name of required) if (!(name in out)) stop(`--${name} is required`, 2);
  if ('commit' in out && !COMMIT.test(out.commit)) stop('--commit must be a full commit SHA', 2);
  if ('version' in out) {
    try { verifier.compareVersions(out.version, out.version); } catch (error) { stop(error.message, 2); }
  }
  return out;
}

function create({ dir, version, commit }) {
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

// The shared verifier, run as the installer runs it.
function runVerifier(pins, mode, dir, version, names = []) {
  const run = spawnSync(process.execPath, [VERIFIER, '--pins', pins, mode, dir, version, ...names], { encoding: 'utf8' });
  if (run.status !== 0) stop((run.stderr || run.stdout).trim().replace(/^aweb release: /, '') || `the verifier exited ${run.status}`);
}

// Authenticate dir's signed metadata for version at commit, and return the
// names the authenticated manifest lists.
function authenticate(dir, version, commit, pins) {
  runVerifier(pins, 'authenticate', dir, version);
  const manifest = JSON.parse(readFileSync(join(dir, 'release-manifest.json'), 'utf8'));
  if (manifest.source_commit !== commit) stop(`the release is signed at ${manifest.source_commit}, not ${commit}`);
  return Object.keys(manifest.artifacts);
}

function verify(dir, version, commit, pins) {
  const names = authenticate(dir, version, commit, pins);
  for (const name of readdirSync(dir)) if (!OWN.has(name) && !names.includes(name)) stop(`${name} is not in the signed manifest`);
  runVerifier(pins, 'files', dir, version, names);
  return names.length;
}

function attach({ dir, 'key-id': keyId, 'raw-signature': raw, pins = PINS }) {
  const final = join(dir, 'release-manifest.sig');
  if (existsSync(final)) stop(`${dir} already holds release-manifest.sig`);
  const signature = readFileSync(raw);
  if (signature.length !== 64) stop(`${raw} is ${signature.length} bytes, not a raw 64-byte Ed25519 signature`);
  const statement = readFileSync(join(dir, 'release-statement.txt'));
  const fields = /^version=(.+)\nsource_commit=(.+)$/m.exec(statement.toString('latin1'));
  if (!fields) stop('release-statement.txt names no version and commit');
  const envelope = verifier.canonical({ key_id: keyId, signature: signature.toString('base64'), statement: statement.toString('base64') });
  // The candidate is verified beside the release's files in a scratch
  // directory; the final envelope is written only once it verifies.
  const scratch = mkdtempSync(join(tmpdir(), 'aweb-attach-'));
  try {
    for (const name of readdirSync(dir)) symlinkSync(resolve(dir, name), join(scratch, name));
    writeFileSync(join(scratch, 'release-manifest.sig'), envelope);
    verify(scratch, fields[1], fields[2], pins);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  writeFileSync(final, envelope, { flag: 'wx' });
}

// The commit origin's tag names now.
function tagCommit(tag) {
  const run = spawnSync(TAG_COMMIT, [tag], { encoding: 'utf8' });
  if (run.status !== 0) stop(`cannot read origin's ${tag}: ${(run.stderr || '').trim()}`);
  return run.stdout.trim();
}
function requireTag(version, commit, when) {
  const tag = `aweb-v${version}`;
  const tagged = tagCommit(tag);
  if (tagged !== commit) stop(`${tag} now names ${tagged}, not ${commit}; ${when}`);
  return tag;
}

function gh(args) {
  const run = spawnSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  if (run.status !== 0) stop(`gh ${args.slice(0, 2).join(' ')} failed: ${(run.stderr || '').trim()}`);
  return run.stdout;
}

// The hosted draft holds exactly dir's files, byte for byte, and verifies.
function requireHostedDraft(tag, repo, dir, version, commit, pins) {
  const hosted = mkdtempSync(join(tmpdir(), 'aweb-hosted-'));
  try {
    gh(['release', 'download', tag, '--repo', repo, '--dir', hosted]);
    const local = readdirSync(dir).sort(), remote = readdirSync(hosted).sort();
    if (local.join('\n') !== remote.join('\n')) {
      stop(`the draft holds ${remote.join(', ') || 'nothing'}, not ${local.join(', ')}; it stays a draft`);
    }
    for (const name of local) {
      if (!readFileSync(join(dir, name)).equals(readFileSync(join(hosted, name)))) stop(`the draft's ${name} is not the approved one; it stays a draft`);
    }
    verify(hosted, version, commit, pins);
  } finally {
    rmSync(hosted, { recursive: true, force: true });
  }
}

function publish({ dir, version, commit, repo = 'awebai/aweb', pins = PINS }) {
  const tag = requireTag(version, commit, 'nothing was uploaded');
  const count = verify(dir, version, commit, pins);
  let state;
  try { state = JSON.parse(gh(['release', 'view', tag, '--repo', repo, '--json', 'isDraft'])); } catch (error) {
    if (error instanceof Stop) throw error;
    stop(`gh release view ${tag} answered something other than JSON`);
  }
  if (state?.isDraft !== true) stop(`${tag}'s release is not a draft; nothing was uploaded`);
  gh(['release', 'upload', tag, join(dir, 'release-manifest.sig'), '--repo', repo]);
  requireHostedDraft(tag, repo, dir, version, commit, pins);
  requireTag(version, commit, 'the signature was uploaded to the draft, which stays a draft');
  gh(['release', 'edit', tag, '--draft=false', '--repo', repo]);
  console.log(`published ${tag}: aweb ${version} at ${commit}, ${count} files, signed by a pinned key`);
}

async function readback({ url, version, commit, pins = PINS }) {
  if (!url.startsWith('https://')) stop('--url must be an https:// URL', 2);
  requireTag(version, commit, 'the release was not read back');
  const dir = mkdtempSync(join(tmpdir(), 'aweb-readback-'));
  try {
    const get = async (name) => {
      const response = await fetch(`${url}/${name}`);
      if (!response.ok) stop(`${url}/${name}: HTTP ${response.status}`);
      writeFileSync(join(dir, name), Buffer.from(await response.arrayBuffer()));
    };
    // Only fixed names until the manifest is authenticated.
    for (const name of SIGNED) await get(name);
    for (const name of authenticate(dir, version, commit, pins)) if (!existsSync(join(dir, name))) await get(name);
    const count = verify(dir, version, commit, pins);
    console.log(`${url}: aweb ${version} at ${commit}, ${count} files, signed by a pinned key`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const [command, ...rest] = process.argv.slice(2);
try {
  switch (command) {
    case 'create': create(options(rest, ['dir', 'version', 'commit'])); break;
    case 'attach-signature': attach(options(rest, ['dir', 'key-id', 'raw-signature'], ['pins'])); break;
    case 'verify': {
      const o = options(rest, ['dir', 'version', 'commit'], ['pins']);
      console.log(`${o.dir}: aweb ${o.version} at ${o.commit}, ${verify(o.dir, o.version, o.commit, o.pins ?? PINS)} files, signed by a pinned key`);
      break;
    }
    case 'publish': publish(options(rest, ['dir', 'version', 'commit'], ['repo', 'pins'])); break;
    case 'readback': await readback(options(rest, ['url', 'version', 'commit'], ['pins'])); break;
    default: stop('usage: aweb-release-manifest.mjs create|attach-signature|verify|publish|readback ...', 2);
  }
} catch (error) {
  if (!(error instanceof Stop)) throw error;
  console.error(`aweb-release-manifest: ${error.message}`);
  process.exitCode = error.code;
}
