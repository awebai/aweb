#!/bin/sh
# Installs aweb for this user, in one of two ways.
#
# Downloaded, checked and run, as docs/native-aweb-install.md says. It
# downloads this platform's release from the aweb-vVERSION GitHub Release
# (scripts/build-aweb-release.sh builds it, docs/release.md signs it) and
# refuses, installing nothing, unless every file it installs matches the
# release's checksums.txt. When this file pins a release key, it also refuses
# unless the release's manifest is signed by a pinned key, for exactly that
# version and no older than the pinned minimum, and every file matches the
# signed manifest. While it pins none, checksums.txt is the check, as for
# aweb 0.1.0; the release workflow follows the same rule from the same pins
# (the verifier's "pinned"). There is no skip. The pins and the verifier sit
# in the generated block below (scripts/generate-aweb-install-verifier.mjs).
#   AWEB_VERSION            the release to install; without it, the highest
#                           aweb-vX.Y.Z release that is not a release candidate
#   AWEB_RELEASE_BASE_URL   an HTTPS mirror holding aweb-vVERSION/ releases,
#                           which needs AWEB_VERSION or AWEB_RELEASES_API_URL
#   AWEB_RELEASES_API_URL   an HTTPS list of releases in GitHub's API form,
#                           in place of github.com's (tests use it)
#
# From a release pair in a directory, only when asked, as a gate stages one:
#   AWEB_INSTALL_FROM=DIR   install the archive, aweb-release-pair and
#                           build-receipt.json in DIR, checking only what the
#                           receipt says. Nothing is downloaded or verified.
set -eu
umask 077

stop() { echo "install-aweb.sh: $1" >&2; exit 1; }
command -v node >/dev/null || stop "install Node.js first"
# The floor before anything else runs Node: the checks below and the release
# verifier need Node.js 16 (its NODE_FLOOR), and this line runs on any Node.
node_version="$(node -e 'console.log(process.versions.node)')" || stop "could not run Node.js"
case "${node_version%%.*}" in
  ''|*[!0-9]*) stop "could not read the version of Node.js: $node_version" ;;
esac
[ "${node_version%%.*}" -ge 16 ] || stop "aweb needs Node.js 16 or later; this is $node_version.
Install a newer Node.js, such as the download from https://nodejs.org/en/download, and install again."
# aweb refuses a Node.js that another user could change (checkNodeOwnership,
# cli/go/aweb/internal/frameworkbundle): every path from it to / must be owned
# by you or root, and writable by neither group nor others, as nvm makes it
# under umask 002 and the nodejs.org download unpacked as root does not. Every
# offending path is named at once, as aweb names them. Only your own paths get
# a command, a chmod that clears just the refused write bits: whose any other
# path should be is not the installer's to guess. On Linux a directory's group
# write is excused when its group is proven to hold no member but you, as a
# user-private group under umask 002 is (aweb's internal/privategroup, the
# same proof): passwd and group come only from files (and systemd), and every
# account and group entry with that gid is yours. Unproven, it stays refused
# and the refusal says why.
node -e '
const fs = require("fs"), path = require("path"), { execFileSync } = require("child_process");
const node = fs.realpathSync(process.argv[1]), euid = process.geteuid();
const said = [], clear = { "o-w": [], "g-w": [], "go-w": [] }, others = [];
const proofs = new Map();
const privateGroup = gid => {
  if (!proofs.has(gid)) proofs.set(gid, proveGroup(gid));
  return proofs.get(gid);
};
// "" when gid can hold no member but the operator, else why not.
function proveGroup(gid) {
  let conf;
  try { conf = fs.readFileSync("/etc/nsswitch.conf", "utf8"); } catch (e) { return "/etc/nsswitch.conf cannot be read: " + e.message; }
  const seen = {};
  for (const raw of conf.split("\n")) {
    const m = /^\s*(passwd|group|initgroups)\s*:(.*)$/.exec(raw.replace(/#.*/, ""));
    if (!m) continue;
    if (m[1] in seen) return `/etc/nsswitch.conf names ${m[1]} twice`;
    seen[m[1]] = m[2].trim().split(/\s+/).filter(Boolean).join(" ");
  }
  // initgroups, when present, decides the supplementary groups of a login in place
  // of the group line, so it obeys the same rule.
  for (const db of ["passwd", "group", "initgroups"]) {
    if (!(db in seen) && db === "initgroups") continue;
    if (!(db in seen)) return `/etc/nsswitch.conf names no ${db} sources`;
    if (seen[db] !== "files" && seen[db] !== "files systemd") return `the name service reads ${db} from "${seen[db]}", not only files and systemd`;
  }
  const getent = db => {
    const bin = ["/usr/bin/getent", "/bin/getent"].find(p => { try { return fs.statSync(p).isFile(); } catch (e) { return false; } });
    if (!bin) throw new Error("getent is not installed");
    return execFileSync(bin, [db], { encoding: "utf8", timeout: 5000, env: {}, cwd: "/", maxBuffer: 16 << 20, stdio: ["ignore", "pipe", "ignore"] });
  };
  const entries = text => text.split("\n").map(l => l.replace(/\r$/, "")).filter(l => l.trim()).map(l => l.split(":"));
  let accounts, groups;
  try { accounts = entries(getent("passwd")); } catch (e) { return "the accounts cannot be listed: " + e.message; }
  const names = new Set();
  let primary = false;
  for (const [i, f] of accounts.entries()) {
    if (f.length < 4 || !/^\d+$/.test(f[2]) || !/^\d+$/.test(f[3])) return `account entry ${i + 1} is not name:password:uid:gid`;
    if (Number(f[2]) === euid) { names.add(f[0]); primary = primary || Number(f[3]) === gid; }
    else if (Number(f[3]) === gid) return `the account ${f[0]} (uid ${f[2]}) also has group ${gid} as its primary group`;
  }
  if (!primary) return `group ${gid} is not your primary group`;
  try { groups = entries(getent("group")); } catch (e) { return "the groups cannot be listed: " + e.message; }
  const groupNames = new Set([String(gid)]);
  for (const [i, f] of groups.entries()) {
    if (f.length !== 4 || !/^\d+$/.test(f[2])) return `group entry ${i + 1} is not name:password:gid:members`;
    if (Number(f[2]) !== gid) continue;
    groupNames.add(f[0]);
    for (const member of f[3].split(",").map(m => m.trim()).filter(Boolean)) {
      if (!names.has(member)) return `the group ${f[0]} (gid ${gid}) also lists ${member} as a member`;
    }
  }
  // A systemd userdb drop-in naming the group (NAME.group, GID.group or
  // USER:NAME.membership) is not proven either way: getent did not show one.
  for (const dir of ["/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"]) {
    let files;
    try { files = fs.readdirSync(dir); } catch (e) { if (e.code === "ENOENT") continue; return `the userdb drop-ins in ${dir} cannot be read: ${e.message}`; }
    for (const file of files) {
      const m = /^(?:[^:]*:)?(.+)\.(group|membership)$/.exec(file);
      const named = m && ((m[2] === "group" && !file.includes(":")) || (m[2] === "membership" && file.includes(":"))) ? m[1] : "";
      if (named && groupNames.has(named)) return `the systemd userdb drop-in ${dir}/${file} names group ${gid}`;
    }
  }
  return "";
}
for (let at = node; ; at = path.dirname(at)) {
  const { mode, gid, uid } = fs.lstatSync(at);
  const admin = process.platform === "darwin" && gid === 80 && at !== node;
  let excused = admin, why = "";
  if (process.platform === "linux" && at !== node && (mode & 0o020)) {
    why = privateGroup(gid);
    excused = why === "";
  }
  const ownedBad = uid !== euid && uid !== 0, refused = mode & (excused ? 0o002 : 0o022);
  if (ownedBad || refused) {
    if (ownedBad && refused) said.push(`${at} is owned by uid ${uid} and writable by another user`);
    else if (ownedBad) said.push(`${at} is owned by uid ${uid}`);
    else if (refused === 0o020 && why) said.push(`${at} is writable by another user: its group (gid ${gid}) is not one only you are in: ${why}`);
    else said.push(`${at} is writable by another user`);
    // A sticky directory is shared by design: never the target of a command.
    if (uid !== euid || (mode & 0o1000)) others.push(at);
    else clear[{ [0o022]: "go-w", [0o020]: "g-w", [0o002]: "o-w" }[refused]].push(at);
  }
  if (at === path.dirname(at)) break;
}
if (said.length) {
  const quote = at => /^[A-Za-z0-9\/._+@:,-]+$/.test(at) ? at : "\x27" + at.split("\x27").join("\x27\\\x27\x27") + "\x27";
  const commands = ["o-w", "g-w", "go-w"].filter(arg => clear[arg].length).map(arg => `chmod ${arg} ` + clear[arg].map(quote).join(" "));
  console.error("install-aweb.sh: other users may be able to change your Node.js, so aweb would not run it:");
  for (const line of said) console.error("  " + line);
  console.error(`Each must be owned by you (uid ${euid}) or root, and writable only by its owner.`);
  if (commands.length) {
    console.error("Yours are fixed by:");
    for (const command of commands) console.error("  " + command);
    if (!others.length) console.error("Then install again.");
  }
  if (others.length) console.error((commands.length ? "For the others, use" : "Use") + " a Node.js you installed yourself in a place only you or root can change, such as the download from https://nodejs.org/en/download, or ask whoever administers them to restore their owner and permissions.");
  process.exit(1);
}
' "$(command -v node)"

# BEGIN generated release verifier: scripts/generate-aweb-install-verifier.mjs writes this block
verify_signed() {
  node - "$@" <<'AWEB_RELEASE_VERIFIER'
const AWEB_RELEASE_PINS = {"keys":{},"minimum_version":"0.0.0"};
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
AWEB_RELEASE_VERIFIER
}
# END generated release verifier

REPOSITORY=awebai/aweb
PLATFORMS="darwin/arm64, linux/amd64 and linux/arm64"

# This machine's release platform, as GOOS/GOARCH (cli/go/install.sh's
# detect_platform). A Mac's shell under Rosetta reports x86_64.
platform() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) os=$(uname -s | tr '[:upper:]' '[:lower:]') ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) arch=$(uname -m) ;;
  esac
  if [ "$os/$arch" = darwin/amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  case "$os/$arch" in
    darwin/arm64|linux/amd64|linux/arm64) echo "$os/$arch" ;;
    *) stop "aweb has no release for $os/$arch: it runs on $PLATFORMS" ;;
  esac
}

# fetch URL FILE: HTTPS only, redirects included, failing on any HTTP error.
# curl only: wget's --https-only does not hold on a single fetch's redirects.
fetch() {
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1"
}

# The highest aweb-vX.Y.Z release that is neither a draft nor a release
# candidate. Releases are listed newest first and include other products'
# releases, so every page is read, up to ten.
newest() {
  api="${AWEB_RELEASES_API_URL:-https://api.github.com/repos/$REPOSITORY/releases}"
  page=1
  while :; do
    fetch "$api?per_page=100&page=$page" "$1/releases-$page.json" \
      || stop "could not list the aweb releases at $api; set AWEB_VERSION to the release to install"
    count=$(node -p 'const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); Array.isArray(r) ? r.length : -1' "$1/releases-$page.json")
    [ "$count" -ge 0 ] || stop "$api did not list releases; set AWEB_VERSION to the release to install"
    [ "$count" -eq 100 ] && [ "$page" -lt 10 ] || break
    page=$((page + 1))
  done
  node -e '
const fs = require("fs"), path = require("path");
const [dir, pages] = [process.argv[1], Number(process.argv[2])];
const versions = [];
for (let page = 1; page <= pages; page++) {
  for (const r of JSON.parse(fs.readFileSync(path.join(dir, `releases-${page}.json`), "utf8"))) {
    const m = !r.draft && !r.prerelease && /^aweb-v(\d+)\.(\d+)\.(\d+)$/.exec(r.tag_name || "");
    if (m) versions.push(m.slice(1).map(Number));
  }
}
if (!versions.length) process.exit(1);
versions.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);
console.log(versions.pop().join("."));
' "$1" "$page" || stop "found no aweb release in the newest $((page * 100)) releases at $api; set AWEB_VERSION to the release to install"
}

# verify DIR NAME...: each NAME has exactly one well-formed entry in
# DIR/checksums.txt, and its file in DIR matches it.
verify() {
  node -e '
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const [dir, ...names] = process.argv.slice(1);
const refuse = (why) => { console.error(`install-aweb.sh: ${why}; nothing was installed`); process.exit(1); };
const entries = fs.readFileSync(path.join(dir, "checksums.txt"), "utf8").split("\n");
for (const name of names) {
  const found = entries.filter((line) => line.endsWith(`  ${name}`));
  if (found.length === 0) refuse(`checksums.txt has no entry for ${name}`);
  if (found.length > 1) refuse(`checksums.txt has more than one entry for ${name}`);
  const want = /^([0-9a-f]{64})  /.exec(found[0]);
  if (!want || found[0] !== `${want[1]}  ${name}`) refuse(`the checksums.txt entry for ${name} is not "SHA256  NAME"`);
  const got = crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, name))).digest("hex");
  if (got !== want[1]) refuse(`${name} does not match checksums.txt: it was changed, or did not download whole`);
}
' "$@"
}

# download: this platform's release into a private directory, verified.
# Sets dir and receipt for install_pair.
download() {
  version="${AWEB_VERSION:-}"
  base="${AWEB_RELEASE_BASE_URL:-}"
  if [ -n "${AWEB_RELEASES_API_URL:-}" ]; then
    case "$AWEB_RELEASES_API_URL" in
      https://*) ;;
      *) stop "AWEB_RELEASES_API_URL must be an https:// URL" ;;
    esac
  fi
  if [ -n "$base" ]; then
    case "$base" in
      https://*) ;;
      *) stop "AWEB_RELEASE_BASE_URL must be an https:// URL" ;;
    esac
    [ -n "$version" ] || [ -n "${AWEB_RELEASES_API_URL:-}" ] \
      || stop "AWEB_RELEASE_BASE_URL needs AWEB_VERSION, the release to install"
  fi
  command -v curl >/dev/null 2>&1 || stop "install curl first"
  if [ -n "$version" ]; then
    printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$' \
      || stop "AWEB_VERSION must be X.Y.Z or X.Y.Z-rc.N, such as 1.2.3"
  fi
  target=$(platform)
  dir=$(mktemp -d "${TMPDIR:-/tmp}/aweb-install.XXXXXX")
  trap 'rm -rf "$dir"' EXIT
  [ -n "$version" ] || version=$(newest "$dir")
  url="${base:-https://github.com/$REPOSITORY/releases/download}/aweb-v$version"
  name=$(printf '%s' "$target" | tr / -)
  archive="aweb-$version-$name.tar.gz" installer="aweb-release-pair-$name" receipt="build-receipt-$name.json"

  check=$(verify_signed pinned) || stop "this installer's release pins are unusable; nothing was installed"
  case "$check" in
    signed|checksums) ;;
    *) stop "this installer's release pins are unusable; nothing was installed" ;;
  esac

  echo "Downloading aweb $version for $target..."
  fetch "$url/checksums.txt" "$dir/checksums.txt" \
    || stop "could not download checksums.txt from $url, so the release cannot be verified; nothing was installed"
  if [ "$check" = signed ]; then
    # The signed manifest authenticates checksums.txt before anything else
    # is downloaded.
    for file in release-manifest.json release-manifest.sig; do
      fetch "$url/$file" "$dir/$file" \
        || stop "could not download $file from $url, so the release cannot be shown to be aweb's; nothing was installed"
    done
    verify_signed authenticate "$dir" "$version" || stop "the release is not verified; nothing was installed"
  fi
  for file in "$receipt" "$installer" "$archive"; do
    fetch "$url/$file" "$dir/$file" || stop "could not download $file from $url; nothing was installed"
  done
  verify "$dir" "$receipt" "$installer" "$archive"
  if [ "$check" = signed ]; then
    verify_signed files "$dir" "$version" "$receipt" "$installer" "$archive" \
      || stop "the release is not verified; nothing was installed"
  fi

  node -e '
const [file, version, target, archive, installer] = process.argv.slice(1);
const receipt = JSON.parse(require("fs").readFileSync(file, "utf8")), name = require("path").basename(file);
const refuse = (why) => { console.error(`install-aweb.sh: ${name} ${why}; nothing was installed`); process.exit(1); };
if (receipt.version !== version) refuse(`is for aweb ${receipt.version}, not ${version}`);
if (receipt.target !== target) refuse(`is for ${receipt.target}, not ${target}`);
if (receipt.archive !== archive || receipt.installer !== installer) refuse(`names ${receipt.archive} and ${receipt.installer}`);
' "$dir/$receipt" "$version" "$target" "$archive" "$installer"
}

if [ -n "${AWEB_INSTALL_FROM:-}" ]; then
  [ -f "$AWEB_INSTALL_FROM/build-receipt.json" ] || stop "$AWEB_INSTALL_FROM has no build-receipt.json"
  dir=$(cd "$AWEB_INSTALL_FROM" && pwd) receipt=build-receipt.json
else
  download
fi

field() { node -p "JSON.parse(require('fs').readFileSync(process.argv[1])).$1" "$dir/$receipt"; }
version=$(field version) archive=$(field archive) installer=$(field installer) digest=$(field framework.bundle_sha256)

releases="$HOME/.local/share/aweb" bin="$HOME/.local/bin"
release="$releases/$version" staging="$releases/.installing"
if [ -e "$bin/aweb" ] || [ -L "$bin/aweb" ]; then
  case "$(readlink "$bin/aweb")" in
    "$releases"/*) ;;
    *) stop "$bin/aweb is not this installer's, so it is left as it is; move it away first" ;;
  esac
fi
mkdir -p "$releases" "$bin"
if [ -e "$release" ]; then
  node -e '
const [file, want] = process.argv.slice(1), fs = require("fs");
const got = fs.existsSync(file) && require("crypto").createHash("sha256").update(fs.readFileSync(file)).digest("hex");
process.exit(got === want ? 0 : 1);
' "$release/aweb" "$(field executable_sha256)" || stop "$release holds another build of this version; move it away first"
else
  # Moved into place whole, so an install that is killed leaves no release.
  rm -rf "$staging"
  chmod u+x "$dir/$installer"
  (cd "$dir" && "./$installer" install "$archive" "$staging" "$digest")
  mv "$staging" "$release"
fi
ln -sfn "$release/aweb" "$bin/aweb"

echo "aweb $version is installed."
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "Run this now, and add it to your shell's startup file:"
     echo "  export PATH=\"$bin:\$PATH\"" ;;
esac

# An upgrade reruns the owned wake service from this release, so the service
# runs this release and today's Node.js (docs/design/aweb-cli.md section
# 2.8.1, Upgrades: the bound pair). Only a unit aweb wrote is the owned one
# (internal/wakeservice Host.UnitPath and its marker); without one there is
# nothing to rerun.
case "$(uname -s)" in
  Darwin) unit="$HOME/Library/LaunchAgents/ai.aweb.standing-wake.plist" ;;
  *) config="${XDG_CONFIG_HOME:-}"
     case "$config" in /*) ;; *) config="$HOME/.config" ;; esac
     unit="$config/systemd/user/ai.aweb.standing-wake.service" ;;
esac
if [ -f "$unit" ] && grep -q "Written by aweb wake service install" "$unit"; then
  echo "Updating the wake service to aweb $version..."
  if ! "$release/aweb" wake service install; then
    printf 'install-aweb.sh: the wake service still runs the previous version of aweb. Run this in your own terminal:\n  %s wake service install\n' "$bin/aweb" >&2
    exit 1
  fi
fi
