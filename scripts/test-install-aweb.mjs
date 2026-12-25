// scripts/install-aweb.sh as a person runs it from the install page: piped to
// sh, it downloads this platform's release from an aweb-v release over HTTPS,
// verifies the signed release manifest and every file against it and the
// release's checksums.txt, and installs it, or refuses and installs nothing.
// The release is scripts/build-aweb-release.sh's, signed with a test key by
// scripts/aweb-release-manifest.mjs, and the installer is the committed one
// with that key pinned (scripts/generate-aweb-install-verifier.mjs). A local
// HTTPS server with its own certificate serves the release. Builds from the
// committed HEAD, so it needs a clean framework/ and cli/go, a Node that runs
// npm, curl and openssl. Slow: it builds the release once.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { appendFileSync, chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const VERSION = '0.0.1';
const PLATFORM = { 'darwin-arm64': 'darwin-arm64', 'linux-x64': 'linux-amd64', 'linux-arm64': 'linux-arm64' }[`${process.platform}-${process.arch}`];

// The release and pair builders install into their output once, whose parent
// chain must pass the bundle ownership rule: a shared /tmp does not.
const root = mkdtempSync(join(realpathSync(homedir()), '.aweb-install-test-'));
const served = join(root, 'served');
// The installer refuses a Node.js a group or others can write, as a CI
// runner's tool cache is; it runs this one, through a private wrapper, as
// test-build-aweb-dev-pair.mjs does.
const nodeBin = join(root, 'node-bin');
mkdirSync(nodeBin, { mode: 0o700 });
writeFileSync(join(nodeBin, 'node'), `#!/bin/sh\nexec '${process.execPath}' "$@"\n`, { mode: 0o700 });
let server, base, ca;

// The test release key, pinned in the installer the tests run, and another.
const keypair = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { privateKey, raw: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
};
const releaseKey = keypair(), otherKey = keypair();
const script = name => join(ROOT, 'scripts', name);
// An installer with these pins, as the generator writes one.
function pinnedInstaller(name, pins) {
  const pinsFile = join(root, `${name}-pins.json`), output = join(root, `${name}-install-aweb.sh`);
  writeFileSync(pinsFile, JSON.stringify(pins));
  const generated = spawnSync(process.execPath, [script('generate-aweb-install-verifier.mjs'), '--pins', pinsFile, '--output', output], { encoding: 'utf8' });
  assert.equal(generated.status, 0, generated.stderr);
  return { pinsFile, installer: readFileSync(output, 'utf8') };
}
const PINNED = pinnedInstaller('test', { keys: { 'aweb-test': releaseKey.raw }, minimum_version: VERSION });
const INSTALLER = PINNED.installer;

// Sign the release in dir with key, as the operator does: the publisher
// attaches the raw signature of release-statement.txt.
function signRelease(dir, key = releaseKey, keyId = 'aweb-test') {
  const raw = join(dir, '..', 'raw-signature');
  writeFileSync(raw, sign(null, readFileSync(join(dir, 'release-statement.txt')), key.privateKey));
  rmSync(join(dir, 'release-manifest.sig'), { force: true });
  const attached = spawnSync(process.execPath, [script('aweb-release-manifest.mjs'), 'attach-signature', '--dir', dir, '--key-id', keyId,
    '--raw-signature', raw, '--pins', PINNED.pinsFile], { encoding: 'utf8' });
  rmSync(raw);
  return attached;
}
// The envelope another signer writes, which the publisher would refuse to
// attach: a key the installer does not trust, or does not pin.
function forgeSignature(dir, key, keyId) {
  const statement = readFileSync(join(dir, 'release-statement.txt'));
  const fields = { key_id: keyId, signature: sign(null, statement, key.privateKey).toString('base64'), statement: statement.toString('base64') };
  writeFileSync(join(dir, 'release-manifest.sig'), JSON.stringify(fields) + '\n');
}
// Write and sign a new manifest over dir's files: a consistent release,
// signed by the release key, whatever its files say.
function resign(dir, version = VERSION) {
  const commit = JSON.parse(readFileSync(join(dir, 'release-manifest.json'), 'utf8')).source_commit;
  for (const name of ['release-manifest.json', 'release-statement.txt', 'release-manifest.sig']) rmSync(join(dir, name), { force: true });
  const created = spawnSync(process.execPath, [script('aweb-release-manifest.mjs'), 'create', '--dir', dir, '--version', version, '--commit', commit], { encoding: 'utf8' });
  assert.equal(created.status, 0, created.stderr);
  const signed = signRelease(dir);
  assert.equal(signed.status, 0, signed.stderr);
}

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

before(async () => {
  assert.ok(PLATFORM, `no aweb release for ${process.platform}-${process.arch}`);
  const release = join(root, 'release');
  const built = spawnSync('bash', [join(ROOT, 'scripts', 'build-aweb-release.sh'), '--version', VERSION, '--out', release], { encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const signed = signRelease(release);
  assert.equal(signed.status, 0, signed.stderr);
  // Each case is a copy of the release, served under its own path.
  mkdirSync(served);
  cpSync(release, join(served, 'release'), { recursive: true });

  ca = join(root, 'cert.pem');
  const key = join(root, 'key.pem');
  const cert = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', ca], { encoding: 'utf8' });
  assert.equal(cert.status, 0, cert.stderr);
  // In its own process, because each install runs synchronously.
  server = spawn(process.execPath, ['-e', `
const https = require('https'), fs = require('fs'), path = require('path');
const [root, key, cert] = process.argv.slice(1);
https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (req, res) => {
  const url = new URL(req.url, 'https://x'), page = url.searchParams.get('page');
  const file = path.join(root, decodeURIComponent(url.pathname) + (page ? '.page' + page : ''));
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end(); }
  res.writeHead(200); res.end(fs.readFileSync(file));
}).listen(0, '127.0.0.1', function () { console.log(this.address().port); });
`, served, key, ca], { stdio: ['ignore', 'pipe', 'inherit'] });
  const port = await new Promise((resolve, reject) => {
    server.stdout.once('data', data => resolve(String(data).trim()));
    server.once('exit', code => reject(new Error(`the release server stopped: ${code}`)));
  });
  base = `https://127.0.0.1:${port}`;
});

after(() => {
  server?.kill();
  rmSync(root, { recursive: true, force: true });
});

// A copy of the release served at BASE/NAME/aweb-vVERSION/, changed by `change`.
function release(name, change = () => {}) {
  const dir = join(served, name, `aweb-v${VERSION}`);
  cpSync(join(served, 'release'), dir, { recursive: true });
  change(dir);
  return `${base}/${name}`;
}

// Rewrite one file and its checksums.txt line, and sign the result: a
// consistent, signed, but wrong release.
function rewrite(dir, name, edit) {
  const file = join(dir, name);
  writeFileSync(file, edit(readFileSync(file, 'utf8')));
  const list = join(dir, 'checksums.txt');
  writeFileSync(list, readFileSync(list, 'utf8').replace(new RegExp(`^[0-9a-f]{64}  ${name}$`, 'm'), `${sha256(readFileSync(file))}  ${name}`));
  resign(dir);
}

let homes = 0;
function install({ url, version = VERSION, env = {}, path = process.env.PATH, files = {}, installer = INSTALLER } = {}) {
  const home = join(root, `home-${++homes}`);
  mkdirSync(home, { mode: 0o700 });
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(home, name)), { recursive: true });
    writeFileSync(join(home, name), content);
  }
  const variables = { HOME: home, PATH: `${nodeBin}:${path}`, CURL_CA_BUNDLE: ca, ...env };
  if (url !== undefined) variables.AWEB_RELEASE_BASE_URL = url;
  // null: no AWEB_VERSION at all.
  if (version !== null) variables.AWEB_VERSION = version;
  // As the install page runs it: curl ... | sh, from wherever the person is.
  const run = spawnSync('sh', ['-s'], { input: installer, encoding: 'utf8', cwd: home, env: variables });
  return { ...run, home, release: join(home, '.local', 'share', 'aweb', version ?? ''), link: join(home, '.local', 'bin', 'aweb') };
}

function refused(run, reason) {
  assert.equal(run.status, 1, `expected a refusal: ${run.stdout}${run.stderr}`);
  assert.match(run.stderr, reason);
  assert.equal(existsSync(join(run.home, '.local', 'share', 'aweb', VERSION)), false, 'a refused release was installed');
  assert.equal(existsSync(run.link), false, 'a refused install left a command');
}

test('the release for this platform is downloaded, verified and installed, and a rerun changes nothing', () => {
  const url = release('good');
  const first = install({ url });
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, new RegExp(`aweb ${VERSION.replaceAll('.', '\\.')} is installed`));
  assert.equal(realpathSync(first.link), join(first.release, 'aweb'));
  const version = spawnSync(first.link, ['version', '--json'], { encoding: 'utf8', env: { HOME: first.home, PATH: `${nodeBin}:${process.env.PATH}` } });
  assert.equal(JSON.parse(version.stdout).version, VERSION);
  const again = spawnSync('sh', ['-s'], { input: INSTALLER, encoding: 'utf8', cwd: first.home,
    env: { HOME: first.home, PATH: `${nodeBin}:${process.env.PATH}`, CURL_CA_BUNDLE: ca, AWEB_RELEASE_BASE_URL: url, AWEB_VERSION: VERSION } });
  assert.equal(again.status, 0, again.stderr);
  assert.equal(readlinkSync(first.link), join(first.release, 'aweb'));
});

// The wake service's unit, where this platform's manager reads it
// (internal/wakeservice Host.UnitPath), and the line aweb writes into it.
const WAKE_UNIT = process.platform === 'darwin' ? 'Library/LaunchAgents/ai.aweb.standing-wake.plist' : '.config/systemd/user/ai.aweb.standing-wake.service';
const OWNED = '<!-- Written by aweb wake service install; rerun it to update this unit, and aweb wake service remove to remove it. -->\n';

// An upgrade reruns the owned wake service from the new release, so the
// service runs the new release and today's Node.js (aweb-aeih,
// docs/design/aweb-cli.md section 2.8.1, Upgrades). Without an owned unit,
// including a unit aweb did not write, it changes nothing.
test('an install touches no wake service unless aweb wrote one', () => {
  const url = release('no-wake');
  for (const files of [{}, { [WAKE_UNIT]: 'someone else\'s unit\n' }]) {
    const run = install({ url, files });
    assert.equal(run.status, 0, run.stderr);
    assert.doesNotMatch(run.stdout + run.stderr, /wake service/);
  }
});

// Where the rerun is refused (here: HOME is not the person's own, which the
// wake service refuses), the install says the service still runs the
// previous release, prints the one command that updates it, and fails: the
// upgrade is not finished.
test('an upgrade reruns the owned wake service, and says so when that is refused', () => {
  const url = release('owned-wake');
  const run = install({ url, files: { [WAKE_UNIT]: OWNED } });
  assert.equal(run.status, 1, `${run.stdout}${run.stderr}`);
  assert.match(run.stdout, new RegExp(`aweb ${VERSION.replaceAll('.', '\\.')} is installed`));
  assert.match(run.stdout, /Updating the wake service/);
  assert.match(run.stderr, /wake_service_home|your own HOME/);
  assert.match(run.stderr, new RegExp(`the wake service still runs the previous version of aweb\\. Run this in your own terminal:\\n  ${join(run.home, '.local', 'bin', 'aweb').replaceAll('.', '\\.')} wake service install`));
  assert.equal(realpathSync(run.link), join(run.release, 'aweb'));
});

test('a release without its checksums, or whose files do not match them, is refused before anything is installed', () => {
  const archive = `aweb-${VERSION}-${PLATFORM}.tar.gz`, installer = `aweb-release-pair-${PLATFORM}`, receipt = `build-receipt-${PLATFORM}.json`;
  refused(install({ url: release('no-checksums', dir => rmSync(join(dir, 'checksums.txt'))) }),
    /could not download checksums\.txt/);
  refused(install({ url: release('changed-archive', dir => appendFileSync(join(dir, archive), 'x')) }),
    new RegExp(`${archive.replaceAll('.', '\\.')} does not match checksums\\.txt`));
  refused(install({ url: release('changed-installer', dir => appendFileSync(join(dir, installer), 'x')) }),
    new RegExp(`${installer} does not match checksums\\.txt`));
  refused(install({ url: release('unlisted', dir => rewrite(dir, 'checksums.txt', text => text.replace(new RegExp(`^.*  ${receipt}\\n`, 'm'), ''))) }),
    new RegExp(`checksums\\.txt has no entry for ${receipt.replaceAll('.', '\\.')}`));
  refused(install({ url: release('twice', dir => { appendFileSync(join(dir, 'checksums.txt'), `${'0'.repeat(64)}  ${archive}\n`); resign(dir); }) }),
    new RegExp(`checksums\\.txt has more than one entry for ${archive.replaceAll('.', '\\.')}`));
  refused(install({ url: release('no-installer', dir => rmSync(join(dir, installer))) }),
    new RegExp(`could not download ${installer}`));
  refused(install({ url: release('empty-checksums', dir => { writeFileSync(join(dir, 'checksums.txt'), ''); resign(dir); }) }),
    /checksums\.txt has no entry for/);
  // Consistent with its checksums, but not the release asked for.
  refused(install({ url: release('other-version', dir => rewrite(dir, receipt, text => text.replace(`"version": "${VERSION}"`, '"version": "0.0.0-rc.2"'))) }),
    new RegExp(`${receipt.replaceAll('.', '\\.')} is for aweb 0\\.0\\.0-rc\\.2, not ${VERSION.replaceAll('.', '\\.')}`));
  refused(install({ url: release('other-target', dir => rewrite(dir, receipt, text => text.replace(/"target": "[^"]+"/, '"target": "linux/riscv64"'))) }),
    new RegExp(`${receipt.replaceAll('.', '\\.')} is for linux/riscv64`));
});

test('a release that is not signed by a pinned key, for this version, over these files, is refused before anything is installed', () => {
  const archive = `aweb-${VERSION}-${PLATFORM}.tar.gz`;
  refused(install({ url: release('no-manifest', dir => rmSync(join(dir, 'release-manifest.json'))) }),
    /could not download release-manifest\.json/);
  refused(install({ url: release('unsigned', dir => rmSync(join(dir, 'release-manifest.sig'))) }),
    /could not download release-manifest\.sig/);
  refused(install({ url: release('other-key', dir => forgeSignature(dir, otherKey, 'aweb-test')) }), /not signed by pinned key aweb-test/);
  refused(install({ url: release('unpinned-key', dir => forgeSignature(dir, otherKey, 'aweb-other')) }), /signed with key "aweb-other", which this installer does not pin/);
  // checksums.txt changed after signing: refused before any other file is downloaded.
  refused(install({ url: release('changed-checksums', dir => appendFileSync(join(dir, 'checksums.txt'), `${'0'.repeat(64)}  extra\n`)) }),
    /checksums\.txt does not match the signed manifest/);
  // An archive changed with its checksums.txt line, not re-signed.
  refused(install({ url: release('changed-pair', dir => {
    appendFileSync(join(dir, archive), 'x');
    const list = join(dir, 'checksums.txt');
    writeFileSync(list, readFileSync(list, 'utf8').replace(new RegExp(`^[0-9a-f]{64}  ${archive.replaceAll('.', '\\.')}$`, 'm'), `${sha256(readFileSync(join(dir, archive)))}  ${archive}`));
  }) }), /checksums\.txt does not match the signed manifest/);
  // Signed by the release key, for another version, at this version's address.
  refused(install({ url: release('signed-other-version', dir => resign(dir, '0.0.2')) }), /signed as aweb 0\.0\.2, not 0\.0\.1/);
  // A release older than the installer's minimum.
  const floor = pinnedInstaller('floor', { keys: { 'aweb-test': releaseKey.raw }, minimum_version: '0.0.2' });
  refused(install({ url: `${base}/good`, installer: floor.installer }), /aweb 0\.0\.1 is older than 0\.0\.2/);
});

// The committed installer pins no key yet: checksums.txt is the check, as for
// aweb 0.1.0 and the installer the install page pins, and the release
// workflow publishes without a signature under the same pins.
test('while it pins no key, the installer checks checksums.txt only, and still refuses a file that does not match it', () => {
  const committed = readFileSync(script('install-aweb.sh'), 'utf8');
  const pinned = spawnSync(process.execPath, [script('aweb-release-verify.cjs'), '--pins', script('aweb-release-pins.json'), 'pinned'], { encoding: 'utf8' });
  assert.equal(pinned.stdout, 'checksums\n', 'the committed pins name a key: this test is for the installer before the keys');
  const unsigned = (dir) => { for (const name of ['release-manifest.json', 'release-statement.txt', 'release-manifest.sig']) rmSync(join(dir, name)); };
  const run = install({ url: release('checksums-only', unsigned), installer: committed });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(readlinkSync(run.link), join(run.release, 'aweb'));
  const archive = `aweb-${VERSION}-${PLATFORM}.tar.gz`;
  refused(install({ url: release('checksums-only-changed', dir => { unsigned(dir); appendFileSync(join(dir, archive), 'x'); }), installer: committed }),
    new RegExp(`${archive.replaceAll('.', '\\.')} does not match checksums\\.txt`));
  refused(install({ url: release('checksums-only-missing', dir => { unsigned(dir); rmSync(join(dir, 'checksums.txt')); }), installer: committed }),
    /could not download checksums\.txt/);
  // The same release with a key pinned: no signature, no install.
  refused(install({ url: `${base}/checksums-only` }), /could not download release-manifest\.json/);
  // Pins the verifier cannot read are a refusal, never checksums.
  refused(install({ url: `${base}/checksums-only`, installer: committed.replace(/^const AWEB_RELEASE_PINS = .*;$/m, 'const AWEB_RELEASE_PINS = {"minimum_version":"0.0.0"};') }),
    /release pins are unusable/);
});

test('a release source that is not HTTPS, a version that is not a release version, or a mirror without a version is refused', () => {
  refused(install({ url: `http://127.0.0.1:1/x` }), /AWEB_RELEASE_BASE_URL must be an https:\/\/ URL/);
  for (const version of ['dev', '1.2', 'v0.0.0-rc.1', 'aweb-v0.0.0-rc.1', '0.0.0rc1']) {
    refused(install({ url: `${base}/good`, version }), /AWEB_VERSION must be X\.Y\.Z or X\.Y\.Z-rc\.N/);
  }
  refused(install({ url: `${base}/good`, version: null }), /AWEB_RELEASE_BASE_URL needs AWEB_VERSION/);
});

test('a platform without a release is refused, naming the platforms that have one', () => {
  const fake = (system, machine, translated) => {
    const bin = join(root, `uname-${system}-${machine}-${translated}`);
    mkdirSync(bin);
    writeFileSync(join(bin, 'uname'), `#!/bin/sh\ncase "$1" in -s) echo ${system} ;; -m) echo ${machine} ;; esac\n`);
    writeFileSync(join(bin, 'sysctl'), `#!/bin/sh\n${translated === null ? 'exit 1' : `echo ${translated}`}\n`);
    chmodSync(join(bin, 'uname'), 0o755);
    chmodSync(join(bin, 'sysctl'), 0o755);
    return `${bin}:${process.env.PATH}`;
  };
  for (const [system, machine, translated, name] of [
    ['Darwin', 'x86_64', 0, 'darwin/amd64'], ['Linux', 'riscv64', null, 'linux/riscv64'], ['FreeBSD', 'amd64', null, 'freebsd/amd64'],
  ]) {
    refused(install({ url: `${base}/good`, path: fake(system, machine, translated) }),
      new RegExp(`aweb has no release for ${name}: it runs on darwin/arm64, linux/amd64 and linux/arm64`));
  }
  // Linux on arm64, as uname spells it there, asks for the linux-arm64 pair.
  for (const machine of ['aarch64', 'arm64']) {
    const run = install({ url: release(`linux-${machine}`), path: fake('Linux', machine, null) });
    if (PLATFORM === 'linux-arm64') assert.equal(run.status, 0, run.stderr);
    else assert.match(run.stdout, /Downloading aweb 0\.0\.1 for linux\/arm64/, run.stderr);
  }
  // An Apple silicon Mac whose shell runs under Rosetta reports x86_64: it
  // gets the Apple silicon release, which only an Apple silicon Mac can run.
  if (PLATFORM === 'darwin-arm64') {
    const rosetta = install({ url: release('rosetta'), path: fake('Darwin', 'x86_64', 1) });
    assert.equal(rosetta.status, 0, rosetta.stderr);
  }
});

// A release list in GitHub's API form, served as pages of at most 100.
function list(name, releases) {
  const dir = join(served, name);
  mkdirSync(dir, { recursive: true });
  for (let page = 1; page === 1 || (page - 1) * 100 < releases.length; page++) {
    writeFileSync(join(dir, `releases.page${page}`), JSON.stringify(releases.slice((page - 1) * 100, page * 100)));
  }
  return `${base}/${name}/releases`;
}
const tagged = (tag, extra = {}) => ({ tag_name: tag, draft: false, prerelease: false, ...extra });

test('without AWEB_VERSION it installs the highest aweb release, read from every page of the list', () => {
  const url = release('newest');
  // Newest first, as GitHub lists them: another product's hundred releases,
  // an older aweb line patched after this one, a release candidate and a draft.
  const releases = [
    ...Array.from({ length: 100 }, (_, i) => tagged(`server-v1.${i}.0`)),
    tagged('aweb-v0.0.0'), tagged('aweb-v0.0.2-rc.1', { prerelease: true }), tagged('aweb-v0.0.3', { draft: true }),
    tagged(`aweb-v${VERSION}`), tagged('aweb-v0.0.1-rc.1', { prerelease: true }),
  ];
  const run = install({ url, version: null, env: { AWEB_RELEASES_API_URL: list('listed', releases) } });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, new RegExp(`Downloading aweb ${VERSION.replaceAll('.', '\\.')} for`));
  assert.equal(realpathSync(run.link), join(run.home, '.local', 'share', 'aweb', VERSION, 'aweb'));

  refused(install({ url, version: null, env: { AWEB_RELEASES_API_URL: list('none', [tagged('server-v1.0.0'), tagged('aweb-v9.0.0-rc.1', { prerelease: true })]) } }),
    /found no aweb release in the newest 100 releases/);
  refused(install({ url, version: null, env: { AWEB_RELEASES_API_URL: `${base}/absent/releases` } }),
    /could not list the aweb releases/);
  refused(install({ url, version: null, env: { AWEB_RELEASES_API_URL: 'http://127.0.0.1:1/releases' } }),
    /AWEB_RELEASES_API_URL must be an https:\/\/ URL/);
});

// A Node.js another user could change is refused before anything is
// downloaded, naming every path that breaks the rule, with its owner, as
// aweb's own proof does (aweb-adyx.11.19, item 1, from the customer walk's
// nodejs.org tarball unpacked as root). The installer runs as another
// operator (a Node --import shim), so every path the test owns is someone
// else's: it proposes no command for them, and points to a Node.js of the
// operator's own. The operator's own group-writable directory, as nvm makes
// one, gets a chmod, alone on its line.
test('a Node.js another user could change is refused, naming every path, before anything is downloaded', () => {
  const shim = join(root, 'another-operator.mjs');
  writeFileSync(shim, 'const euid = process.geteuid() + 1; process.geteuid = () => euid;\n');
  const uid = process.geteuid();
  const says = (run, said) => assert.ok(run.stderr.includes(said), `the refusal does not say ${JSON.stringify(said)}:\n${run.stderr}`);

  const another = install({ url: 'https://127.0.0.1:9/never', env: { NODE_OPTIONS: `--import=${pathToFileURL(shim)}` } });
  refused(another, /other users may be able to change your Node\.js, so aweb would not run it/);
  const wrapper = join(nodeBin, 'node');
  says(another, `\n  ${wrapper} is owned by uid ${uid}\n`);
  says(another, `\n  ${nodeBin} is owned by uid ${uid}\n`);
  says(another, `owned by you (uid ${uid + 1}) or root`);
  says(another, 'https://nodejs.org/en/download');
  assert.doesNotMatch(another.stderr, /chown|chmod/);
  assert.doesNotMatch(another.stdout + another.stderr, /Downloading/);

  const shared = join(root, 'group-bin');
  mkdirSync(shared, { mode: 0o700 });
  writeFileSync(join(shared, 'node'), `#!/bin/sh\nexec '${process.execPath}' "$@"\n`, { mode: 0o700 });
  chmodSync(shared, 0o770);
  // Not on Linux, where a group proven private is excused, as a CI runner's own is: the next test.
  const elsewhere = join(root, 'not-linux.mjs');
  writeFileSync(elsewhere, "Object.defineProperty(process, 'platform', { value: 'darwin' });\n");
  const own = install({ url: 'https://127.0.0.1:9/never', env: { PATH: `${shared}:${process.env.PATH}`, NODE_OPTIONS: `--import=${pathToFileURL(elsewhere)}` } });
  refused(own, /other users may be able to change your Node\.js/);
  says(own, `\n  chmod g-w ${shared}\n`);
  assert.doesNotMatch(own.stderr, /sudo|go-w/);
  assert.doesNotMatch(own.stdout + own.stderr, /Downloading/);
});

// On Linux, nvm under Ubuntu's umask 002 leaves every directory above Node
// group-writable by the operator's private group. The installer excuses that
// group's write once the name service proves it holds no member but the
// operator, and otherwise refuses as before, saying why. A preloaded shim
// plays Linux: process.platform, /etc/nsswitch.conf and getent's answers.
test('on Linux, a proven private group may write above Node; an unproven one is refused with the reason', () => {
  const shared = join(root, 'private-group-bin');
  mkdirSync(shared, { mode: 0o700 });
  writeFileSync(join(shared, 'node'), `#!/bin/sh\nexec '${process.execPath}' "$@"\n`, { mode: 0o700 });
  chmodSync(shared, 0o770);
  const gid = statSync(shared).gid, uid = process.geteuid();
  const shim = join(root, 'linux-name-service.mjs');
  writeFileSync(shim, `import fs from 'node:fs';
import cp from 'node:child_process';
const fake = JSON.parse(fs.readFileSync(process.env.AWEB_TEST_NAME_SERVICE, 'utf8'));
Object.defineProperty(process, 'platform', { value: 'linux' });
const readFileSync = fs.readFileSync, statSync = fs.statSync, readdirSync = fs.readdirSync, execFileSync = cp.execFileSync;
fs.readdirSync = (p, ...rest) => p === '/etc/userdb' ? (fake.userdb || []) : readdirSync(p, ...rest);
fs.readFileSync = (p, ...rest) => p === '/etc/nsswitch.conf' ? fake.nsswitch : readFileSync(p, ...rest);
fs.statSync = (p, ...rest) => p === '/usr/bin/getent' ? { isFile: () => true } : statSync(p, ...rest);
cp.execFileSync = (bin, args, ...rest) => {
  if (bin !== '/usr/bin/getent') return execFileSync(bin, args, ...rest);
  if (fake.timeout) { const e = new Error('spawnSync /usr/bin/getent ETIMEDOUT'); e.code = 'ETIMEDOUT'; throw e; }
  return fake[args[0]];
};
`);
  const nss = 'passwd: files systemd\ngroup: files systemd\nhosts: files dns\n';
  const passwd = `root:x:0:0:root:/root:/bin/bash\npat:x:${uid}:${gid}::/home/pat:/bin/bash\n`;
  const run = (fake) => {
    const file = join(root, `name-service-${Math.random().toString(36).slice(2)}.json`);
    writeFileSync(file, JSON.stringify(fake));
    return install({ url: 'https://127.0.0.1:9/never', env: { PATH: `${shared}:${process.env.PATH}`, NODE_OPTIONS: `--import=${pathToFileURL(shim)}`, AWEB_TEST_NAME_SERVICE: file } });
  };
  const notOwnership = (r) => assert.doesNotMatch(r.stderr, /other users may be able to change your Node\.js/, r.stderr);
  const says = (r, said) => {
    refused(r, /other users may be able to change your Node\.js/);
    assert.ok(r.stderr.includes(said), `the refusal does not say ${JSON.stringify(said)}:\n${r.stderr}`);
    assert.ok(r.stderr.includes(`\n  chmod g-w ${shared}\n`), r.stderr);
    assert.doesNotMatch(r.stdout + r.stderr, /Downloading/);
  };
  const why = `${shared} is writable by another user: its group (gid ${gid}) is not one only you are in: `;

  notOwnership(run({ nsswitch: nss, passwd, group: `root:x:0:\npat:x:${gid}:\n` }));
  // A second name for the operator's uid, listed in the group, is the operator.
  notOwnership(run({ nsswitch: 'passwd: files\ngroup: files\n', passwd: passwd + `pat2:x:${uid}:${gid}::/home/pat:/bin/sh\n`, group: `pat:x:${gid}:pat2\n` }));
  says(run({ nsswitch: nss, passwd, group: `pat:x:${gid}:\npatdup:x:${gid}:mallory\n` }), `${why}the group patdup (gid ${gid}) also lists mallory as a member`);
  says(run({ nsswitch: nss, passwd: passwd + `mallory:x:${uid + 7}:${gid}::/home/m:/bin/sh\n`, group: `pat:x:${gid}:\n` }), `${why}the account mallory (uid ${uid + 7}) also has group ${gid} as its primary group`);
  says(run({ nsswitch: 'passwd: files systemd sss\ngroup: files systemd sss\n', passwd, group: `pat:x:${gid}:\n` }), `${why}the name service reads passwd from "files systemd sss", not only files and systemd`);
  says(run({ nsswitch: 'passwd: files [NOTFOUND=return] systemd\ngroup: files systemd\n', passwd, group: `pat:x:${gid}:\n` }), `${why}the name service reads passwd from "files [NOTFOUND=return] systemd"`);
  says(run({ nsswitch: nss + 'initgroups: files sss\n', passwd, group: `pat:x:${gid}:\n` }), `${why}the name service reads initgroups from "files sss", not only files and systemd`);
  notOwnership(run({ nsswitch: nss + 'initgroups: files\n', passwd, group: `pat:x:${gid}:\n` }));
  says(run({ nsswitch: nss, passwd, group: `pat:x:${gid}:\n`, timeout: true }), `${why}the accounts cannot be listed: spawnSync /usr/bin/getent ETIMEDOUT`);
  says(run({ nsswitch: nss, passwd: `pat:x:${uid}:${gid + 1}::/home/pat:/bin/bash\n`, group: `pat:x:${gid}:\n` }), `${why}group ${gid} is not your primary group`);
  says(run({ nsswitch: nss, passwd, group: `pat:x:${gid}:\n`, userdb: ['quinn:pat.membership'] }), `${why}the systemd userdb drop-in /etc/userdb/quinn:pat.membership names group ${gid}`);
  notOwnership(run({ nsswitch: nss, passwd, group: `pat:x:${gid}:\nusers:x:100:pat\n`, userdb: ['quinn:users.membership', 'quinn.user'] }));
});

// A Node.js older than 16 gets the floor message before anything else runs
// it, the ownership check included, whose String.prototype.replaceAll needs
// Node 15 (aweb-aegn.12.5). The stand-in is this Node, preloaded to report
// 14.21.3 and to lack what Node 14 lacks.
test('a Node.js older than 16 is told the floor, and nothing is installed', () => {
  const shim = join(root, 'node-14.mjs');
  writeFileSync(shim, 'Object.defineProperty(process, "versions", { value: { ...process.versions, node: "14.21.3" } });\n'
    + 'Object.defineProperty(process, "version", { value: "v14.21.3" });\ndelete String.prototype.replaceAll;\n');
  const old = install({ url: 'https://127.0.0.1:9/never', env: { NODE_OPTIONS: `--import=${pathToFileURL(shim)}` } });
  refused(old, /^install-aweb\.sh: aweb needs Node\.js 16 or later; this is 14\.21\.3\.$/m);
  assert.ok(old.stderr.includes('https://nodejs.org/en/download'), old.stderr);
  assert.doesNotMatch(old.stderr, /replaceAll|TypeError|other users may/);
  assert.doesNotMatch(old.stdout + old.stderr, /Downloading/);
});

test('piped to sh, the directory it runs from never selects a local install', () => {
  // What a pair beside an install.sh looked like: under curl | sh, $0 is "sh".
  const run = install({ url: release('ambient'), files: { sh: '', 'build-receipt.json': '{"version":"9.9.9"}' } });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Downloading aweb/);
  assert.equal(realpathSync(run.link), join(run.release, 'aweb'));
});
