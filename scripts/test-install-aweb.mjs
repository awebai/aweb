// scripts/install-aweb.sh as a person runs it from the install page: piped to
// sh, it downloads this platform's release from an aweb-v release over HTTPS,
// verifies every file against the release's checksums.txt and installs it, or
// refuses and installs nothing. The release is scripts/build-aweb-release.sh's,
// served by a local HTTPS server with its own certificate. Builds from the
// committed HEAD, so it needs a clean framework/ and cli/go, a Node that runs
// npm, curl and openssl. Slow: it builds the release once.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const INSTALLER = readFileSync(join(ROOT, 'scripts', 'install-aweb.sh'), 'utf8');
const VERSION = '0.0.1';
const PLATFORM = { 'darwin-arm64': 'darwin-arm64', 'linux-x64': 'linux-amd64' }[`${process.platform}-${process.arch}`];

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

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

before(async () => {
  assert.ok(PLATFORM, `no aweb release for ${process.platform}-${process.arch}`);
  const release = join(root, 'release');
  const built = spawnSync('bash', [join(ROOT, 'scripts', 'build-aweb-release.sh'), '--version', VERSION, '--out', release], { encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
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

// Rewrite one file and its checksums.txt line, as a consistent but wrong release.
function rewrite(dir, name, edit) {
  const file = join(dir, name);
  writeFileSync(file, edit(readFileSync(file, 'utf8')));
  const list = join(dir, 'checksums.txt');
  writeFileSync(list, readFileSync(list, 'utf8').replace(new RegExp(`^[0-9a-f]{64}  ${name}$`, 'm'), `${sha256(readFileSync(file))}  ${name}`));
}

let homes = 0;
function install({ url, version = VERSION, env = {}, path = process.env.PATH, files = {} } = {}) {
  const home = join(root, `home-${++homes}`);
  mkdirSync(home, { mode: 0o700 });
  for (const [name, content] of Object.entries(files)) writeFileSync(join(home, name), content);
  const variables = { HOME: home, PATH: `${nodeBin}:${path}`, CURL_CA_BUNDLE: ca, ...env };
  if (url !== undefined) variables.AWEB_RELEASE_BASE_URL = url;
  // null: no AWEB_VERSION at all.
  if (version !== null) variables.AWEB_VERSION = version;
  // As the install page runs it: curl ... | sh, from wherever the person is.
  const run = spawnSync('sh', ['-s'], { input: INSTALLER, encoding: 'utf8', cwd: home, env: variables });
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
  refused(install({ url: release('twice', dir => appendFileSync(join(dir, 'checksums.txt'), `${'0'.repeat(64)}  ${archive}\n`)) }),
    new RegExp(`checksums\\.txt has more than one entry for ${archive.replaceAll('.', '\\.')}`));
  refused(install({ url: release('no-installer', dir => rmSync(join(dir, installer))) }),
    new RegExp(`could not download ${installer}`));
  refused(install({ url: release('empty-checksums', dir => writeFileSync(join(dir, 'checksums.txt'), '')) }),
    /checksums\.txt has no entry for/);
  // Consistent with its checksums, but not the release asked for.
  refused(install({ url: release('other-version', dir => rewrite(dir, receipt, text => text.replace(`"version": "${VERSION}"`, '"version": "0.0.0-rc.2"'))) }),
    new RegExp(`${receipt.replaceAll('.', '\\.')} is for aweb 0\\.0\\.0-rc\\.2, not ${VERSION.replaceAll('.', '\\.')}`));
  refused(install({ url: release('other-target', dir => rewrite(dir, receipt, text => text.replace(/"target": "[^"]+"/, '"target": "linux/riscv64"'))) }),
    new RegExp(`${receipt.replaceAll('.', '\\.')} is for linux/riscv64`));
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
    ['Darwin', 'x86_64', 0, 'darwin/amd64'], ['Linux', 'aarch64', null, 'linux/arm64'], ['FreeBSD', 'amd64', null, 'freebsd/amd64'],
  ]) {
    refused(install({ url: `${base}/good`, path: fake(system, machine, translated) }),
      new RegExp(`aweb has no release for ${name}: it runs on darwin/arm64 and linux/amd64`));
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

test('piped to sh, the directory it runs from never selects a local install', () => {
  // What a pair beside an install.sh looked like: under curl | sh, $0 is "sh".
  const run = install({ url: release('ambient'), files: { sh: '', 'build-receipt.json': '{"version":"9.9.9"}' } });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Downloading aweb/);
  assert.equal(realpathSync(run.link), join(run.release, 'aweb'));
});
