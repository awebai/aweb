#!/usr/bin/env node
// Writes the release verifier (scripts/aweb-release-verify.cjs) and the
// pins (scripts/aweb-release-pins.json) into scripts/install-aweb.sh, between
// its generated markers, so the installer that is piped to sh carries the
// one verifier and the keys it trusts. Re-cut from the aw series'
// generate_install_verifier.py.
//
//   generate-aweb-install-verifier.mjs [--check] [--pins FILE] [--output FILE]
//
// --check writes nothing and fails when the installer's block is not what
// this would write. --pins and --output write an installer with other pins
// elsewhere, as the tests do.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (name) => fileURLToPath(new URL(name, import.meta.url));
const BEGIN = '# BEGIN generated release verifier: scripts/generate-aweb-install-verifier.mjs writes this block\n';
const END = '# END generated release verifier\n';
const DELIMITER = 'AWEB_RELEASE_VERIFIER';

const stop = (why, code = 1) => { console.error(`generate-aweb-install-verifier: ${why}`); process.exit(code); };
const args = process.argv.slice(2);
let check = false, pinsFile = here('./aweb-release-pins.json'), output = null;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--check') check = true;
  else if (args[i] === '--pins' && args[i + 1]) pinsFile = args[++i];
  else if (args[i] === '--output' && args[i + 1]) output = args[++i];
  else stop(`unexpected argument ${args[i]}`, 2);
}

const pins = JSON.parse(readFileSync(pinsFile, 'utf8'));
const fields = Object.keys(pins).sort().join(',');
if (fields !== 'keys,minimum_version') stop(`${pinsFile} has the fields ${fields}, not keys and minimum_version`);
for (const [id, key] of Object.entries(pins.keys)) {
  if (!/^[a-z0-9][a-z0-9-]*$/.test(id)) stop(`${pinsFile}: ${JSON.stringify(id)} is not a key id`);
  const raw = Buffer.from(key, 'base64');
  if (raw.toString('base64') !== key || raw.length !== 32) stop(`${pinsFile}: key ${id} is not a base64 32-byte Ed25519 public key`);
}
if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$/.test(pins.minimum_version)) {
  stop(`${pinsFile}: minimum_version ${JSON.stringify(pins.minimum_version)} is not a release version`);
}

const source = readFileSync(here('./aweb-release-verify.cjs'), 'utf8');
if (source.split('\n').includes(DELIMITER)) stop(`aweb-release-verify.cjs holds a line ${DELIMITER}`);
const block = BEGIN
  + 'verify_signed() {\n'
  + `  node - "$@" <<'${DELIMITER}'\n`
  + `const AWEB_RELEASE_PINS = ${JSON.stringify({ keys: pins.keys, minimum_version: pins.minimum_version })};\n`
  + source + (source.endsWith('\n') ? '' : '\n')
  + `${DELIMITER}\n`
  + '}\n'
  + END;

const installerFile = here('./install-aweb.sh');
const installer = readFileSync(installerFile, 'utf8');
const start = installer.indexOf(BEGIN), end = installer.indexOf(END);
if (start < 0 || end < start || installer.indexOf(BEGIN, start + 1) >= 0) stop('install-aweb.sh has no single generated block');
const written = installer.slice(0, start) + block + installer.slice(end + END.length);
if (check) {
  if (written !== installer) stop('install-aweb.sh does not carry the current verifier and pins; run scripts/generate-aweb-install-verifier.mjs');
  console.log('install-aweb.sh carries the current verifier and pins');
} else {
  writeFileSync(output ?? installerFile, written, { mode: 0o644 });
}
