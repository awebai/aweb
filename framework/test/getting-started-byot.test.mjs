// The getting-started skill's own-server (BYOT) branch (#1774, #1775): a new workspace on the
// person's own aweb server gets the team `<workspace>:ND`, created by `oats aweb setup --create`,
// and aw at oats.aweb's published `tested` version, read from aw-compat.json at the catalog's exact
// oats.aweb ref. Hosted keeps the latest aw. On a private AWID registry (#1966) the registry is
// recorded first with `oats aweb setup --registry RG` (awebai/oats-aweb#284), never by
// AWID_REGISTRY_URL.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const skill = read("skills/oats-getting-started/SKILL.md");
const flat = skill.replace(/\s+/g, " ");
const catalog = JSON.parse(read("package-catalog.json"));
const section = (from, to) => {
  const start = skill.indexOf(from);
  assert.ok(start !== -1, `missing: ${from}`);
  const end = skill.indexOf(to, start);
  assert.ok(end !== -1, `missing after ${from}: ${to}`);
  return skill.slice(start, end);
};
const step4 = section("## 4. Install OATS Desktop", "## 5. ");

// The own-server branch's oats.aweb floor: the first release whose `setup --create` takes `--name`
// on a fresh deployment and that publishes aw-compat.json, and the one the VM run proved.
const FLOOR = "v1.42.1";
// On a private registry: the first release with `setup --registry` (awebai/oats-aweb#284), the one
// #1962's VM run 2 proved the registry step on (#1966, issuecomment-7017472134).
const PRIVATE_FLOOR = "v1.43.0";

test("step 1 asks hosted or own server, with the three non-secret inputs and the prerequisites", () => {
  assert.ok(flat.includes("**Hosted aweb, or their own aweb server?** The line says \"on aweb's hosted service, unless you run your own aweb server\"; hosted is the default."));
  assert.ok(flat.includes("Keep its second half in your own words too: it is how a person with their own server learns this branch exists."), "the own-server option survives a paraphrase of the line");
  for (const input of ["the namespace domain `ND` they control", "the server's public address `U`", "whether their server uses the public AWID registry"]) assert.ok(flat.includes(input), input);
  // A private registry no longer stops the branch (#1966): step 1 takes its origin RG, and the TXT record must name it.
  assert.ok(flat.includes("When it uses a private registry, ask its address too, the registry origin `RG` (`https://…`, the scheme and host only, with no path), also not a secret. Step 9 records it for this deployment."));
  assert.ok(!flat.includes("this skill stops here"), "no private-registry stop");
  assert.ok(flat.includes("On a private registry, that record must name their registry: a key prepared without `--registry RG` gives a record for the public registry, so tell them to check that its value carries `registry=RG`."), "the _awid TXT names the private registry");
  assert.ok(flat.includes("Answers given in the prompt that started you are used without asking."), "the headless path keeps working");
  for (const prerequisite of ["the namespace's controller key on this computer, for this computer account", "the `_awid.ND` DNS record published for that key", "their server reachable at `U`"]) assert.ok(flat.includes(prerequisite), prerequisite);
  assert.ok(flat.includes("Never offer it on a machine found-list, or for an existing workspace"));
  // The yes names the pinned aw, which replaces only a missing or older one (dec-0d099aabf650's open case, settled (b) on #1962).
  assert.ok(flat.includes("on their own aweb server (step 1) `aw` at the version this OATS release was tested with on such a server, when none is installed or the installed one is older (a newer one is kept)"));
  assert.ok(!flat.includes("in place of any other `aw` installed"), "no unqualified replacement");
});

test("step 4 keeps hosted on the latest aw and pins the own server to oats.aweb's tested aw", () => {
  assert.ok(step4.includes("**On hosted aweb** (the default), the latest `aw`:\n\n```bash\nnpm install -g @awebai/aw && aw version\n```"));
  assert.ok(step4.includes('npm install -g "@awebai/aw@<tested>" && aw version && file -L "$(command -v aw)" && uname -m'));
  assert.match(step4, /`aw version`'s first line must be exactly `aw <tested>`, and the `file`\s+line must name this machine's architecture, the one `uname -m` prints/);
  assert.ok(!/allow-scripts|--ignore-scripts|\bnpm pack\b/.test(step4), "no allow-scripts or tarball pre-check (Juan's side, 5853f141)");
  assert.ok(step4.includes(`older than \`${FLOOR}\``), "the floor the reader enforces is named");
  assert.ok(step4.replace(/\s+/g, " ").includes(`on a private registry, older than \`${PRIVATE_FLOOR}\`, the first that records the registry (\`oats aweb setup --registry\`)`), "the private floor is named");
  assert.ok(flat.includes("On a private registry (step 1), add ` private` at the end of the line, after the catalog's path: that branch needs a later `oats.aweb`."));
});

test("steps 5 and 7 on the own server: no sign-in, and the team <workspace>:ND is the only team", () => {
  assert.ok(flat.includes("and creates the team on their own aweb server, which has no account to sign in to."), "step 5 is skipped");
  assert.ok(flat.includes("- **On their own aweb server,** the team is `<workspace>:ND` (here `acme:agents.acme.com`)"));
  assert.ok(flat.includes("It is the only team and the default: no `default:…aweb.ai` team anywhere in the file, and no `localTeams`."));
});

test("the hand-over and Never carry the own-server branch", () => {
  assert.ok(flat.includes("or team T on their own aweb server U, namespace ND, registry public | RG (recorded in `settings.oats.aweb.registry`), aw <tested> (oats.aweb's tested version) or \"aw <version> is newer than the tested <tested>; kept\", its key at <team key path>"));
  assert.ok(flat.includes("- **On their own aweb server:** make or touch the namespace's controller key (`aw id namespace prepare-controller`, `~/.awid`), set or ask for `AWEB_API_KEY`, set `AWID_REGISTRY_URL` (a private registry is recorded by `oats aweb setup --registry` only), or write a hosted `default:…aweb.ai` team or `localTeams` into the workspace."));
  assert.ok(flat.includes("or `<workspace>:ND` on their own aweb server, checked against step 9's create."));
});
