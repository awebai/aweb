import "../scripts/test-file-tmpdir.mjs";
// The tests of partial-cache mechanics (skipPartialMechanics, test/helpers/partial-git.mjs) skip on a git
// older than the kernel's PARTIAL_FETCH_GIT, such as stock Ubuntu's 2.43, a supported git. The GitHub
// workflow's shards set PARTIAL_GIT_REQUIRED_ENV: there none of them may skip, and this test says why
// the run fails on a runner whose git is older (awebai/oats#389, aweb-aehw).
import test from "node:test";
import assert from "node:assert/strict";
import { PARTIAL_FETCH_GIT } from "../lib/remote.mjs";
import { GIT_VERSION_TEXT, PARTIAL_GIT, PARTIAL_GIT_REQUIRED, PARTIAL_GIT_REQUIRED_ENV, skipPartialMechanics } from "./helpers/partial-git.mjs";

test("where the run requires partial-cache mechanics, git keeps a partial cache and none of their tests skips", (t) => {
  t.diagnostic(`git ${GIT_VERSION_TEXT ?? "(unknown version)"}; ${PARTIAL_GIT_REQUIRED_ENV} ${PARTIAL_GIT_REQUIRED ? "set" : "unset"}`);
  if (PARTIAL_GIT_REQUIRED) {
    assert.equal(skipPartialMechanics, false, "no test of partial-cache mechanics skips");
    assert.ok(PARTIAL_GIT, `${PARTIAL_GIT_REQUIRED_ENV} is set and git ${GIT_VERSION_TEXT ?? "(unknown version)"} cannot keep a partial cache (it needs ${PARTIAL_FETCH_GIT.join(".")}): every test of partial-cache mechanics fails here. Give this runner a git of ${PARTIAL_FETCH_GIT.join(".")} or later.`);
    return;
  }
  // Unrequired: they run with a git that keeps a partial cache, and skip, naming the git and #389, without.
  if (PARTIAL_GIT) assert.equal(skipPartialMechanics, false);
  else assert.match(skipPartialMechanics, /^git \S+ cannot keep a partial cache \(it needs 2\.45\).*awebai\/oats#389/);
});
