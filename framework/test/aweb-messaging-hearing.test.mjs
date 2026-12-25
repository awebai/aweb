import "../scripts/test-file-tmpdir.mjs";
// The claim of an agent that cannot hear its mail (packages/channel-core hearing.ts), as `aweb channel stdio`
// makes it through this kernel: what `status` prints of it.
import test from "node:test";
import assert from "node:assert/strict";
import { liveWaiting } from "../lib/instance-events.mjs";
import { waitingLine } from "../lib/status-words.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

test("status names an agent that cannot hear its mail, with the reason, and no longer once it can", async (t) => {
  const fx = v2Deployment(); t.after(() => fx.cleanup());
  const { home } = await fx.spawn("dev", { name: "deaf" });
  const claim = (...args) => { const r = fx.cli(["instance", "waiting", ...args, "--producer", "aweb.messaging", "--home", home, "--json"]); assert.equal(r.status, 0, r.stderr); };
  claim("set", "--reason", "attention", "--message=It cannot hear its mail: unable to verify the first certificate");
  assert.match(waitingLine({ running: true, waitingOnYou: liveWaiting(home) }), /^! needs input \(attention\).*: It cannot hear its mail: unable to verify the first certificate$/);
  claim("clear");
  assert.equal(liveWaiting(home), null);
});
