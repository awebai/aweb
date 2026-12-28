import "../scripts/test-file-tmpdir.mjs";
// The claim of an agent that cannot hear its mail (packages/channel-core hearing.ts), as `aweb channel stdio`
// makes it through this kernel: what `status` prints of it.
import test from "node:test";
import assert from "node:assert/strict";
import { liveSession, readEvents, setWaiting } from "../lib/instance-events.mjs";
import { hearingLine, waitingLine } from "../lib/status-words.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

test("status names an agent that cannot hear its mail, with the reason, and no longer once it can", async (t) => {
  const fx = v2Deployment(); t.after(() => fx.cleanup());
  const { home } = await fx.spawn("dev", { name: "deaf" });
  const claim = (...args) => { const r = fx.cli(["instance", "waiting", ...args, "--producer", "aweb.messaging", "--home", home, "--json"]); assert.equal(r.status, 0, r.stderr); };
  claim("set", "--reason", "attention", "--message=It cannot hear its mail: unable to verify the first certificate");
  const row = () => { const { waitingOnYou, cannotHearMail } = liveSession(home); return { running: true, waitingOnYou, cannotHearMail }; };
  const deaf = row();
  assert.deepEqual(Object.keys(deaf.cannotHearMail), ["since", "message"]);
  assert.match(hearingLine(deaf), /^! It cannot hear its mail: unable to verify the first certificate \(since .*, under a minute\)$/);
  assert.equal(hearingLine({ ...deaf, running: false }), null);
  assert.deepEqual([deaf.waitingOnYou, waitingLine(deaf)], [null, null], "the note asks nothing");
  claim("clear");
  assert.deepEqual([row().cannotHearMail, hearingLine(row())], [null, null]);
});

test("what an agent asks stays in waitingOnYou while the note is there too, whichever came last", async (t) => {
  const fx = v2Deployment(); t.after(() => fx.cleanup());
  const { home } = await fx.spawn("dev", { name: "asks" });
  const ask = () => setWaiting(home, { producer: "agent", waiting: true, reason: "attention", message: "Which branch?" });
  const note = () => setWaiting(home, { producer: "aweb.messaging", waiting: true, reason: "attention", message: "It cannot hear its mail: HTTP 503" });
  const asked = (why) => {
    const live = liveSession(home);
    assert.deepEqual([live.waitingOnYou.producer, live.waitingOnYou.message, live.cannotHearMail.message], ["agent", "Which branch?", "It cannot hear its mail: HTTP 503"], why);
    const read = readEvents(home);
    assert.deepEqual(read.waitingOnYou, live.waitingOnYou, `${why}: the events read says the same`);
    assert.deepEqual(read.waitingClaims.filter((c) => c.waiting).map((c) => c.producer).sort(), ["agent", "aweb.messaging"], `${why}: both claims are listed`);
  };
  ask(); note();
  asked("the note came last");
  setWaiting(home, { producer: "agent", waiting: false }); ask();
  asked("the question came last");
  setWaiting(home, { producer: "agent", waiting: false });
  assert.equal(liveSession(home).waitingOnYou, null, "the note alone is no question");
  assert.notEqual(liveSession(home).cannotHearMail, null);
});
