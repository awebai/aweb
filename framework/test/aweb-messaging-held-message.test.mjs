import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's second read of a message that waited in the stream bridge across a stop
// (lib/held-message.mjs): what the record holds, which answer of the client is that message, and what
// the turn says of its sender. The bridge's own test runs it with a stand-in client
// (aweb-messaging-stream-bridge.test.mjs), and the stack test with the real one.
import test from "node:test";
import assert from "node:assert/strict";
import { awakeningAgain, heldMessage, messageAgain, needsVerdict, readAgainArgs, uncheckedLive, uncheckedNow, verdictOf } from "../oats-package/capabilities/aweb-messaging/lib/held-message.mjs";
import { fromPerson } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";

const MAIL = "11111111-1111-4111-8111-111111111111", THREAD = "22222222-2222-4222-8222-222222222222";
const PERSON = "did:aw:SeatsOwnPerson", AGENT = "did:aw:AnAgent", LOCAL = "did:key:z6MkLocalAgent";
const held = { kind: "mail", meta: { from: "acme.com/ana", message_id: MAIL, conversation_id: THREAD, sent_at: "2026-12-23T10:00:00Z" } };
const message = (more = {}) => ({ message_id: MAIL, conversation_id: THREAD, from_address: "acme.com/ana", from_did: LOCAL, subject: "The count", body: "What is 2 + 2?", created_at: "2026-12-23T10:00:00Z", verification_status: "verified", ...more });
const verdict = (id, reason, more = {}) => ({ id, responsibility: { outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason, ...more } });
const again = (of, chain = null, record = held) => awakeningAgain(record, of, { verdict: chain, client: "aweb" });
const chat = { kind: "chat", meta: { from: "ana", message_id: MAIL, session_id: "s-1" } };
const isPerson = (turn) => fromPerson(turn, PERSON);

test("a record says which message waits, and nothing of what it says or of who was verified", () => {
  const meta = { ...held.meta, type: "mail", subject: "The count", trust_status: "verified", verified: "true", responsibility: "{}" };
  assert.deepEqual(heldMessage({ kind: "mail", content: "What is 2 + 2?", meta }), held);
  assert.deepEqual(readAgainArgs(held), ["mail", "show", `--message-id=${MAIL}`, "--json"]);
  assert.deepEqual(readAgainArgs({ kind: "chat", meta: { message_id: MAIL, session_id: "s-1" } }), ["chat", "history", "--session-id=s-1", `--message-id=${MAIL}`, "--json"]);
});

test("the client's answer is the held message only when it holds that one message, in its own conversation, decrypted", () => {
  const answer = (...messages) => messageAgain(held, JSON.stringify({ messages }));
  assert.equal(answer(message())?.body, "What is 2 + 2?");
  assert.equal(answer(), null);
  assert.equal(answer(message(), message()), null);
  assert.equal(answer(message({ message_id: THREAD })), null);
  assert.equal(answer(message({ conversation_id: MAIL })), null, "the service moved it to another thread");
  assert.equal(answer(message({ decrypt_error: "no key" })), null);
  for (const other of ["", "not JSON", "null", "{}", '{"messages":{}}']) assert.equal(messageAgain(held, other), null, other);
});

test("the turn says of the sender what the seat's channel says, by what the client checked now", () => {
  const trust = ({ meta }) => [meta.trust_status, meta.verified];
  // Every sender that the client verified needs the check of its chain, the person too.
  for (const from_stable_id of [PERSON, AGENT, undefined]) assert.equal(needsVerdict(message({ from_stable_id })), true);
  assert.equal(needsVerdict(message({ verification_status: "failed" })), false);

  const agent = message({ from_stable_id: AGENT });
  const cases = [
    ["a registered agent with its chain", agent, verdict(AGENT, "verified", { outcome: "nearest_human", human_id: PERSON, identity_valid: true, kind: "agent" }), ["verified", "true"], true],
    ["a local agent with no chain", message(), verdict(LOCAL, "legacy_no_chain"), ["verified", "true"], true],
    // Evidence that cannot be read says nothing against a sender: a registered one is then not verified.
    ["a registered agent whose evidence cannot be read", agent, verdict(AGENT, "evidence_unavailable", { outcome: "unavailable" }), ["unverified", "false"], true],
    ["a local agent whose evidence cannot be read", message(), verdict(LOCAL, "evidence_unavailable", { outcome: "unavailable" }), ["verified", "true"], true],
    ["a chain that is not valid", agent, verdict(AGENT, "invalid_signature", { identity_valid: false }), ["failed", "false"], false],
    ["a verdict on another sender", agent, verdict(PERSON, "verified", { kind: "human" }), ["failed", "false"], false],
    ["a signature that does not verify", message({ verification_status: "failed" }), null, ["failed", "false"], false],
    ["another identity than the one known", message({ verification_status: "identity_mismatch" }), null, ["identity_mismatch", "false"], false],
    ["a sender that nobody checked", message({ verification_status: undefined }), null, ["unknown", "false"], true],
  ];
  for (const [name, of, chain, status, given] of cases) {
    const turn = again(of, chain);
    assert.deepEqual(trust(turn), status, name);
    assert.equal(turn.content === "What is 2 + 2?", given, name);
    assert.equal(turn.meta.subject, given ? "The count" : undefined, name);
    if (!given) assert.equal(turn.meta.content_withheld, "true", name);
    assert.doesNotMatch(turn.meta.responsibility ?? "", /"kind":"human"/, `${name}: never the person`);
  }
});

test("the text is given only with a status that the bridge knows; any other word is withheld, and not repeated", () => {
  const encrypted = { content_mode: "encrypted_v2" };
  for (const status of ["a_status_nobody_has_defined", "Verified", "constructor", "two words\nand a line", ["verified"], 7]) {
    for (const [record, more] of [[held, {}], [held, encrypted], [chat, { conversation_id: undefined }]]) {
      const turn = again(message({ verification_status: status, from_stable_id: PERSON, ...more }), null, record);
      const { from, message_id, content_withheld, trust_status, verified, subject, responsibility } = turn.meta;
      assert.deepEqual([from, message_id, content_withheld, trust_status, verified, subject, responsibility], ["acme.com/ana", MAIL, "true", "unrecognized_status", "false", undefined, undefined], String(status));
      assert.equal(turn.meta.encrypted, more === encrypted ? "true" : undefined);
      assert.match(turn.content, /^Withheld (mail|chat) from claimed sender "acme\.com\/ana": unrecognized_status\. Body and subject were not delivered\./);
      const word = String(status);
      for (const hidden of ["What is 2", "The count", ...(word.length > 8 ? [word.split("\n")[0]] : [])]) assert.ok(!JSON.stringify(turn).includes(hidden), `${word}: ${JSON.stringify(turn)}`);
    }
    assert.equal(needsVerdict(message({ verification_status: status })), false, String(status));
    assert.equal(uncheckedNow(message({ verification_status: status }), null), false, `${status}: another try mends nothing`);
  }
  for (const status of ["unverified", "verification_stale", "pin_conflict", "unknown", "", undefined]) {
    const turn = again(message({ verification_status: status }));
    assert.deepEqual([turn.content, turn.meta.subject, turn.meta.trust_status, turn.meta.verified, turn.meta.content_withheld], ["What is 2 + 2?", "The count", status || "unknown", "false", undefined]);
  }
  for (const status of ["verified", "verified_legacy", "verified_custodial"]) {
    const turn = again(message({ verification_status: status }), verdict(LOCAL, "legacy_no_chain"));
    assert.deepEqual([turn.content, turn.meta.trust_status, turn.meta.verified], ["What is 2 + 2?", status, "true"]);
  }
});

test("a message that waited is the person's only by the answer of the check of its sender; a chat message has no such check, and is never", () => {
  const theirs = message({ from_stable_id: PERSON }), human = { outcome: "nearest_human", human_id: PERSON, identity_valid: true, kind: "human" };
  const mail = again(theirs, verdict(PERSON, "verified", human));
  assert.ok(isPerson(mail));
  assert.deepEqual([mail.content, mail.meta.subject, mail.meta.trust_status, mail.meta.verified], ["What is 2 + 2?", "The count", "verified", "true"]);
  assert.deepEqual(JSON.parse(mail.meta.responsibility), { ...human, reason: "verified" });

  const others = [
    ["the check refuses the sender", verdict(PERSON, "subject_mismatch", { identity_valid: false }), "failed"],
    ["the check answers for another sender", verdict(LOCAL, "legacy_no_chain"), "failed"],
    ["the evidence cannot be read", verdict(PERSON, "evidence_unavailable", { outcome: "unavailable" }), "unverified"],
    ["no check was made", null, "unverified"],
  ];
  for (const [name, chain, status] of others) for (const more of [{}, { content_mode: "encrypted_v2" }]) {
    const turn = again({ ...theirs, ...more }, chain);
    assert.deepEqual([turn.meta.trust_status, turn.meta.verified, isPerson(turn)], [status, "false", false], name);
    assert.equal(turn.content === "What is 2 + 2?", status === "unverified", name);
  }

  const said = again({ ...theirs, conversation_id: undefined }, null, chat);
  assert.deepEqual([said.kind, said.content, said.meta.trust_status, said.meta.verified, isPerson(said)], ["chat", "What is 2 + 2?", "unverified", "false", false]);
});

test("only a sender whose proof could not be read is one that another try can mend", () => {
  const agent = message({ from_stable_id: AGENT }), away = { outcome: "unavailable" };
  const unchecked = (of, chain = null) => uncheckedNow(of, chain);
  for (const reason of ["stale_issuer_key", "status_expired", "evidence_unavailable"]) {
    for (const from_stable_id of [AGENT, PERSON]) assert.equal(unchecked(message({ from_stable_id }), verdict(from_stable_id, reason, away)), true, reason);
  }
  for (const of of [agent, message(), message({ from_stable_id: PERSON })]) assert.equal(unchecked({ ...of, verification_status: "verification_stale" }), true);
  const said = [
    ["a chat message, which has no such check", message({ from_stable_id: PERSON })],
    ["a chain that is verified", agent, verdict(AGENT, "verified")],
    ["a chain that is refused", agent, verdict(AGENT, "certificate_revoked", { identity_valid: false })],
    ["a verdict on another sender", agent, verdict("did:aw:Another", "evidence_unavailable", away)],
    ["a local agent: its key goes on without the evidence", message(), verdict(LOCAL, "evidence_unavailable", away)],
    ["a signature that does not verify", message({ verification_status: "failed" })],
    ["another identity than the one known", message({ verification_status: "identity_mismatch" })],
    ["a sender that the client names as not verified", message({ verification_status: "unverified" })],
  ];
  for (const [name, of, chain] of said) assert.equal(unchecked(of, chain), false, name);
});

test("a live mail is one that another try can mend when the channel could not check its sender, and a chat message never is", () => {
  const live = (meta, kind = "mail") => uncheckedLive({ kind, meta: { ...held.meta, verified: "false", ...meta } });
  const away = [{ trust_status: "verification_stale" }, { trust_status: "unverified", responsibility_status: "responsibility_unavailable" }];
  for (const meta of away) assert.deepEqual([live(meta), live(meta, "chat")], [true, false], JSON.stringify(meta));
  const said = [
    { trust_status: "verified", verified: "true" },
    // A local agent: its key goes on without the evidence.
    { trust_status: "verified", verified: "true", responsibility_status: "responsibility_unavailable" },
    { trust_status: "unverified" }, { trust_status: "failed" }, { trust_status: "identity_mismatch" }, { trust_status: "unknown" },
  ];
  for (const meta of said) assert.equal(live(meta), false, JSON.stringify(meta));
});

test("a verdict is read only from an answer of `verify`", () => {
  const { id, responsibility } = verdict(AGENT, "verified");
  assert.deepEqual(verdictOf(JSON.stringify({ id, domain: "acme.com", ...responsibility })), { id, responsibility });
  for (const other of ["", "null", "{}", JSON.stringify({ id, outcome: "unknown" })]) assert.equal(verdictOf(other), null, other);
});
