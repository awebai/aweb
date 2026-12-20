import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { ANTIGRAVITY_TRUST_ENTRIES, matchAntigravityTrust, readAntigravityPaste } from "../lib/antigravity-screen.mjs";

const entry = ANTIGRAVITY_TRUST_ENTRIES[0];
const [title, prompt] = entry.text.split(" {workspace} ");
const frame = (...rows) => [title, "", ...rows, "", prompt, "auto · Gemini 4 Hydrogen · xhigh"].join("\n");

test("Antigravity compares the displayed workspace with the exact path across a recorded wrap", () => {
  // The upstream 80-column capture separates these path rows after column 77.
  const first = "/private/tmp/oats-agy-fixture/fresh/agents/oats-developer/instances/a-rather-";
  const second = "long-instance-name-for-wrapping";
  const workspace = first + second;
  assert.equal(matchAntigravityTrust(frame(first, second), { workspace, width: 80 }), entry);
  assert.equal(matchAntigravityTrust(frame(first, second), { workspace, width: 81 }), null);
  assert.equal(matchAntigravityTrust(frame(first, ` ${second}`), { workspace, width: 80 }), null);
  assert.equal(matchAntigravityTrust(frame(first, `${second} `), { workspace, width: 80 }), null);
  assert.equal(matchAntigravityTrust(frame(first, "", second), { workspace, width: 80 }), null);
  assert.equal(matchAntigravityTrust(frame(first.replace("/fresh/", "/fre sh/"), second), { workspace, width: 80 }), null);
  const spaced = "/private/tmp/exact fixture/home";
  assert.equal(matchAntigravityTrust(frame(spaced), { workspace: spaced, width: 80 }), entry);
  assert.equal(matchAntigravityTrust(frame(spaced.replace(" ", "  ")), { workspace: spaced, width: 80 }), null);
});

test("a printed space on its own wrapped workspace row prevents trust", () => {
  const first = `/${"a".repeat(76)}`;
  const second = "b".repeat(77);
  const options = { workspace: first + second, width: 80 };
  assert.equal(matchAntigravityTrust(frame(first, second), options), entry);
  assert.equal(matchAntigravityTrust(frame(first, second, " "), options), null);
});

test("Antigravity distinguishes retained text from an unread or unrecognized post-paste screen", () => {
  const input = "Fixture wake";
  const rule = "─".repeat(60);
  const dialog = "Requesting permission for: fixture\nRun this command?";
  const withInput = [dialog, rule, `> ${input}`, rule].join("\n");
  assert.deepEqual(readAntigravityPaste(withInput, input), { reading: "dialog", retained: true });
  assert.deepEqual(readAntigravityPaste(dialog, input), { reading: "dialog", retained: false });
  assert.deepEqual(readAntigravityPaste("Fixture overlay", input), { reading: null, retained: false });
  assert.deepEqual(readAntigravityPaste(null, input), { reading: null, retained: false });
});
