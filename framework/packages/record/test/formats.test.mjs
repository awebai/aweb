import "../../../scripts/test-file-tmpdir.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

import { SESSION_FORMATS } from "../lib/formats.mjs";
import { CODEX_UUID, PI_UUID } from "./format-fixtures.mjs";

test("session ids parse from real filename shapes", () => {
  assert.equal(
    SESSION_FORMATS.pi.sessionId(`/x/2026-08-03T07-18-03-078Z_${PI_UUID}.jsonl`),
    PI_UUID,
  );
  assert.equal(
    SESSION_FORMATS.codex.sessionId(`/x/rollout-2025-11-28T09-11-23-${CODEX_UUID}.jsonl`),
    CODEX_UUID,
  );
  assert.equal(SESSION_FORMATS.cc.sessionId("/x/abcd-ef.jsonl"), "abcd-ef");
});
