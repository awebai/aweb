import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

import { messageRowForm } from "../src/identity/encrypted.js";

interface RowCase {
  name: string;
  row: { content_mode: string; message_version: number; envelope: boolean; signed_payload: boolean; signature: boolean };
  form: string;
}

const vector = JSON.parse(readFileSync(new URL("../../../docs/vectors/message-row-form-v1.json", import.meta.url), "utf8")) as { cases: RowCase[] };

test.each(vector.cases)("$name is $form", ({ row, form }) => {
  expect(messageRowForm({
    content_mode: row.content_mode,
    message_version: row.message_version,
    ...(row.envelope ? { encrypted_envelope: {} } : {}),
    ...(row.signed_payload ? { signed_payload: "{}" } : {}),
    ...(row.signature ? { signature: "signature" } : {}),
  })).toBe(form);
});
