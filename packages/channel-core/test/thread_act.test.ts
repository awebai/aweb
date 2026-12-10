import { expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { verifySignedPayload, signedPayloadConversationStatus } from "../src/identity/signing.js";
import { signedMailDisplayMatches } from "../src/identity/signed_display.js";

const vectors = JSON.parse(
  readFileSync(new URL("../../../docs/vectors/thread-act-v1.json", import.meta.url), "utf-8"),
) as {
  did: string;
  messages: { message_id: string; conversation_id: string; body: string; signed_payload: string; signature: string }[];
};

// The channel knows nothing of thread acts: a mail with one is verified and
// shown as any other.
test("mail with a thread act is verified mail", async () => {
  expect(vectors.messages.length).toBeGreaterThan(0);
  for (const m of vectors.messages) {
    expect(await verifySignedPayload(m.signed_payload, m.signature, vectors.did, vectors.did)).toBe("verified");
    expect(signedPayloadConversationStatus(m.signed_payload, m.conversation_id)).toBe("verified");
    expect(
      signedMailDisplayMatches(
        m.signed_payload,
        { type: "mail", body: m.body, subject: "Colour", message_id: m.message_id, conversation_id: m.conversation_id, from_did: vectors.did },
        { did: "did:key:z6MkPerson", stableID: "did:aw:person" },
      ),
    ).toBe(true);
  }
});
