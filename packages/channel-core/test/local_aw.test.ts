import { chmod, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "vitest";

import { createLocalAWDecryptProvider, createLocalAWStandingSource } from "../src/index.js";

describe("createLocalAWDecryptProvider", () => {
  test("reads decrypted mail from aw mail show JSON", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aweb-local-aw-"));
    const script = join(dir, "aw");
    await writeFile(script, `#!/bin/sh
if [ "$*" != "--identity-home ${dir}/secondary.aw --team backend:acme.com mail show --message-id mail-1 --json" ]; then
  echo "unexpected args: $*" >&2
  exit 7
fi
printf '{"messages":[{"message_id":"mail-1","subject":"hello","body":"decrypted mail","conversation_id":"thread-1","from_did":"did:key:sender","from_stable_id":"did:aw:sender","encrypted_envelope":{"signature":"proof"},"verification_status":"verified"}]}\\n'
`);
    await chmod(script, 0o755);

    const provider = createLocalAWDecryptProvider({ workdir: dir, awCommand: script, identityHome: `${dir}/secondary.aw`, teamID: "backend:acme.com" });
    await expect(provider.mailMessage?.("mail-1")).resolves.toMatchObject({
      message_id: "mail-1",
      subject: "hello",
      body: "decrypted mail",
      conversation_id: "thread-1", from_did: "did:key:sender", from_stable_id: "did:aw:sender",
      encrypted_envelope: { signature: "proof" },
    });
    // The row's status says whether the client opened it; the channel never
    // takes it as proof of a sender (encrypted_dispatch.test.ts).
    expect(await provider.mailMessage?.("mail-1")).toHaveProperty("verification_status", "verified");
  });

  test("reads decrypted chat from exact aw chat history JSON", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aweb-local-aw-"));
    const script = join(dir, "aw");
    await writeFile(script, `#!/bin/sh
if [ "$*" != "--identity-home ${dir}/secondary.aw --team backend:acme.com chat history --session-id sess-1 --message-id chat-1 --limit 1 --json" ]; then
  echo "unexpected args: $*" >&2
  exit 7
fi
printf '{"session_id":"sess-1","messages":[{"message_id":"chat-1","body":"decrypted chat"}]}\\n'
`);
    await chmod(script, 0o755);

    const provider = createLocalAWDecryptProvider({ workdir: dir, awCommand: script, identityHome: `${dir}/secondary.aw`, teamID: "backend:acme.com" });
    await expect(provider.chatMessage?.("sess-1", "chat-1")).resolves.toMatchObject({
      message_id: "chat-1",
      body: "decrypted chat",
      conversation_id: "sess-1",
    });
  });
});

describe("createLocalAWStandingSource", () => {
  async function source(expiresAt: string) {
    const dir = await mkdtemp(join(tmpdir(), "aweb-local-aw-"));
    const script = join(dir, "aw"), log = join(dir, "calls");
    await writeFile(script, `#!/bin/sh
echo "$*" >> ${log}
printf '{"statements":[{"cut":"1","expires_at":"2999-01-01T00:00:00Z"},{"cut":"2","expires_at":"${expiresAt}"}]}\\n'
`);
    await chmod(script, 0o755);
    const standing = createLocalAWStandingSource({ workdir: dir, awCommand: script, identityHome: `${dir}/.aw`, teamID: "backend:acme.com" });
    return { standing, calls: async () => (await readFile(log, "utf8")).trim().split("\n"), asked: `--identity-home ${dir}/.aw --team backend:acme.com channel standing` };
  }

  test("keeps the statements it read, and reads them again to renew them", async () => {
    const { standing, calls, asked } = await source("2999-01-01T00:00:00Z");
    const read = await Promise.all([standing.statements(false), standing.statements(false)]);
    expect(read[0]).toEqual([expect.objectContaining({ cut: "1" }), expect.objectContaining({ cut: "2" })]);
    expect(await standing.statements(false)).toEqual(read[1]);
    expect(await calls()).toEqual([asked]);
    await standing.statements(true);
    expect(await calls()).toEqual([asked, `${asked} --renew`]);
  });

  test("reads them again within a minute of the first expiry", async () => {
    const { standing, calls, asked } = await source(new Date(Date.now() + 50_000).toISOString());
    await standing.statements(false);
    await standing.statements(false);
    expect(await calls()).toEqual([asked, asked]);
  });

  test("an answer with no statement is an error", async () => {
    await expect((await source("soon")).standing.statements(false)).rejects.toThrow("no member standing statement");
  });
});
