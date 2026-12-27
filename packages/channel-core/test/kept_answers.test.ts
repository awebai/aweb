import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";
import { afterEach, expect, test, vi } from "vitest";
import { computeDIDKey, RegistryResolver } from "../src/index.js";
import { computeStableID } from "../src/identity/did.js";
import { Pieces } from "../src/identity/listening.js";
import { KeptAnswers } from "../src/identity/kept_answers.js";
import { canonicalDidLogPayload } from "../src/identity/registry.js";
import { verifyBytes } from "../src/identity/signature_wire.js";

vi.mock("../src/identity/signature_wire.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/identity/signature_wire.js")>();
  return { ...original, verifyBytes: vi.fn(original.verifyBytes) };
});

// Strangers choose what is asked and answered: what is kept of it has a bound.

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

test("all maps together have one bound in number, and the oldest goes first", () => {
  const kept = new KeptAnswers(3), one = kept.map<number>(), other = kept.map<number>();
  one.set("a", 1); other.set("b", 2); one.set("c", 3);
  one.set("a", 4); // the newest again
  other.set("d", 5);
  expect([[...one], [...other]]).toEqual([[["c", 3], ["a", 4]], [["d", 5]]]);
  one.delete("c");
  other.set("e", 6);
  expect([[...one], [...other]]).toEqual([[["a", 4]], [["d", 5], ["e", 6]]]);
});

test("and one in bytes, names included", () => {
  const map = new KeptAnswers().map<string>();
  for (let i = 0; i < 40; i++) map.set(`${i}`, "x".repeat(1024 * 1024));
  expect(map.size).toBe(15);
  expect(map.has("39")).toBe(true);
  for (let i = 0; i < 40; i++) map.set(`${i}${"n".repeat(1024 * 1024)}`, "");
  expect(map.size).toBe(15);
});

const hash = (text: string) => Buffer.from(sha256(new TextEncoder().encode(text))).toString("hex");
/** A log that verifies, two keys taking turns. */
function longLog(length: number) {
  const seeds = [1, 2].map((n) => new Uint8Array(32).fill(n)), dids = seeds.map((seed) => computeDIDKey(ed.getPublicKey(seed)));
  const id = computeStableID(ed.getPublicKey(seeds[0])), log: Array<Record<string, unknown> & { entry_hash: string; new_did_key: string }> = [];
  for (let i = 0; i < length; i++) {
    const key = dids[i % 2], before = i ? dids[(i + 1) % 2] : null;
    const entry = { seq: i + 1, operation: i ? "rotate_key" : "register_did", previous_did_key: before, new_did_key: key, prev_entry_hash: log.at(-1)?.entry_hash ?? null,
      state_hash: hash(`{"current_did_key":"${key}","did_aw":"${id}"}`), authorized_by: before ?? key, timestamp: "2026-11-01T12:00:00Z", entry_hash: "", signature: "" };
    const payload = canonicalDidLogPayload(id, entry as never);
    entry.entry_hash = hash(payload);
    entry.signature = Buffer.from(ed.sign(Buffer.from(payload), seeds[i ? (i + 1) % 2 : 0])).toString("base64").replace(/=+$/, "");
    log.push(entry);
  }
  return { id, log };
}

test("a long log is checked in pieces, others go on in between, and one that does not verify is not checked again at once", async () => {
  const { id, log } = longLog(129);
  // The reader's clock stands still, so that a busy machine decides nothing here (registry_reads.test.ts has the time).
  const { setInterval: every, clearInterval: stop } = globalThis;
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date"] });
  expect(JSON.stringify(log).length).toBeLessThan(128 * 1024);
  let logs = 0, bad = false;
  const registry = new RegistryResolver((async (input: RequestInfo | URL) => {
    const { pathname } = new URL(String(input));
    const now = bad ? [...log.slice(0, -1), { ...log.at(-1)!, signature: log[0].signature }] : log;
    if (pathname.endsWith("/log")) logs += 1;
    return Response.json(pathname.includes("/addresses/") ? { did_aw: id } : pathname.endsWith("/log") ? now : { did_aw: id, current_did_key: log.at(-1)!.new_did_key, log_head: log.at(-1) });
  }) as typeof fetch, async () => [["awid=v1; controller=did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd; registry=https://a.registry.test;"]], undefined, { defaultRegistryURL: null });
  // What the clock would say of a check that does too much, the work says: a look checks each signature once, and the head's
  // once more, which comes with the key too; and all of it takes less of the processor than the time that a reader has.
  const checked = vi.mocked(verifyBytes), pieces = vi.spyOn(Pieces.prototype, "turn"), work = { signatures: 129 + 1, pieces: 17 };
  const did = () => ({ signatures: checked.mock.calls.length, pieces: pieces.mock.calls.length });
  let ticks = 0;
  const other = every(() => { ticks += 1; }, 1);
  const check = () => registry.verifyStableIdentity("a.example/x", id, log.at(-1)!.new_did_key);
  const before = process.cpuUsage(), first = await check(), { user, system } = process.cpuUsage(before);
  stop(other);
  expect(first.outcome, first.error).toBe("OK_VERIFIED");
  expect((user + system) / 1000, "ms of processor time for 129 entries").toBeLessThan(5_000);
  expect(ticks).toBeGreaterThan(8);
  expect(did()).toEqual(work);

  bad = true;
  const again = new RegistryResolver((registry as unknown as { reads: { fetchImpl: typeof fetch } }).reads.fetchImpl, async () => [["awid=v1; controller=did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd; registry=https://a.registry.test;"]], undefined, { defaultRegistryURL: null });
  const outcome = async () => (await again.verifyStableIdentity("a.example/x", id, log.at(-1)!.new_did_key)).outcome;
  logs = 0;
  vi.clearAllMocks();
  expect(await outcome()).toBe("HARD_ERROR");
  expect(did()).toEqual(work);
  for (let i = 0; i < 2; i++) expect(await outcome()).toBe("HARD_ERROR");
  // Read each time, since the registry may have mended it, and checked once.
  expect(did()).toEqual({ signatures: work.signatures + 2, pieces: work.pieces });
  expect(logs).toBe(3);
  bad = false;
  expect(await outcome()).toBe("OK_VERIFIED");
});
