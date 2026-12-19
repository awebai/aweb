// The seat receipt (seat-binding r4 §5): `{v: 1, binding, steps}`, the capability's
// capabilityMeta, published to the kernel over the spawnReceipt channel. The binding never
// changes; each step only moves unstarted -> intended -> done, and an intended step whose result
// is unknown stays intended. The receipt in the home is a hint: each step's resume rests on its
// native owner's own record.
import { Buffer } from "node:buffer";
import { join } from "node:path";

export const STEPS = ["create", "invite", "request", "receive", "approve", "import", "admit", "certificate", "connect", "wake"];

// The kernel's bound on one frame line (framework/lib/worktree-hooks.mjs RECEIPT_FRAME_MAX_BYTES).
// r4 §5 counts the whole emitted line, its newline included.
const FRAME_MAX_BYTES = 16 * 1024;
// The initial binding frame and two transitions per step.
const LAST_FRAME = 1 + 2 * STEPS.length;

export const ARTIFACT_DIR = ".aweb-seat-binding-v1";

// The seat's own identity home, beside the artifact directory and disjoint from it.
export const SEAT_HOME = ".aweb-standing-seat";

/** The fixed public files of each step, under the instance home and outside every identity home. */
export function artifactRefs(instanceHome) {
  const dir = join(instanceHome, ARTIFACT_DIR);
  const n = (step) => {
    const i = STEPS.indexOf(step);
    if (i < 0) throw new Error(`the seat receipt has no step ${step}`);
    return String(i + 1).padStart(2, "0");
  };
  return { dir, intent: (step) => join(dir, `${n(step)}-intent.json`), result: (step) => join(dir, `${n(step)}-result.json`) };
}

export function initialReceipt(binding) {
  return { v: 1, binding, steps: Object.fromEntries(STEPS.map((s) => [s, { state: "unstarted" }])) };
}

const ORDER = { unstarted: 0, intended: 1, done: 2 };

/** The receipt with `step` moved to `next`; a move backwards, or to another attempt, throws. */
export function withStep(receipt, step, next) {
  if (!STEPS.includes(step)) throw new Error(`the seat receipt has no step ${step}`);
  const prior = receipt.steps[step];
  if (!(next?.state in ORDER)) throw new Error(`step ${step}: unknown state ${next?.state}`);
  if (ORDER[next.state] < ORDER[prior.state] || (next.state === prior.state && prior.state !== "unstarted")) {
    throw new Error(`step ${step} is ${prior.state}; it cannot become ${next.state}`);
  }
  if (prior.state !== "unstarted" && next.attempt_key !== prior.attempt_key) {
    throw new Error(`step ${step}: attempt_key ${next.attempt_key} is not the step's own ${prior.attempt_key}`);
  }
  return { ...receipt, steps: { ...receipt.steps, [step]: next } };
}

const frameLine = (seq, receipt) => JSON.stringify({ seq, receipt }) + "\n";

/** Whether the largest receipt this binding can reach (every step done, at the last frame) fits
 *  one frame. Measured before the first frame, so a binding that cannot finish sends nothing. */
export function receiptFits(binding) {
  const refs = artifactRefs(binding.instance_home);
  const uuid = "00000000-0000-4000-8000-000000000000", hash = "0".repeat(64);
  let r = initialReceipt(binding);
  for (const s of STEPS) {
    r = withStep(r, s, { state: "done", attempt_key: uuid, intent: { path: refs.intent(s), sha256: hash }, result: { path: refs.result(s), sha256: hash } });
  }
  const bytes = Buffer.byteLength(frameLine(LAST_FRAME, r));
  return bytes <= FRAME_MAX_BYTES
    ? { ok: true, bytes }
    : { ok: false, message: `the seat receipt with every step done is ${bytes} bytes at frame ${LAST_FRAME}, over the kernel's ${FRAME_MAX_BYTES}` };
}

/** A stop-and-wait publisher: frame n is written only after ack n-1, and returns once ack n is
 *  read. `write(line)` sends one line on fd 3; `readAck()` reads one `{seq}` from fd 4, or null. */
export function receiptPublisher({ write, readAck }) {
  let seq = 0;
  return (receipt) => {
    const line = frameLine(seq + 1, receipt);
    if (Buffer.byteLength(line) > FRAME_MAX_BYTES) throw new Error(`receipt frame ${seq + 1} is over ${FRAME_MAX_BYTES} bytes; nothing was sent`);
    seq += 1;
    write(line);
    const ack = readAck();
    if (!ack) throw new Error(`no ack for frame ${seq}`);
    if (ack.seq !== seq) throw new Error(`ack for frame ${ack.seq}, not ${seq}`);
  };
}
