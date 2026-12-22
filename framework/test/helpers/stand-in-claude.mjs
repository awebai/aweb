// The stand-in Claude of the stream bridge's tests (aweb-messaging-stream-bridge.test.mjs and
// .stack.mjs): Claude is an outside program, so a scripted stand-in for it is the test's double.
// Claude: answers each user turn with the next scripted one (lines of its stream, and waits), then
// a result; it ends after the last. It records its arguments and each turn it was given.
export const CLAUDE = `#!${process.execPath}
const { appendFileSync, readFileSync } = require("node:fs");
const dir = process.env.STAND_IN_DIR;
if (!process.argv.includes("-p")) { console.log("stand-in claude " + process.argv.slice(2).join(" ")); process.exit(0); }
appendFileSync(dir + "/claude-args.jsonl", JSON.stringify(process.argv.slice(2)) + "\\n");
const turns = JSON.parse(readFileSync(dir + "/turns.json", "utf8"));
const out = (o) => process.stdout.write(JSON.stringify(o) + "\\n");
let chain = Promise.resolve(), taken = 0;
require("node:readline").createInterface({ input: process.stdin }).on("line", (line) => {
  appendFileSync(dir + "/claude-turns.jsonl", line + "\\n");
  const steps = turns[taken++] || [];
  chain = chain.then(async () => {
    for (const step of steps) {
      if (step.wait) await new Promise((r) => setTimeout(r, step.wait));
      else out(step.sub ? { type: "stream_event", parent_tool_use_id: "toolu_1", event: step.sub } : { type: "stream_event", parent_tool_use_id: null, event: step });
    }
    out({ type: "result", subtype: "success", is_error: false });
    if (taken >= turns.length) setTimeout(() => process.exit(0), 50);
  });
});
`;
