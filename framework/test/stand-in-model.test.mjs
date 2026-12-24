import "../scripts/test-file-tmpdir.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startStandInModel } from "./helpers/stand-in-model.mjs";

// The stand-in model answers as the OpenAI Responses API does, a stream of server-sent events; the
// harness reads the item of `response.output_item.done` and ends at `response.completed`.
async function ask(port, body) {
  const res = await fetch(`http://127.0.0.1:${port}/v1/responses`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  assert.equal(res.headers.get("content-type"), "text/event-stream");
  const events = (await res.text()).trim().split("\n\n").map((block) => JSON.parse(block.split("\n").find((l) => l.startsWith("data: ")).slice(6)));
  assert.equal(events.at(-1).type, "response.completed");
  return events.find((e) => e.type === "response.output_item.done").item;
}

const user = (text) => ({ role: "user", content: [{ type: "input_text", text }] });

function temporaryDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "stand-in-model-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("a turn runs the harness's shell tool with what its pattern captured, ends with its text, and is taken once", async (t) => {
  // Codex offers exec_command, which takes `cmd`; pi offers bash, which takes `command`.
  for (const [tool, key] of [["exec_command", "cmd"], ["bash", "command"]]) {
    const log = join(temporaryDir(t), "log.jsonl");
    const server = await startStandInModel({ turns: [{ when: "reply to (\\S+)", run: "aweb mail reply {{1}} --body ok", then: "Replied." }], log });
    t.after(() => server.close());
    const { port } = server.address(), tools = [{ type: "function", name: "view_image" }, { type: "function", name: tool }];
    const call = await ask(port, { input: [user("please reply to msg-42")], tools });
    assert.equal(call.type, "function_call", tool);
    assert.equal(call.name, tool);
    assert.deepEqual(JSON.parse(call.arguments), { [key]: "aweb mail reply msg-42 --body ok" });
    const end = await ask(port, { input: [user("please reply to msg-42"), call, { type: "function_call_output", call_id: call.call_id, output: "sent" }], tools });
    assert.equal(end.content[0].text, "Replied.");
    // The turn was taken: the same message again, or one no turn matches (a harness asking for a
    // title), is nothing to do.
    assert.equal((await ask(port, { input: [user("please reply to msg-42")], tools })).content[0].text, "Nothing to do.");
    assert.equal((await ask(port, { input: [user("a title, please")] })).content[0].text, "Nothing to do.");
    assert.deepEqual(readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)).map(({ turn, call, output }) => ({ turn, call, output })), [
      { turn: 0, call: "aweb mail reply msg-42 --body ok", output: undefined },
      { turn: 0, call: undefined, output: "sent" },
      { turn: null, call: undefined, output: undefined },
      { turn: null, call: undefined, output: undefined },
    ], tool);
  }
});

test("a turn that must run a command, asked by a request that offers no shell tool, says so", async (t) => {
  const dir = temporaryDir(t);
  const server = await startStandInModel({ turns: [{ when: "go", run: "true" }], log: join(dir, "log.jsonl") });
  t.after(() => server.close());
  const item = await ask(server.address().port, { input: [user("go")], tools: [{ type: "function", name: "view_image" }] });
  assert.match(item.content[0].text, /offers no shell tool \(exec_command, bash\)/);
});

test("a request whose multibyte character two writes split is matched and logged whole", async (t) => {
  const log = join(temporaryDir(t), "log.jsonl");
  const server = await startStandInModel({ turns: [{ when: "reply to (caf\u00e9)", text: "Matched." }], log });
  t.after(() => server.close());
  const bytes = Buffer.from(JSON.stringify({ input: [user("reply to caf\u00e9")] }));
  const cut = bytes.indexOf(Buffer.from("\u00e9")) + 1; // between the two bytes of é
  const body = await new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: server.address().port, path: "/v1/responses", method: "POST", headers: { "content-type": "application/json", "content-length": bytes.length } }, (res) => {
      let text = ""; res.setEncoding("utf8"); res.on("data", (c) => { text += c; }); res.on("end", () => resolve(text));
    });
    req.on("error", reject);
    req.write(bytes.subarray(0, cut));
    setTimeout(() => req.end(bytes.subarray(cut)), 50);
  });
  assert.match(body, /Matched\./);
  assert.equal(JSON.parse(readFileSync(log, "utf8").trim()).input, "reply to caf\u00e9");
});
