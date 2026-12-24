// The stand-in model of the tests that run a real harness: Codex and pi are outside programs, but
// the model behind them is a service, so a scripted server for the OpenAI Responses API is the
// test's double. Codex takes it as a provider (config.toml: `model_providers.<name>` with
// `base_url = "http://127.0.0.1:<port>/v1"` and `wire_api = "responses"`), and pi as one in its
// models.json (`"api": "openai-responses"`, `baseUrl` the same). Every POST to …/responses is
// answered with one item, as a stream of server-sent events, and recorded in the log.
//
//   node stand-in-model.mjs <port> <turns.json> <log.jsonl>
//
// turns.json is a list of turns. A request takes the first turn not yet taken whose `when` (a
// regular expression) matches the text of the request's last user message, and is answered with:
//   { "when": "…", "text": "…" }  that text, which ends the harness's turn;
//   { "when": "…", "run": "…", "then": "…" }  a call of the harness's shell tool (Codex's
//     `exec_command`, pi's `bash`, whichever the request offers) running that command; the request
//     that carries the command's output is answered with `then`. `{{1}}`, `{{2}}`… in `run` are
//     the groups `when` captured, so a command can name what only the request carries (a mail's ID).
// A request no turn takes (a harness asks the model for other things, a title for one) is answered
// "Nothing to do." The log has one line per request: { at, turn, call?, output?, input }, where
// `turn` is the index of the turn that answered (null for none) and `input` the last user text.
import { createServer } from "node:http";
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** The harnesses' shell tools, and how each takes its command. */
const SHELL_TOOLS = Object.freeze({ exec_command: "cmd", bash: "command" });

const textOf = (content) => typeof content === "string" ? content
  : Array.isArray(content) ? content.map((c) => typeof c?.text === "string" ? c.text : "").join("") : "";

/** The request's last user message, as text. */
function lastUserText(input) {
  if (typeof input === "string") return input;
  for (let i = (input ?? []).length - 1; i >= 0; i--) if (input[i]?.role === "user") return textOf(input[i].content);
  return "";
}

/** The answer to one parsed request: { item, turn, call?, output? }. `state` keeps the turns taken
 *  and the calls in flight. */
export function answer(request, turns, state) {
  const input = Array.isArray(request.input) ? request.input : [];
  const last = input[input.length - 1];
  if (last?.type === "function_call_output" && state.calls.has(last.call_id)) {
    const turn = state.calls.get(last.call_id);
    state.calls.delete(last.call_id);
    return { item: message(turns[turn].then ?? "Done."), turn, output: textOf(last.output) || String(last.output ?? "") };
  }
  const text = lastUserText(request.input);
  for (let turn = 0; turn < turns.length; turn++) {
    if (state.taken.has(turn)) continue;
    const found = new RegExp(turns[turn].when ?? "").exec(text);
    if (!found) continue;
    state.taken.add(turn);
    if (turns[turn].run === undefined) return { item: message(turns[turn].text ?? ""), turn };
    const tool = (request.tools ?? []).map((t) => t?.name).find((name) => Object.hasOwn(SHELL_TOOLS, name));
    if (!tool) return { item: message(`The stand-in model was asked to run a command, and the request offers no shell tool (${Object.keys(SHELL_TOOLS).join(", ")}).`), turn };
    const call = turns[turn].run.replace(/\{\{(\d+)\}\}/g, (_, n) => found[Number(n)] ?? "");
    const callId = `call_${state.next++}`;
    state.calls.set(callId, turn);
    return { item: { type: "function_call", id: `fc_${callId}`, call_id: callId, name: tool, arguments: JSON.stringify({ [SHELL_TOOLS[tool]]: call }), status: "completed" }, turn, call };
  }
  return { item: message("Nothing to do."), turn: null };
}

function message(text) {
  return { type: "message", id: "msg_stand_in", role: "assistant", status: "completed", content: [{ type: "output_text", text, annotations: [] }] };
}

/** Starts the stand-in on 127.0.0.1:`port` (0: any). → the server, once it listens. */
export function startStandInModel({ port = 0, turns, log }) {
  const state = { taken: new Set(), calls: new Map(), next: 1 };
  const server = createServer((req, res) => {
    // Decoded as UTF-8 across chunks: a character whose bytes two chunks split stays whole.
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      if (req.method !== "POST" || !req.url.endsWith("/responses")) { res.writeHead(404); res.end(); return; }
      let request;
      try { request = JSON.parse(body); } catch { res.writeHead(400); res.end(); return; }
      const { item, turn, call, output } = answer(request, turns, state);
      appendFileSync(log, JSON.stringify({ at: new Date().toISOString(), turn, ...(call ? { call } : {}), ...(output !== undefined ? { output } : {}), input: lastUserText(request.input) }) + "\n");
      const id = `resp_${Date.now()}`;
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      const send = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
      send("response.created", { response: { id, status: "in_progress", output: [] } });
      send("response.output_item.added", { output_index: 0, item: { ...item, status: "in_progress", ...(item.type === "message" ? { content: [] } : {}) } });
      if (item.type === "message") send("response.output_text.delta", { output_index: 0, item_id: item.id, content_index: 0, delta: item.content[0].text });
      send("response.output_item.done", { output_index: 0, item });
      send("response.completed", { response: { id, status: "completed", output: [item], usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2, input_tokens_details: { cached_tokens: 0 }, output_tokens_details: { reasoning_tokens: 0 } } } });
      res.end();
    });
  });
  return new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", () => resolve(server)); });
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [port, turnsFile, log] = process.argv.slice(2);
  await startStandInModel({ port: Number(port), turns: JSON.parse(readFileSync(turnsFile, "utf8")), log });
}
