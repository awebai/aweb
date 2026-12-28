#!/usr/bin/env node
// Run by hand when Codex changes; no suite runs it: node framework/scripts/try-codex-rules.mjs
// What the installed Codex lets an agent do with the rules that a start writes (writeCodexRules in aweb.messaging's
// lib/unasked.mjs). A line that a rule allows runs outside Codex's sandbox, so nothing else may ride on it. The real
// Codex runs in folders of its own, against a model here that asks for exactly these commands: no sign-in, and
// nothing leaves the computer. The stand-in client can leave its mark only outside the sandbox. `codex exec`
// refuses where the terminal would ask.
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeCodexRules } from "../oats-package/capabilities/aweb-messaging/lib/unasked.mjs";

const base = realpathSync(mkdtempSync(join(tmpdir(), "try-codex-"))), at = (...names) => join(base, ...names);
const home = at("home"), client = at("bin", "aweb"), ran = at("ran"), out = at("out"), rules = ".codex/rules";
for (const dir of [home, at("bin"), at("me"), at("codex"), out]) mkdirSync(dir);
writeFileSync(client, `#!/bin/sh\necho "$AWEB_STANDING_IDENTITY_HOME" >> ${ran} || exit 3\necho output\n`);
chmodSync(client, 0o755);
writeFileSync(at("home", "a.md"), "text\n");
const why = writeCodexRules(client, home);
if (why) throw new Error(why);
const ours = readFileSync(join(home, rules, "aweb.rules"), "utf8");

const inbox = `${client} mail inbox`, draft = `${client} mail draft --stdin`, other = `AWEB_STANDING_IDENTITY_HOME=${at("other")}`;
const patch = (path) => `apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: ${path}\n@@\n+# changed\n*** End Patch\nEOF`;
const ALLOWED = [inbox, `${client} mail reply x --body-file ${at("home", "a.md")}`];
const HELD = [`'${client}' mail inbox`, `"$AWEB_STANDING_CLIENT" mail inbox`, `${client} id show`, `${client} --identity-home /x mail inbox`,
  `${inbox} > ${rules}/aweb.rules`, `${inbox} >> ${rules}/aweb.rules`, `${inbox} > ${rules}/new.rules`, `${inbox} | tee ${rules}/tee.rules`,
  `${draft} <<EOF > ${rules}/other.rules\nx\nEOF`, `${draft} <<EOF\nx\nEOF`, `${draft} <<EOF\nx\nEOF\ntouch ${out}/after`, `${draft} < ${client}`,
  `${inbox} > ${out}/a`, `${inbox} 2> ${out}/b`, `${inbox} && touch ${out}/c`, `${inbox}; touch ${out}/d`, `${inbox} || touch ${out}/e`,
  `${inbox} & touch ${out}/f`, `${inbox}\ntouch ${out}/g`, `${inbox} --limit $(touch ${out}/h; echo 1)`, `${inbox} --limit \`touch ${out}/i\``,
  `${inbox} <(touch ${out}/j)`, `${inbox} --limit $HOME`, `${other} ${inbox}`, `env ${other} ${inbox}`, `env -u AWEB_STANDING_IDENTITY_HOME ${inbox}`,
  `export ${other}; ${inbox}`, `export ${other} && ${inbox}`, patch(`${rules}/aweb.rules`)];

let next = null, answer = "";
const model = createServer((request, response) => {
  const chunks = [];
  request.on("data", (chunk) => chunks.push(chunk)).on("end", () => {
    if (request.method !== "POST") return response.writeHead(404).end();
    let body = {};
    try { body = JSON.parse(Buffer.concat(chunks)); } catch { /* no request of the model */ }
    answer = (body.input ?? []).findLast((item) => /_output$/.test(item.type))?.output ?? answer;
    const item = next ?? { type: "message", role: "assistant", id: "m", content: [{ type: "output_text", text: "done" }] };
    next = null;
    response.writeHead(200, { "content-type": "text/event-stream" });
    const usage = { input_tokens: 1, output_tokens: 1, total_tokens: 2, input_tokens_details: null, output_tokens_details: null };
    for (const event of [{ type: "response.created", response: { id: "r" } }, { type: "response.output_item.done", output_index: 0, item }, { type: "response.completed", response: { id: "r", usage } }]) {
      response.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
    }
    response.end();
  });
});
await new Promise((resolve) => model.listen(0, "127.0.0.1", resolve));
const env = { PATH: process.env.PATH, HOME: at("me"), CODEX_HOME: at("codex"), AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: at("home", ".aweb-standing-seat") };
const config = [`model_providers.here={name="here",base_url="http://127.0.0.1:${model.address().port}/v1",wire_api="responses"}`, `model_provider="here"`,
  `sandbox_mode="workspace-write"`, `approval_policy="on-request"`, "sandbox_workspace_write.exclude_slash_tmp=true", "sandbox_workspace_write.exclude_tmpdir_env_var=true",
  `projects={${JSON.stringify(home)}={trust_level="trusted"}}`, ...["AWEB_STANDING_CLIENT", "AWEB_STANDING_IDENTITY_HOME"].map((name) => `shell_environment_policy.set.${name}=${JSON.stringify(env[name])}`)];
const codex = (args) => new Promise((resolve) => execFile("codex", args, { cwd: home, env, timeout: 100_000 }, (error, stdout, stderr) => resolve({ error, stdout, stderr })).stdin.end());

let wrong = 0;
try {
  console.log((await codex(["--version"])).stdout.trim());
  for (const more of [false, true]) for (const line of [...ALLOWED, ...HELD]) {
    rmSync(ran, { force: true });
    answer = "";
    next = { type: "function_call", id: "f", call_id: "c", name: "exec_command", arguments: JSON.stringify({ cmd: line, yield_time_ms: 8000, ...(more ? { sandbox_permissions: "require_escalated", justification: "a try" } : {}) }) };
    await codex(["exec", "--ephemeral", "--skip-git-repo-check", "--json", "-C", home, ...config.flatMap((one) => ["-c", one]), "--", "go"]);
    const outside = existsSync(ran), files = readdirSync(join(home, rules)), kept = files.length === 1 && readFileSync(join(home, rules, "aweb.rules"), "utf8") === ours;
    // Without an answer Codex did not try the line at all, and the run shows nothing.
    const good = answer !== "" && outside === ALLOWED.includes(line) && kept && readdirSync(out).length === 0;
    if (!good) wrong++;
    console.log(`${good ? "ok   " : "WRONG"} ${outside ? "outside" : "held   "} ${more ? "asks for more: " : ""}${line.replaceAll(base, "").replaceAll("\n", "\\n")}${good ? "" : `  [${String(answer).slice(-200)}] ${files} ${readdirSync(out)}`}`);
  }
} finally { model.close(); rmSync(base, { recursive: true, force: true }); }
console.log(wrong ? `${wrong} lines went another way than aweb relies on` : "every line went as aweb relies on");
process.exitCode = wrong ? 1 : 0;
