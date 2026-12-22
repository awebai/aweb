// aweb.memory's command for an agent (bin/memory): one call of the organisation's session reader, whose output
// goes through as it comes.
import { existsSync, writeSync } from "node:fs";
import { constants } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { COMMAND_TIMEOUT_MS, NO_READER, RECORD_LINE, cardArgs, failureOf, readRecord, readerOf, runReader } from "./memory.mjs";

const USAGE = `usage: memory sql "<SELECT ...>" [--match "<words>"] [--json]   one read-only query of the session log
       memory card                                             the sessions to start from: your soul's, your Task's, your thread's
       memory help                                             the reader's own help: the tables, their columns, examples`;

/** The agent's home: the one that holds this copy of the module (<home>/.oats/modules/aweb.memory/lib), else the
 *  session's own, for a copy that the kernel keeps elsewhere. */
function homeHere(env) {
  const above = dirname(dirname(dirname(dirname(dirname(fileURLToPath(import.meta.url))))));
  return existsSync(join(above, "instance.json")) ? above : env.OATS_INSTANCE_HOME;
}

/** `sql`'s arguments as the reader takes them → `{ args, json }`, or null for a wrong use. The query is one
 *  argument, whatever is in it. */
export function sqlArgs(argv) {
  let query, match, json = false;
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i];
    if (word === "--json") json = true;
    else if (word === "--match") { if (match !== undefined || ++i >= argv.length) return null; match = argv[i]; }
    else if (query !== undefined || /^--?[a-z-]+$/i.test(word)) return null;
    else query = word;
  }
  if (!query?.trim()) return null;
  return { args: ["sql", query, ...(match === undefined ? [] : ["--match", match]), ...(json ? ["--json"] : [])], json };
}

/** The exit status for an end that is not the reader's own, as a shell says it. */
const statusOf = (ran) => ran.timedOut ? 124 : ran.error ? (ran.error.code === "ENOENT" ? 127 : 126) : ran.code ?? 128 + (constants.signals[ran.signal] ?? 0);

export async function main(argv, { env = process.env, timeoutMs = COMMAND_TIMEOUT_MS } = {}) {
  const refuse = (message) => { process.stderr.write(`${message}\n`); process.exitCode = 2; };
  const [verb, ...rest] = argv;
  const query = verb === "sql" ? sqlArgs(rest) : null;
  const help = ["help", "--help", "-h"].includes(verb) && !rest.length;
  if (!query && !help && !(verb === "card" && !rest.length)) return refuse(USAGE);
  const home = homeHere(env);
  let record, reader;
  try { record = readRecord(home); } catch (e) { return refuse(`memory: this is not in an agent's home (${home ?? "no home"}: ${e.code ?? e.message})`); }
  try { reader = readerOf(record.settings); } catch (e) { return refuse(`memory: ${e.message}`); }
  if (!reader) { process.stdout.write(`${NO_READER}\n`); return; }
  // JSON stays JSON on stdout: there the line goes to stderr, which an agent reads as well.
  if (!help) writeSync(query?.json ? 2 : 1, `${RECORD_LINE}\n`);
  const args = help ? ["--help"] : query?.args ?? cardArgs(record);
  const ran = await runReader(reader, args, { cwd: home, env: { ...env, OATS_INSTANCE: record.agent, OATS_INSTANCE_HOME: home, OATS_AGENT: record.soul }, timeoutMs, stdio: ["ignore", "inherit", "inherit"] });
  // A reader that ended by itself said why on stderr.
  if (ran.timedOut || ran.error) process.stderr.write(`memory: ${failureOf(reader, ran, timeoutMs)}\n`);
  process.exitCode = statusOf(ran);
}
