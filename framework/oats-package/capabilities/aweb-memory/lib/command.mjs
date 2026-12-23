// aweb.memory's command for an agent (bin/memory): one call of the organisation's session reader, whose output
// goes through as it comes.
import { existsSync, writeSync } from "node:fs";
import { constants } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { COMMAND_TIMEOUT_MS, NO_READER, RECORD_LINE, cardArgs, failureOf, readRecord, readerOf, runReader } from "./memory.mjs";

const USAGE = `usage: memory sql [--any-soul] "<SELECT ...>" [--match "<words>"] [--json]
                       one read-only query of the sessions of your own soul; --any-soul: of all that you may read
       memory card     the sessions to start from: your soul's, your Task's, your thread's
       memory help     the reader's own help: the tables, their columns, examples`;

/** The command's own line under the reader's help, whose examples name the reader and may have `--soul <soul>`: a shell
 *  reads that placeholder as redirections, so the line says first to leave it out. */
export const soulLine = (soul) => `Run an example as \`memory sql\`, and leave \`--soul\` out: it adds \`--soul ${soul}\` (your soul) by itself, and takes no other. \`--any-soul\` goes wider.`;

/** Why a query with another soul in `--soul` does not run, and what does. */
export const otherSoul = (soul) => `memory: sql holds to your own soul: leave --soul out, or write --soul ${soul}. For another soul: --any-soul, and a WHERE on the soul.`;

/** The agent's home: the one that holds this copy of the module (<home>/.oats/modules/aweb.memory/lib), else the
 *  session's own, for a copy that the kernel keeps elsewhere. */
function homeHere(env) {
  const above = dirname(dirname(dirname(dirname(dirname(fileURLToPath(import.meta.url))))));
  return existsSync(join(above, "instance.json")) ? above : env.OATS_INSTANCE_HOME;
}

/** What `sql` was given → `{ query, match, json, anySoul }`, or null for a wrong use. The query is one argument,
 *  whatever is in it. `--soul`, as the reader's examples write it, says what is so already: main() takes the agent's
 *  own soul only. With `--any-soul` it is a wrong use. */
export function readSql(argv) {
  let query, match, soul, json = false, anySoul = false;
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i];
    if (word === "--json") json = true;
    else if (word === "--any-soul") anySoul = true;
    else if (word === "--match") { if (match !== undefined || ++i >= argv.length) return null; match = argv[i]; }
    else if (word === "--soul") { if (soul !== undefined || ++i >= argv.length) return null; soul = argv[i]; }
    else if (query !== undefined || /^--?[a-z-]+(=.*)?$/i.test(word)) return null;
    else query = word;
  }
  return query?.trim() && !(anySoul && soul !== undefined) ? { query, match, soul, json, anySoul } : null;
}

/** `sql`'s arguments as the reader takes them, for an agent of `soul`. */
export const sqlArgs = ({ query, match, json, anySoul }, soul) =>
  ["sql", query, ...(anySoul ? [] : ["--soul", soul]), ...(match === undefined ? [] : ["--match", match]), ...(json ? ["--json"] : [])];

/** The exit status for an end that is not the reader's own, as a shell says it. */
const statusOf = (ran) => ran.timedOut ? 124 : ran.error ? (ran.error.code === "ENOENT" ? 127 : 126) : ran.code ?? 128 + (constants.signals[ran.signal] ?? 0);

export async function main(argv, { env = process.env, timeoutMs = COMMAND_TIMEOUT_MS } = {}) {
  const refuse = (message) => { process.stderr.write(`${message}\n`); process.exitCode = 2; };
  const [verb, ...rest] = argv;
  const query = verb === "sql" ? readSql(rest) : null;
  const help = ["help", "--help", "-h"].includes(verb) && !rest.length;
  if (!query && !help && !(verb === "card" && !rest.length)) return refuse(USAGE);
  const home = homeHere(env);
  let record, reader;
  try { record = readRecord(home); } catch (e) { return refuse(`memory: this is not in an agent's home (${home ?? "no home"}: ${e.code ?? e.message})`); }
  if (query?.soul !== undefined && query.soul !== record.soul) return refuse(otherSoul(record.soul));
  try { reader = readerOf(record.settings); } catch (e) { return refuse(`memory: ${e.message}`); }
  if (!reader) { process.stdout.write(`${NO_READER}\n`); return; }
  // JSON stays JSON on stdout: there the line goes to stderr, which an agent reads as well.
  if (!help) writeSync(query?.json ? 2 : 1, `${RECORD_LINE}\n`);
  const args = help ? ["--help"] : query ? sqlArgs(query, record.soul) : cardArgs(record);
  const ran = await runReader(reader, args, { cwd: home, env: { ...env, OATS_INSTANCE: record.agent, OATS_INSTANCE_HOME: home, OATS_AGENT: record.soul }, timeoutMs, stdio: ["ignore", "inherit", "inherit"] });
  // A reader that ended by itself said why on stderr.
  if (ran.timedOut || ran.error) process.stderr.write(`memory: ${failureOf(reader, ran, timeoutMs)}\n`);
  else if (help && ran.code === 0) {
    // `memory help | head` may have closed the pipe by now: then nobody reads the line, and that is no failure.
    process.stdout.on("error", (e) => { if (e.code !== "EPIPE") throw e; });
    process.stdout.write(`\n${soulLine(record.soul)}\n`);
  }
  process.exitCode = statusOf(ran);
}
