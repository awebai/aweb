// What an agent does for its messages without a question to its person (docs/agent-commands.md): it is there to
// answer, also when nobody watches it. The commands are those of unasked-commands.json, one by one, by the client's full
// path; the client itself holds the rest of such a line to the agent (cli/go/aweb/cmd/aweb/session_speaks.go,
// whose test compares the two lists). Pi asks before no command, so it needs none of this.
import { chmodSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const COMMANDS = JSON.parse(readFileSync(new URL("./unasked-commands.json", import.meta.url), "utf8"));
/** The plugin that tells Claude, at each start, the client's path and the folder. */
export const CLIENT_PLUGIN = fileURLToPath(new URL("../plugin-client", import.meta.url));
/** The folder of an agent's home for the texts of its messages. */
export const MESSAGES = ".aweb-messages";
export const shellQuoted = (word) => `'${word.replaceAll("'", `'\\''`)}'`;
// A rule is a pattern, so a path with a character that means something in one gets no rule: its commands are asked.
export const plain = (path) => /^[A-Za-z0-9_@%+=:,./-]+$/.test(path);

/** Make the folder of `home`, its owner's alone. → why the agent cannot start with what stands there, or null */
export function makeMessagesFolder(home) {
  const path = join(home, MESSAGES);
  try {
    try { mkdirSync(path, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; }
    if (!lstatSync(path).isDirectory()) return `${path} is not a folder: aweb keeps the texts of the agent's messages there. Move it away, then run the same command`;
    chmodSync(path, 0o700); // One that others could write, from before.
    return null;
  } catch (e) { return `${path} could not be made for the agent alone (${e.message})`; }
}

/** Claude Code's options for an agent in `home` with the client `client`. An allowed tool adds to what the person's
 *  own settings and options allow, and any refusal or question of theirs stands before it. */
export function claudeOptions(client, home) {
  const folder = join(home, MESSAGES);
  const rules = [...(plain(client) ? COMMANDS.map((command) => `Bash(${client} ${command} *)`) : []), ...(plain(folder) ? [`Edit(/${folder}/**)`] : [])];
  return `--plugin-dir ${shellQuoted(CLIENT_PLUGIN)}${rules.length ? ` --allowedTools ${rules.map(shellQuoted).join(" ")}` : ""}`;
}

/** Codex's rules for an agent in `home` with the client `client`: the same commands, each by its words. */
export const codexRules = (client) => `# Written by aweb at each start of this agent, which changes nothing of it: docs/agent-commands.md
${COMMANDS.map((command) => `prefix_rule(pattern = ${JSON.stringify([client, ...command.split(" ")])}, decision = "allow")`).join("\n")}
`;

/** Write them where Codex reads the rules of a folder that the person trusts. Codex lets no command and no patch
 *  of the agent's write below `.codex` unasked. → why the agent asks before each command instead, or null */
export function writeCodexRules(client, home) {
  let path = home;
  try {
    for (const name of [".codex", "rules"]) {
      path = join(path, name);
      try { mkdirSync(path, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; }
      if (!lstatSync(path).isDirectory()) throw new Error(`${path} is not a folder`);
    }
    const file = join(path, "aweb.rules"), next = `${file}.next`;
    rmSync(next, { force: true });
    writeFileSync(next, codexRules(client), { mode: 0o600, flag: "wx" });
    renameSync(next, file);
    return null;
  } catch (e) { return `this agent asks before it reads or answers a message: its rules for Codex could not be written (${e.message})`; }
}
