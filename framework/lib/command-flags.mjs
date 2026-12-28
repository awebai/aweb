import { clientCommand, isFrameworkPair } from "./framework-pair.mjs";
import { expandInlineValues, flagValue, harnessOfFlags } from "./argv.mjs";
import { LAUNCH_HARNESSES } from "./kernel-features.mjs";
/** A usage line as the command that was run takes it: under aweb's launcher without the flags aweb
 *  refuses before it hands a command over, --server and --run-source (cli/go/aweb/cmd/aweb/spawn.go,
 *  frameworkReadOnlyRefused; requireOrganisation in bin/oats.mjs). */
const PAIR_REFUSED_FLAGS = / \[--run-source\]| \[--server <id>\]| \| --server <id>(?=\])/g;
export const shownUsage = (usage) => (isFrameworkPair() ? usage.replace(PAIR_REFUSED_FLAGS, "") : usage);
/** lib/command-flags.mjs — the flags each state-changing kernel command defines (oats-project/oats#1791),
 *  and the one check of a command's argv against them, which the CLI's dispatch runs before the command
 *  runs and before a `--server` command is sent to its host: a flag the command does not define, a value
 *  on one of its switches, or an argument after its last one is refused with E_BAD_ARGS, never ignored, so
 *  a mistyped protective flag (`--keep-dirs` for `--keep-dir`) never does the unprotected thing. A command
 *  missing here is not checked. Kernel-private, not exported from `./core`. Dependency-free. */

export const RETIRE_DELETE_BRANCH_REFUSED = `${clientCommand()} retire no longer deletes branches: --delete-branch is not accepted. Retire without it; the branch is left in the repository. Inspect it there and delete it with Git if it is no longer wanted.`;
/** The spellings the related-work rename (feature instance-related-work) kept as deprecated aliases
 *  (feature instance-same-work, the compatibility layer): `oats spawn … --same-work` is `--related-work`,
 *  and `oats instance same-work` is `oats instance related-work`. Each use prints its line on stderr, once,
 *  before the command runs or is sent to a --server host (sameWorkDeprecation, the dispatch's), and never
 *  in a --json answer. spawnInstance's `sameWork` option is the same alias (lib/core.mjs). */
export const SAME_WORK_ALIASES = Object.freeze({
  flag: "--same-work is renamed: use --related-work",
  verb: "oats instance same-work is renamed: use oats instance related-work",
});

/** spawnInstance's deprecated option, said as a DeprecationWarning (code OATS_SAME_WORK) by lib/core.mjs. */
export const SAME_WORK_OPTION_RENAMED = "sameWork is renamed: use relatedWork";

/** The deprecation line `argv` (the CLI's argv, after `oats`, as typed) earns by an alias of
 *  SAME_WORK_ALIASES, or undefined. */
export function sameWorkDeprecation(argv) {
  if (argv[0] === "instance" && argv[1] === "same-work") return SAME_WORK_ALIASES.verb;
  if (argv[0] === "spawn" && argv.some((a) => a === "--same-work" || a.startsWith("--same-work="))) return SAME_WORK_ALIASES.flag;
  return undefined;
}
/** A bare capability setting, `key=value`: one word, never a task. */
const SETTING_RE = /^[A-Za-z0-9_.-]+=\S*$/;
export const RETIRE_USAGE = shownUsage(`usage: ${clientCommand()} retire <instance> [--plan] [--plan-revision <rev> --idempotency-key <key>] [--home <path>] [--dir <d>] [--server <id>] [--self] [--discard-worktree] [--keep-dir] [--force] [--json]`);
export const SPAWN_USAGE = shownUsage(`usage: ${clientCommand()} spawn <agent> [<task>|--task <text>|--task-file <f>] [--team <label>] [--purpose <slug>|--name <slug>|--suggest-name] [--owner-act <abs-file>] [--preview] [--base <ref>] [--model <id>|@native-default] [--allow-child-spawns|--no-child-spawns] [--relation child|sibling|parent|unrelated --relative-to <instance> [--relative-root <agents-root>]] [--parent <instance>] [--related-work|--same-work] [--repo <r>] [--work worktree|checkout|attached|workspace|directory] [--work-dir <owner-work>] [--harness pi|claude|codex|antigravity] [--backend tmux|<session provider>] [--launch-choice <name>=<value>]… [--yolo|--no-yolo] [--background|--no-background] [--model <m>] [--branch <b>] [--for-thread <conversation_id> (--thread-title <title> | --doing <what> [--for-task <slug>])] [--no-launch] [--json]`);
export const RENEW_USAGE = "usage: oats instance renew (<instance> [--home <abs>] | --running) [--dir <d>] [--json]";
export const REST_USAGE = "usage: oats instance rest (<instance> [--hold | --release] [--home <abs>] | --running) [--dir <d>] [--json]";
export const SYNC_USAGE = "usage: oats sync [--dir <deployment>] [--plan] [--json]";
export const APPROVAL_REMOVED = "package approval was removed; declaring a package in packages: is the trust decision";
export const TEAMS_USAGE = "usage: oats teams [--json] | oats teams add <label> --team <id> [--description <d>] [--no-default] | oats teams remove <label> | oats teams default <label> [--if-absent | --expect <label>]  [--dir <deployment>] [--json]";
export const SOUL_LAUNCH_USAGE = "oats soul launch set <soul>|'*' (--launch-config <name>|none | --harness pi|claude|codex [--model <id>]) [--plan] [--dir <deployment>] [--json] | oats soul launch remove <soul>|'*'|<exact key> [--plan] [--dir <deployment>] [--json]";
export const HOST_RUN_USAGE = "usage: oats host run [--stop-grace <seconds>] [--plan] [--json]";
export const WORKTREE_USAGE = "usage: oats worktree add --purpose <p> --branch <b> --base <remote-branch> [--repo <member key|clone path>] [--preview] [--json] | oats worktree remove --purpose <p> [--json]";

const WORKTREE_REFUSED = Object.freeze({
  "--server": "oats worktree runs in an instance home on this machine; --server is not accepted",
  "--dir": `oats worktree has no --dir: it acts on the instance home it runs in; ${WORKTREE_USAGE}`,
  "--home": `oats worktree has no --home: it acts on the instance home it runs in; ${WORKTREE_USAGE}`,
});
const launchConfigWrite = (sub) => {
  const refused = `launch-config ${sub} writes the deployment's oats-local.yaml: address it with --dir, not --home or --soul`;
  return { "--home": refused, "--soul": refused };
};
const SESSION_VALUES = Object.freeze(["--home", "--instance", "--launch-config", "--harness", "--runtime", "--model", "--server"]);
const SESSION_SWITCHES = Object.freeze(["--reselect-launch", "--yolo", "--no-yolo", "--json"]);
const SCHEDULE_VALUES = Object.freeze(["--dir", "--server"]);
const schedule = (verb, switches = []) => ({ command: `schedule ${verb}`, operands: ["id"], values: SCHEDULE_VALUES, switches: [...switches, "--json"],
  usage: `usage: oats schedule ${verb} <id>${switches.map((s) => ` [${s}]`).join("")} [--dir <workspace> | --server <id>] [--json]` });
const trigger = (verb) => ({ command: `trigger ${verb}`, operands: ["id"], values: ["--dir"], switches: ["--json"], usage: `usage: oats trigger ${verb} <id> [--dir <deployment>] [--json]` });
const INSTANCE_RECORD_VALUES = Object.freeze(["--home", "--dir", "--server"]);
const onOff = (verb) => ({ command: `instance ${verb}`, operands: ["instance", "state"], values: INSTANCE_RECORD_VALUES, switches: ["--json"],
  usage: `usage: oats instance ${verb} <instance> on|off [--home <abs>] [--dir <d> | --server <id>] [--json]` });
const WAITING_VALUES = Object.freeze(["--producer", "--reason", "--message", "--home", "--dir"]);
const waiting = (verb) => ({ command: `instance waiting ${verb}`, operands: [], values: WAITING_VALUES, switches: ["--json"],
  usage: `usage: oats instance waiting ${verb} --producer <id>${verb === "set" ? " --reason permission|question|attention" : ""} [--message=<text>] [--home <abs>] [--dir <d>] [--json]` });
const ATTENTION_USAGE = "usage: oats instance attention [--message=<text>] [--clear] [--json]";
const attentionHasNo = (flag) => `oats instance attention has no ${flag}: it records the agent's own claim on the instance it runs in ($OATS_INSTANCE_HOME); ${ATTENTION_USAGE}`;
/** `oats instance board`'s forms (feature instance-board), each its own usage line; BOARD_USAGE all of them. */
const BOARD_FORMS = Object.freeze({
  set: "oats instance board set <key> --label <text> --value <text> [--unit <text>] [--link <https-url>] [--json]",
  unset: "oats instance board unset <key> [--json]",
  ask: "oats instance board ask <question> --option <text> --option <text> [--option <text>]… [--id <id>] [--context-file <f>] [--json] | oats instance board ask --clear <id> [--json]",
});
export const BOARD_USAGE = `usage: ${Object.values(BOARD_FORMS).join(" | ")}`;
/** `oats instance board` records on the instance it runs in, as `attention` does: these are refused in its words. */
const boardRefused = (verb) => Object.freeze(Object.fromEntries(["--home", "--dir", "--server"].map((f) => [f, `oats instance board has no ${f}: it records on the board of the instance it runs in ($OATS_INSTANCE_HOME); usage: ${BOARD_FORMS[verb]}`])));
const board = (verb, operand, values, required = 1) => ({ command: `instance board ${verb}`, operands: [operand], required, values, switches: ["--json"], refused: boardRefused(verb), usage: `usage: ${BOARD_FORMS[verb]}` });
const TRIGGER_RUN_SOURCE = Object.freeze(["--run-source", "--json"]);
const SESSION_ADDRESS = Object.freeze(["--home", "--instance", "--server"]);
/** Every `oats session` form refuses the captured path's selector in these words (bin's sessionCmd says them
 *  for the forms not declared here). */
export const NATIVE_RECORD_REFUSED = "--native-record outcome inspection is gone (the captured/portable path was removed in 0.26)";
const NATIVE_RECORD_GONE = Object.freeze({ "--native-record": NATIVE_RECORD_REFUSED });
/** A resume is this machine's (#1559, D1): a server resumes its own instances. */
export const RESUME_LOCAL_ONLY = "session resume, and session start with --resume or --continue, act on this machine's instances only; a server runs oats session resume itself";
const UPDATE_TAKES_NO_PACKAGE = "oats update takes no package: pin package versions in oats-workspace.yaml (`oats package add <id> <version>`), then `oats sync`; bare `oats update [--check] [--yes]` updates the kernel";
const SPAWN_REMOVED_SOUL = (flag) => `${flag} created a local soul under local-agents/, which the workspace model removed — author souls/<name>/soul.yaml + AGENTS.md in a member repository, then \`oats sync\``;
/** `oats teams` and `oats soul launch` answer a flag they do not take with E_USAGE in their own words
 *  (docs/desktop-cli-api.md "oats teams", "oats soul launch"). */
const teamsUnknown = (form) => (flag) => ({ code: "E_USAGE", message: `${form} does not take ${flag} (an option this kernel does not know may need a newer kernel; nothing was changed) — ${TEAMS_USAGE}`, details: { flag } });
/** An `oats teams` form takes these, beyond `--dir` and `--json`; anything else is refused, never ignored:
 *  a kernel that ignored `--if-absent` would set unconditionally. */
const SETTINGS_LOCAL_ONLY = "oats settings writes this machine's oats-local.yaml only: --server is not accepted (run it on that machine, in its deployment)";
const settings = (verb, operands) => ({ command: `settings ${verb}`, operands, values: ["--dir"], switches: ["--json"], refused: { "--server": SETTINGS_LOCAL_ONLY },
  usage: `usage: oats settings ${verb} ${operands.map((o) => `<${o}>`).join(" ")} [--dir <deployment>] [--json]` });
const teams = (verb, values, switches) => ({ command: `teams ${verb}`, operands: ["label"], values: ["--dir", ...values], switches: [...switches, "--json"], unknown: teamsUnknown(`oats teams ${verb}`),
  usage: `usage: oats teams ${verb} <label>${[...values.map((v) => ` [${v} <${v.slice(2)}>]`), ...switches.map((s) => ` [${s}]`)].join("")} [--dir <deployment>] [--json]` });
/** An `oats soul launch` form takes these; anything else is refused, never ignored: `--home` and `--soul`
 *  among them, since the soul is the argument and the file the deployment's. */
const soulLaunch = (verb, values) => ({ command: `soul launch ${verb}`, operands: [verb === "set" ? "soul" : "soul or key"], values: ["--dir", ...values], switches: ["--plan", "--json"],
  unknown: (flag) => ({ code: "E_USAGE", message: `oats soul launch ${verb} does not take ${flag} (nothing was changed) — usage: ${SOUL_LAUNCH_USAGE}`, details: { flag } }),
  // Every name it was given, in its own words: `remove dev writer` would remove dev alone.
  extra: (args) => ({ code: "E_BAD_ARGS", message: `oats soul launch ${verb} takes one ${verb === "set" ? "soul" : "soul or key"}, and got ${args.length}: ${args.map((n) => JSON.stringify(n)).join(", ")} (nothing was changed) — usage: ${SOUL_LAUNCH_USAGE}` }),
  usage: verb === "set" ? "usage: oats soul launch set <soul>|'*' (--launch-config <name>|none | --harness pi|claude|codex|antigravity [--model <id>]) [--plan] [--dir <deployment>] [--json]" : "usage: oats soul launch remove <soul>|'*'|<exact key> [--plan] [--dir <deployment>] [--json]" });

/** Each command's argv, frozen to its arrays: `command` its words; `operands` the names of the arguments
 *  it takes after them, in order (one more is refused); `required` how many of them it needs (all, unless
 *  it says: a missing one is the command's own refusal, and E_USAGE here when `--server` is given);
 *  `values` the flags that take a value, `arity` those that take more than one word (`{ flag: words }`);
 *  `switches` the flags that take none; `refused` the flags it refuses with their own message; `usage`
 *  the line every shared refusal ends with. A row answers in its own words with `unknown(flag)` for a flag
 *  it does not define and `extra(args)` for an argument after its last (`args`: every argument it was
 *  given), each → { code, message, details? }; `operandsProblem(args)` refuses arguments it can tell are not
 *  what their place takes. `--json` is a switch of every one. A value flag given no
 *  value is that flag's own refusal, by the command. */
export const COMMAND_FLAGS = Object.freeze([
  { command: "retire", operands: ["instance"], values: ["--plan-revision", "--idempotency-key", "--home", "--dir", "--server"], switches: ["--plan", "--self", "--discard-worktree", "--keep-dir", "--force", "--json"],
    refused: { "--delete-branch": RETIRE_DELETE_BRANCH_REFUSED }, usage: RETIRE_USAGE },
  // `--instance` is refused by a local spawn (with its replacement) but still travels to an older host
  // through `--server`, whose route reads it. `--max-age` reaches here only on a preview or an apply bound
  // by --expect-decision: the dispatch allow-list (maxAgeRefusal) refuses it otherwise. `--herdr-socket`
  // and `--backend herdr` are read to be refused (E_HERDR_REMOVED), here and on the route.
  // The task is given as an argument after the soul, or with --task / --task-file (aweb product spec §9).
  // --for-thread, --thread-title, --doing and --for-task tie the agent to a thread (feature thread-tie,
  // lib/thread-tie.mjs); the aweb client keeps a mirror of this row and hands them over.
  { command: "spawn", operands: ["soul", "task"], required: 1,
    values: ["--agents-root", "--answers-to", "--backend", "--base", "--branch", "--dir", "--doing", "--expect-decision", "--for-task", "--for-thread", "--harness", "--herdr-socket", "--idempotency-key", "--instance", "--launch-choice", "--launch-config", "--made-by-automation", "--max-age", "--model", "--name", "--owner-act", "--parent", "--permanent", "--provider", "--purpose", "--relation", "--relative-root", "--relative-to", "--repo", "--runtime", "--server", "--task", "--task-file", "--team", "--thread-title", "--trigger-event", "--wake-cron", "--wake-every", "--wake-file", "--wake-json", "--wake-message", "--wake-message-file", "--wake-tz", "--work", "--work-dir"],
    arity: { "--provider": 2 },
    switches: ["--allow-child-spawns", "--background", "--json", "--no-background", "--no-child-spawns", "--no-launch", "--no-yolo", "--preview", "--related-work", "--same-work", "--suggest-name", "--yolo"],
    // Local souls (local-agents/) are gone with the workspace model: a soul is a member
    // repository's souls/<name>, so spawn never writes one.
    refused: { "--instructions-file": SPAWN_REMOVED_SOUL("--instructions-file"), "--def-file": SPAWN_REMOVED_SOUL("--def-file"),
      "--ephemeral": "--ephemeral was removed by the runtime-boundary ruling — declare the agent in a capability manifest (agents:) for automatic ephemeral semantics" },
    unknown: (flag) => ({ code: "E_BAD_ARGS", message: `${clientCommand()} spawn: unknown flag ${flag}` }),
    // A bare key=value after the soul was once read as nothing and the spawn joined nothing: it is a
    // capability setting meant as --provider, never a task.
    operandsProblem: ([soul, task]) => (task !== undefined && SETTING_RE.test(task) ? { code: "E_BAD_ARGS",
      message: `${clientCommand()} spawn: unexpected argument ${JSON.stringify(task)} after the soul ${JSON.stringify(soul)}: a capability setting is given as --provider <capability> key=value (here: --provider <capability> ${task}), and a task of that one word as --task ${JSON.stringify(task)}` } : undefined),
    extra: ([, task, a]) => ({ code: "E_BAD_ARGS", message: `${clientCommand()} spawn: unexpected argument ${JSON.stringify(a)} after the task ${JSON.stringify(task)}: spawn takes one soul and one task` }),
    usage: SPAWN_USAGE },
  // An unknown flag or an argument of sync is refused before anything is read or written (#731).
  { command: "sync", operands: [], values: ["--dir"], switches: ["--plan", "--json"], refused: { "--approve": `--approve: ${APPROVAL_REMOVED}` }, usage: SYNC_USAGE },
  { command: "instance stop", operands: ["instance"], values: ["--plan-revision", "--idempotency-key", "--grace-ms", "--home", "--dir", "--server"], switches: ["--plan", "--apply", "--no-recursive", "--json"],
    usage: "usage: oats instance stop <instance> (--plan | --apply --plan-revision <rev> --idempotency-key <key>) [--no-recursive] [--grace-ms <n>] [--home <abs>] [--dir <d> | --server <id>] [--json]" },
  { command: "instance upgrade", operands: ["instance"], values: ["--plan-revision", "--idempotency-key", "--home", "--dir"], switches: ["--members", "--undo", "--plan", "--json"],
    refused: { "--server": "instance upgrade supports local homes only; run it on the deployment host" },
    usage: "usage: oats instance upgrade <instance> [--members] [--undo] (--plan | --plan-revision <rev> --idempotency-key <key>) [--home <abs>] [--dir <d>] [--json]" },
  { command: "instance renew", operands: ["instance"], required: 0, values: ["--home", "--dir"], switches: ["--running", "--json"], usage: RENEW_USAGE,
    refused: { "--server": "instance renew supports local homes only; run it on the deployment host" } },
  { command: "instance rest", operands: ["instance"], required: 0, values: ["--home", "--dir"], switches: ["--running", "--hold", "--release", "--json"], usage: REST_USAGE,
    refused: { "--server": "instance rest supports local homes only; run it on the deployment host" } },
  { command: "instance color", operands: ["instance", "color"], required: 1, values: INSTANCE_RECORD_VALUES, switches: ["--clear", "--json"],
    usage: "usage: oats instance color <instance> (<color> | --clear) [--home <abs>] [--dir <d> | --server <id>] [--json]" },
  onOff("background"),
  onOff("pin"),
  onOff("related-work"),
  // The verb's deprecated alias (SAME_WORK_ALIASES): the same arguments.
  onOff("same-work"),
  waiting("set"),
  waiting("clear"),
  { command: "instance attention", operands: [], values: ["--message"], switches: ["--clear", "--json"],
    refused: Object.fromEntries(["--home", "--dir", "--producer", "--reason"].map((f) => [f, attentionHasNo(f)])), usage: ATTENTION_USAGE },
  board("set", "key", ["--label", "--value", "--unit", "--link"]),
  board("unset", "key", []),
  // `--clear <id>` takes the id as its value, so the question is optional here; the command refuses a form
  // with neither, or with both.
  board("ask", "question", ["--option", "--id", "--context-file", "--clear"], 0),
  { command: "instance suggest-name", operands: [], values: ["--soul", "--task", "--task-file", "--harness", "--model", "--launch-config", "--dir"], switches: ["--json"],
    refused: { "--server": "instance suggest-name takes no --server: it runs this machine's harness, for a spawn that may land on another; the host it lands on makes the name unique (or names an unnamed --suggest-name spawn itself)" },
    usage: "usage: oats instance suggest-name [--soul <soul>] (--task <t> | --task-file <f>) [--harness claude|pi] [--model <m>] [--launch-config <n>] [--dir <d>] [--json]" },
  { command: "worktree add", operands: [], values: ["--purpose", "--branch", "--base", "--repo"], switches: ["--preview", "--json"], refused: WORKTREE_REFUSED,
    usage: "usage: oats worktree add --purpose <p> --branch <b> --base <remote-branch> [--repo <member key|clone path>] [--preview] [--json]" },
  { command: "worktree remove", operands: [], values: ["--purpose"], switches: ["--json"], refused: WORKTREE_REFUSED,
    usage: "usage: oats worktree remove --purpose <p> [--json]" },
  { command: "start", operands: ["instance"], values: ["--home", "--dir", "--launch-config", "--harness", "--model", "--launch-choice"], switches: [...SESSION_SWITCHES, "--resume", "--continue", "--no-turn"],
    usage: `usage: ${clientCommand()} start <instance> [--resume | --continue [--no-turn] | [--launch-config <name>|none | --reselect-launch] [--harness pi|claude|codex|antigravity] [--model <id>] [--yolo|--no-yolo]] [--home <abs>] [--dir <d>] [--json]` },
  { command: "restart", operands: ["instance"], values: ["--home", "--dir"], switches: ["--now", "--empty", "--json"],
    usage: `usage: ${clientCommand()} restart <instance> [--now] [--empty] [--home <abs>] [--dir <d>] [--json]` },
  { command: "stop", operands: ["instance"], values: ["--plan-revision", "--idempotency-key", "--home", "--dir"], switches: ["--plan", "--no-recursive", "--json"],
    usage: `usage: ${clientCommand()} stop <instance> [--plan | --plan-revision <rev> --idempotency-key <key>] [--no-recursive] [--home <abs>] [--dir <d>] [--json]` },
  { command: "session start", operands: [], refused: NATIVE_RECORD_GONE, values: [...SESSION_VALUES, "--launch-choice"], switches: [...SESSION_SWITCHES, "--resume", "--continue", "--no-turn"],
    usage: "usage: oats session start (--home <abs> | --server <id> (--instance <name> | --home <abs>)) [--launch-config <name>|none | --reselect-launch] [--harness pi|claude|codex|antigravity] [--model <id>] [--yolo|--no-yolo] [--launch-choice <name>=<value>]… [--resume | --continue [--no-turn]] [--json]" },
  { command: "session restart", operands: [], values: [...SESSION_VALUES, "--launch-choice", "--stop-grace"], switches: SESSION_SWITCHES,
    refused: { ...NATIVE_RECORD_GONE, "--resume": "--resume exists on session start only: it brings back a session that was lost", "--continue": "--continue exists on session start only: it continues a stopped home's last conversation" },
    usage: "usage: oats session restart (--home <abs> | --server <id> (--instance <name> | --home <abs>)) [--launch-config <name>|none | --reselect-launch] [--harness pi|claude|codex|antigravity] [--model <id>] [--yolo|--no-yolo] [--launch-choice <name>=<value>]… [--stop-grace <seconds>] [--json]" },
  { command: "session resume", operands: [], values: ["--deployment"],
    refused: { ...NATIVE_RECORD_GONE, "--server": RESUME_LOCAL_ONLY }, switches: ["--plan", "--without-provider-inspect", "--json"], usage: "usage: oats session resume [--deployment <dir>] [--plan [--without-provider-inspect]] [--json]" },
  { command: "session input", operands: [], refused: NATIVE_RECORD_GONE, values: ["--home", "--text-file"], switches: ["--json"], usage: `usage: ${clientCommand()} session input --home <abs> [--text-file <path>] [--json]` },
  { command: "session receive", operands: [], refused: NATIVE_RECORD_GONE, values: ["--home", "--name"], switches: ["--json"], usage: "usage: oats session receive --home <abs> --name <file name> [--json]" },
  { command: "session upload", operands: [], refused: NATIVE_RECORD_GONE, values: ["--file", ...SESSION_ADDRESS], switches: ["--json"],
    usage: "usage: oats session upload --file <path> (--home <abs> | --server <id> (--instance <name> | --home <abs>)) [--json]" },
  { command: "session attach", operands: [], refused: NATIVE_RECORD_GONE, values: ["--detach-key", ...SESSION_ADDRESS], switches: ["--no-status-line", "--print", "--json"],
    usage: "usage: oats session attach (--home <abs> | --server <id> (--instance <name> | --home <abs>) [--print]) [--detach-key <key>] [--no-status-line]" },
  { command: "schedule add", operands: ["id"], required: 0, values: ["--file", "--spec-json", "--description", "--workspace", "--runs-on", "--owner", ...SCHEDULE_VALUES], switches: ["--json"],
    usage: "usage: oats schedule add [<id>] (--file <spec.json> | --spec-json <json>) [--description=<text>] [--workspace <member> --runs-on <host> --owner <host>/<login>] [--dir <workspace> | --server <id>] [--json]" },
  { command: "schedule update", operands: ["id"], values: ["--file", "--spec-json", "--description", ...SCHEDULE_VALUES], switches: ["--json"],
    usage: "usage: oats schedule update <id> (--file <spec.json> | --spec-json <json> [--description=<text>] | --description=<text>) [--dir <workspace> | --server <id>] [--json]" },
  schedule("remove", ["--force"]),
  schedule("run", ["--force"]),
  schedule("enable"),
  schedule("disable"),
  schedule("reconcile", ["--clear"]),
  { command: "schedule tick", operands: [], values: SCHEDULE_VALUES, switches: ["--dry-run", "--host", "--json"], usage: "usage: oats schedule tick [--dry-run] [--host] [--dir <workspace> | --server <id>] [--json]" },
  { command: "schedule host install", operands: [], values: ["--max-concurrent", "--triggers-max-concurrent", "--os", ...SCHEDULE_VALUES], switches: ["--register-only", "--print", "--json"],
    usage: "usage: oats schedule host install [--register-only] [--max-concurrent <N|default>] [--triggers-max-concurrent <N|none>] | --print [--os darwin|linux] [--dir <workspace> | --server <id>] [--json]" },
  { command: "schedule host uninstall", operands: [], values: SCHEDULE_VALUES, switches: ["--json"], usage: "usage: oats schedule host uninstall [--dir <workspace> | --server <id>] [--json]" },
  { command: "host run", operands: [], values: ["--stop-grace"], switches: ["--plan", "--json"], usage: HOST_RUN_USAGE },
  { command: "trigger add", operands: [], values: ["--file", "--from", "--set", "--id", "--description", "--workspace", "--runs-on", "--owner", "--dir"], switches: ["--json"],
    usage: "usage: oats trigger add (--file <trigger.json> | --from <package>:<template> [--set <name>=<value>]… [--id <id>]) [--description=<text>] [--workspace <member> --runs-on <host> --owner <host>/<login>] [--dir <deployment>] [--json]" },
  { command: "trigger poll", operands: ["id"], values: ["--dir", "--max-age"], switches: TRIGGER_RUN_SOURCE, usage: "usage: oats trigger poll <id> --run-source [--max-age <s>] [--dir <deployment>] [--json]" },
  { command: "trigger test", operands: ["id"], values: ["--dir"], switches: TRIGGER_RUN_SOURCE, usage: `usage: ${clientCommand()} trigger test <id> [--run-source] [--dir <deployment>] [--json]` },
  trigger("remove"),
  trigger("enable"),
  trigger("disable"),
  // `oats settings set|unset` writes this machine's oats-local.yaml: local only, and an operator's.
  settings("set", ["capability", "key", "value"]),
  settings("unset", ["capability", "key"]),
  { command: "teams", operands: [], values: ["--dir", "--max-age"], switches: ["--json"], unknown: teamsUnknown("oats teams"),
    // A word where a form belongs: the forms' usage, as before.
    extra: () => ({ code: "E_USAGE", message: TEAMS_USAGE }), usage: "usage: oats teams [--max-age <s>] [--dir <deployment>] [--json]" },
  teams("add", ["--team", "--description"], ["--no-default"]),
  teams("remove", [], []),
  teams("default", ["--expect"], ["--if-absent"]),
  soulLaunch("set", ["--launch-config", "--harness", "--model"]),
  soulLaunch("remove", []),
  { command: "server check", operands: ["id"], values: [], switches: ["--json"], usage: "usage: oats server check <id> [--json]" },
  { command: "server remove", operands: ["id"], values: [], switches: ["--json"], usage: "usage: oats server remove <id> [--json]" },
  { command: "server forget", operands: ["id"], values: ["--instance"], switches: ["--json"], usage: "usage: oats server forget <id> --instance <name> [--json]" },
  { command: "package add", operands: ["id", "version"], values: ["--dir"], switches: ["--json"], usage: "usage: oats package add <id> <version|git:<repo>@<ref>> [--dir <d>] [--json]" },
  { command: "package remove", operands: ["id"], values: ["--dir"], switches: ["--json"], usage: "usage: oats package remove <id> [--dir <d>] [--json]" },
  { command: "launch-config set", operands: ["name"], values: ["--file", "--dir", "--server"], switches: ["--keep-env", "--json"], refused: launchConfigWrite("set"),
    usage: "usage: oats launch-config set <name> --file <json> [--keep-env] [--dir <scope> | --server <id>] [--json]" },
  { command: "launch-config remove", operands: ["name"], values: ["--dir", "--server"], switches: ["--json"], refused: launchConfigWrite("remove"),
    usage: "usage: oats launch-config remove <name> [--dir <scope> | --server <id>] [--json]" },
  { command: "automations refresh", operands: [], values: ["--dir"], switches: ["--json"], usage: `usage: ${clientCommand()} automations refresh [--dir <deployment>] [--json]` },
  { command: "program add", operands: ["name"], values: ["--team", "--dir"], switches: ["--json"], usage: `usage: ${clientCommand()} program add <name> [--team <team>] [--dir <organisation>] [--json]` },
  { command: "program list", operands: [], values: ["--dir"], switches: ["--json"], usage: `usage: ${clientCommand()} program list [--dir <organisation>] [--json]` },
  { command: "program remove", operands: ["name"], values: ["--dir"], switches: ["--json"], usage: `usage: ${clientCommand()} program remove <name> [--dir <organisation>] [--json]` },
  // `oats update <package>` left with the installed tier (packages are pinned in the workspace file:
  // `oats package add`); only the kernel self-update remains, and a package word is answered with that.
  { command: "update", operands: [], values: ["--dir"], switches: ["--check", "--yes", "--json"], refused: { "--to": UPDATE_TAKES_NO_PACKAGE },
    extra: ([a]) => ({ code: "E_BAD_ARGS", message: UPDATE_TAKES_NO_PACKAGE, details: { argument: a } }), usage: "usage: oats update [--check] [--yes] [--dir <deployment>]" },
].map((c) => Object.freeze({ ...c, operands: Object.freeze([...c.operands]), required: c.required ?? c.operands.length, values: Object.freeze([...c.values]), switches: Object.freeze([...c.switches]),
  arity: Object.freeze({ ...c.arity }), ...(c.refused ? { refused: Object.freeze({ ...c.refused }) } : {}) })));

/** The declaration of the command `argv` (the CLI's argv, after `oats`) runs: the one whose words its
 *  first words are, the longest of them; undefined for a command not declared here. */
export function commandFlags(argv) {
  let found;
  for (const c of COMMAND_FLAGS) {
    const words = c.command.split(" ");
    if (words.every((w, i) => argv[i] === w) && (!found || words.length > found.command.split(" ").length)) found = c;
  }
  return found;
}

/** Why `argv` (the CLI's argv, after `oats`, as typed: `--flag=value` unexpanded) is not a command its
 *  declaration allows, as { code, message, details? }, or undefined (allowed, or not declared). The first
 *  problem from the left, E_BAD_ARGS unless the row answers in its own words: a refused flag (its own
 *  message), a flag the command does not define (`oats <command>: unknown flag <flag>`, or the row's
 *  `unknown`), a switch given a value with `=`, or an argument after its last (or the row's `extra`, given
 *  every argument); each shared one ends with the command's usage. A value flag with no value (none, or a word that starts with `--`) ends the
 *  check there with undefined: the command refuses it in its own words. Then, for a command given `--server`,
 *  a missing argument it requires: E_USAGE with the usage line, so that it is never sent (on this machine
 *  each command answers a missing argument itself). A value flag takes the next word (its `arity` words)
 *  as its value unless it starts with `--`, as the CLI's flag reader does (lib/argv.mjs flagValue); a value
 *  after `=` is its first. `--` is a flag like any other. */
export function commandArgvProblem(argv) {
  const c = commandFlags(argv);
  if (!c) return undefined;
  const { problem, given, extra, routed } = walkArgv(c, argv);
  if (problem !== undefined || given === undefined) return problem;
  if (extra !== null) return c.extra ? c.extra(given) : { code: "E_BAD_ARGS", message: extraArgument(c, extra, given), details: { argument: extra } };
  const operands = c.operandsProblem?.(given);
  if (operands) return operands;
  if (routed && given.length < c.required) return { code: "E_USAGE", message: shownUsage(c.usage) };
  return undefined;
}

/** What `spawn` refuses of a permanent agent's words, `argv` with its inline values expanded, or undefined. */
export function permanentWordsProblem(argv) {
  if (argv.includes("--no-launch") && !argv.includes("--preview")) return "a permanent grant belongs to a launched run; --no-launch cannot mint it";
  if (argv.includes("--purpose")) return "--purpose cannot be used with --permanent; the agent's working home has the agent's name";
  if (argv.includes("--name")) return "--name cannot be used with --permanent; the team declares the permanent agent's identity";
  if (argv.filter((arg) => arg === "--permanent").length !== 1) return "select exactly one --permanent agent";
  return undefined;
}

/** Whether `spawn` with the words `args` goes on to start a permanent agent, as far as its words say: they are no
 *  question for its help, and nothing that it refuses. */
export function acceptsPermanentSpawn(args) {
  const typed = ["spawn", ...args];
  if (args.some((a) => a === "--help" || a === "-h") || commandArgvProblem(typed)) return false;
  const { argv, problem, inline } = expandInlineValues(typed), named = harnessOfFlags((name) => flagValue(argv, inline, name));
  if (problem || named.problem || walkArgv(commandFlags(argv), argv).given === undefined || spawnTaskAsFlag(argv).problem || permanentWordsProblem(argv)) return false;
  return !argv.includes("--server") && (named.harness === undefined || LAUNCH_HARNESSES.includes(named.harness));
}

/** `oats spawn <soul> "<task>"` (aweb product spec §9): the task given after the soul is --task's, so the
 *  spawn and a routed spawn (which moves --task to the host's stdin) read it one way. → { argv } with that
 *  argument as `--task <task>` (argv unchanged without one), or { problem } when --task or --task-file is
 *  given too. `argv` is the CLI's, with its inline values expanded, and has passed commandArgvProblem. */
export function spawnTaskAsFlag(argv) {
  const c = commandFlags(argv);
  if (c?.command !== "spawn") return { argv };
  const { given, at } = walkArgv(c, argv);
  if (!given || given.length < 2) return { argv };
  const other = argv.find((a) => a === "--task" || a === "--task-file");
  if (other) return { problem: { code: "E_BAD_ARGS", message: `${clientCommand()} spawn: a positional task and ${other} were both given: give the task one way` } };
  return { argv: [...argv.slice(0, at[1]), "--task", given[1], ...argv.slice(at[1] + 1)] };
}

/** One left-to-right read of `argv` for the row `c`: → { problem } for the first flag problem, { given:
 *  undefined } when a value flag has no value (the command's own refusal), else { given, at, extra, routed }
 *  (`at`: each given argument's index in argv). */
function walkArgv(c, argv) {
  const given = [], at = [];
  let extra = null, routed = false;
  for (let i = c.command.split(" ").length; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("-")) {
      if (given.length === c.operands.length && extra === null) extra = a;
      given.push(a); at.push(i);
      continue;
    }
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    const flag = eq > 2 ? a.slice(0, eq) : a;
    // After an argument too many, the rest is read only for the arguments it holds.
    if (extra === null) {
      if (c.refused && Object.hasOwn(c.refused, flag)) return { problem: { code: "E_BAD_ARGS", message: c.refused[flag], details: { flag } } };
      if (c.switches.includes(flag)) {
        if (flag !== a) return { problem: { code: "E_BAD_ARGS", message: `${clientCommand()} ${c.command}: ${flag} takes no value (got ${a})\n${shownUsage(c.usage)}`, details: { flag } } };
        continue;
      }
      if (!c.values.includes(flag)) return { problem: c.unknown ? c.unknown(flag) : { code: "E_BAD_ARGS", message: `${clientCommand()} ${c.command}: unknown flag ${flag}\n${shownUsage(c.usage)}`, details: { flag } } };
      if (flag === "--server") routed = true;
    } else if (!c.values.includes(flag)) continue;
    for (let words = (c.arity[flag] ?? 1) - (flag === a ? 0 : 1); words > 0; words--) {
      // A value missing is a problem at this flag, the command's own: the check ends here, and the
      // command answers it ("--dir needs a value"), never a flag further on.
      // Its limit: a command that reads such a flag as absent on some path (instance stop --plan and
      // --grace-ms) lets a later unknown flag pass on that path unrefused.
      if (argv[i + 1] === undefined || argv[i + 1].startsWith("--")) { if (extra === null) return { given: undefined }; break; }
      i++;
    }
  }
  return { given, at, extra, routed };
}

function extraArgument(c, a, given) {
  if (!c.operands.length) return `${clientCommand()} ${c.command}: unexpected argument ${JSON.stringify(a)}: ${c.command} takes no argument\n${shownUsage(c.usage)}`;
  const last = c.operands.length - 1;
  return `${clientCommand()} ${c.command}: unexpected argument ${JSON.stringify(a)} after the ${c.operands[last]} ${JSON.stringify(given[last])}: ${c.command} takes ${c.operands.map((n) => `one ${n}`).join(" and ")}\n${shownUsage(c.usage)}`;
}
