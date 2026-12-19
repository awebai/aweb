// The user's login environment, read when the kernel creates the OATS tmux server (awebai/oats#616).
//
// A tmux server keeps the environment of the process that starts it, and every pane on it inherits
// that. When the kernel starts the server it gives it what the user's own login shell sets up (the
// PATH a version manager activates, an agent socket an rc file exports), read as data, never the
// creator's ambient environment: the creator may be an agent instance, whose identity, credentials
// and harness variables must not become the server's. docs/execution-targets.md owns the rule.
//
// Whose: only a creator whose HOME is the user's home directory in the password database is taken
// to run in the user's session, and only for it is the login shell run. A process that redirected
// HOME (a sandbox, a test fixture) is not: its reading fails, and its caller takes the fallback. The
// test seam (a fake shell) is honoured only there, never in the user's own session.
//
// How: the login shell from the password database (os.userInfo().shell, never the creator's SHELL),
// one of bash, zsh or fish, runs `-l -i -c '<node> -e <emitter> <nonce>'`, started from a fixed seed
// in the OS user's home directory. The emitter writes JSON.stringify(process.env) to its stdout as
// one frame: a start and an end delimiter that each carry a random nonce, made for this reading only,
// and begin and end with a line break, which valid JSON never holds unescaped. Exactly one complete,
// ordered frame for that nonce is the answer; whatever the shell's start-up prints around it (rc
// chatter, prompts, text shaped like assignments or like JSON, a frame with another nonce) is
// discarded, and its stderr is not read. The nonce separates the answer from accidental chatter; it
// does not authenticate anything against the user's own start-up files, which can also redirect the
// shell's stdout away (then there is no answer). Not a descriptor of its own: bash 5.3, started -l -i, marks
// the descriptors it inherits from 3 to 19 close-on-exec, so a pipe there never reaches the emitter,
// and no shell is relied on to leave any descriptor but stdout to the command it runs. No value goes
// into argv (the nonce is not one), a file, a log or a diagnostic. The answer is accepted only whole: exit status 0, at most
// 1 MiB, one JSON object whose values are all strings, plain identifiers as names, HOME and PATH
// present. The functions bash exports (`BASH_FUNC_<name>%%`, a stock profile's `export -f`) are code,
// not environment: they are dropped from the answer, never carried. Nothing in it is evaluated.
//
// Bounded: the shell runs in its own process group. The deadline (5 s) ends the read even when a
// descendant still holds the shell's stdout after the shell exited; then that group, and only that
// group, gets SIGKILL (never the shell's own pid, which is reaped by then). A descendant that made
// its own session or group (a daemon) is outside it, and group cleanup does not promise to end it.
//
// A registered host: `oats server connect` reads the PATH of the host user's login shell with the
// same rules (bash, zsh or fish, `-l -i -c`, one nonce frame, bounded) over ssh (lib/servers.mjs);
// there the emitter is printf, since the host may have no node on ssh's own PATH.
//
// Imports nothing but node's own modules: the kernel stays dependency-free.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { accessSync, constants as fsConstants, realpathSync } from "node:fs";
import { userInfo } from "node:os";
import { basename, resolve } from "node:path";
import { signalGroup } from "./process-group.mjs";

/** The session variables the seed carries: what lets the user's setup reach their agent socket and
 *  display. Per name, the first source where the name is present (an empty value counts) is used. */
export const LOGIN_SESSION_ENV = ["SSH_AUTH_SOCK", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
/** The shells whose `-l -i -c` and single quotes this relies on. Any other is an acquisition failure. */
export const LOGIN_SHELLS = ["bash", "zsh", "fish"];
export const LOGIN_CAPTURE_TIMEOUT_MS = 5000;
export const LOGIN_CAPTURE_MAX_BYTES = 1024 * 1024;
/** Where the platform's own tools are run from. */
const TOOL_PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
/** The PATH a login shell starts from. On Linux it is the one login gives a user (login.defs ENV_PATH, /etc/environment),
 *  with /usr/local: a distribution may set it there alone, where no shell's start-up file repeats it, as Ubuntu does. */
const SEED_PATH = process.platform === "linux" ? "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" : TOOL_PATH;
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PLATFORM_READ_TIMEOUT_MS = 2000;
// The frame's delimiters, each `\n<marker><nonce>\n`; the emitter receives the nonce as its one
// argument (process.argv[1]).
const BEGIN = "OATS-LOGIN-ENVIRONMENT-BEGIN-", END = "OATS-LOGIN-ENVIRONMENT-END-";
// Loops until every byte is written: stdout is a blocking pipe in the emitter.
const EMITTER = `const f=require("fs"),n=process.argv[1],b=Buffer.from("\\n${BEGIN}"+n+"\\n"+JSON.stringify(process.env)+"\\n${END}"+n+"\\n");for(let o=0;o<b.length;)o+=f.writeSync(1,b,o)`;
const BASH_FUNCTION = /^BASH_FUNC_.+%%$/;
/** One single-quoted word for `shell`: POSIX's `'…'\\''…'` for bash and zsh; fish's own form, where a
 *  backslash and a quote inside single quotes are escaped with a backslash. */
export const quoteFor = (shell) => basename(shell) === "fish"
  ? (s) => `'${String(s).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`
  : (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const samePath = (a, b) => { try { return realpathSync(a) === realpathSync(b); } catch { return resolve(a) === resolve(b); } };

/**
 * Read the login environment. `creatorEnv`: the creating process's environment (its locale names,
 * and its session variables when it is not an instance). `instance`: whether the creator is an
 * instance; then `recorded` is the global environment of the server its home records, as the strict
 * reader read it (null when it could not be read). `shell` replaces the password database's shell, a
 * test seam honoured only for a creator outside the user's session (its HOME is not the password
 * database's), where it also makes the platform's tools the creator's (its PATH's). → `{ env, notes }` (env as the shell's environment ended up, unfiltered) or
 * `{ failure, notes }`: why, in words that hold no value. `notes`: what a person should know even on
 * success (a platform session that could not be read), also without values; a caller reports them
 * only with a successful capture, so a failure is one line.
 */
export function captureLoginEnvironment({ creatorEnv = process.env, instance = false, recorded = null, shell: seam, timeoutMs = LOGIN_CAPTURE_TIMEOUT_MS } = {}) {
  const notes = [];
  let user;
  try { user = userInfo(); } catch { return { failure: "your user has no password database entry", notes }; }
  // Only a creator in the user's session (its HOME is the user's home directory) has a login shell run
  // for it; a test seam is never honoured there.
  const ownSession = typeof creatorEnv.HOME === "string" && creatorEnv.HOME !== "" && samePath(creatorEnv.HOME, user.homedir);
  if (!ownSession && !seam) return { failure: "this process's HOME is not your home directory, so it does not run in your login session", notes };
  const shell = ownSession ? user.shell : seam;
  if (!shell) return { failure: "your user has no login shell in the password database", notes };
  if (!LOGIN_SHELLS.includes(basename(shell))) return { failure: `your login shell (${basename(shell)}) is not bash, zsh or fish`, notes };
  // Nothing is read for a shell that cannot run (the user session included).
  try { accessSync(shell, fsConstants.X_OK); } catch (e) { return { failure: `your login shell could not be started (${e.code || "error"})`, notes }; }
  const seed = { HOME: user.homedir, USER: user.username, LOGNAME: user.username, SHELL: user.shell ?? shell, PATH: SEED_PATH, TERM: "dumb" };
  for (const name of ["LANG", "LC_ALL", "LC_CTYPE"]) if (creatorEnv[name] !== undefined) seed[name] = creatorEnv[name];
  Object.assign(seed, sessionVariables({ creatorEnv, instance, recorded, notes, user, toolPath: ownSession ? TOOL_PATH : creatorEnv.PATH }));
  const sq = quoteFor(shell);
  const nonce = randomBytes(16).toString("hex");
  const r = spawnSync(shell, ["-l", "-i", "-c", `${sq(process.execPath)} -e ${sq(EMITTER)} ${nonce}`], {
    cwd: user.homedir, env: seed, stdio: ["ignore", "pipe", "ignore"],
    timeout: timeoutMs, killSignal: "SIGKILL", maxBuffer: LOGIN_CAPTURE_MAX_BYTES, detached: true, windowsHide: true,
  });
  // The deadline or the size limit ended it: whatever of its group is left (a descendant holding the
  // shell's stdout, a shell still in its rc) is killed. Only this group, only then: the shell itself
  // was reaped before spawnSync returned, so its bare pid is never signalled.
  if (r.error?.code === "ETIMEDOUT" || r.error?.code === "ENOBUFS" || r.signal) signalGroup(r, "SIGKILL");
  if (r.error?.code === "ETIMEDOUT") return { failure: `your login shell did not answer within ${Math.round(timeoutMs / 1000)} s`, notes };
  if (r.error?.code === "ENOBUFS") return { failure: "its answer was larger than 1 MiB", notes };
  if (r.error) return { failure: `your login shell could not be started (${r.error.code || "error"})`, notes };
  if (r.signal) return { failure: `your login shell was ended by ${r.signal}`, notes };
  if (r.status !== 0) return { failure: `your login shell exited with status ${r.status}`, notes };
  const printed = r.stdout;
  if (printed?.length > LOGIN_CAPTURE_MAX_BYTES) return { failure: "its answer was larger than 1 MiB", notes };
  const frame = readLoginFrame(printed, nonce);
  if (frame.none) return { failure: "your login shell gave no answer", notes };
  if (frame.ambiguous) return { failure: "its answer was not exactly one complete frame", notes };
  let env;
  try { env = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(frame.data)); } catch { return { failure: "its answer was not one complete JSON object", notes }; }
  if (!env || typeof env !== "object" || Array.isArray(env)) return { failure: "its answer was not one complete JSON object", notes };
  // Functions bash exports are code every bash in a pane would import: dropped, never carried.
  for (const name of Object.keys(env)) if (BASH_FUNCTION.test(name)) delete env[name];
  const names = Object.keys(env);
  if (names.some((name) => typeof env[name] !== "string")) return { failure: "its answer held a value that is not text", notes };
  if (names.some((name) => !NAME.test(name))) return { failure: "its answer held a name that is not a plain identifier", notes };
  for (const name of ["HOME", "PATH"]) if (!Object.hasOwn(env, name)) return { failure: `its answer had no ${name}`, notes };
  return { env: Object.assign(Object.create(null), env), notes };
}

/** What a login shell printed, read for the one frame of `nonce`: exactly one start and one end
 *  delimiter of this nonce, in that order. → `{ data }` (the bytes between them), `{ none: true }`
 *  (neither delimiter) or `{ ambiguous: true }` (anything else), never a part taken as the whole. */
export function readLoginFrame(printed, nonce) {
  const bytes = printed == null ? null : Buffer.from(printed);
  const begin = Buffer.from(`\n${BEGIN}${nonce}\n`), end = Buffer.from(`\n${END}${nonce}\n`);
  const from = bytes ? bytes.indexOf(begin) : -1, to = bytes ? bytes.indexOf(end) : -1;
  if (from < 0 && to < 0) return { none: true };
  if (from < 0 || to < from + begin.length || bytes.indexOf(begin, from + 1) >= 0 || bytes.indexOf(end, to + 1) >= 0) return { ambiguous: true };
  return { data: bytes.subarray(from + begin.length, to) };
}

/** The shell code that prints the shell's own PATH as one frame of `nonce` (readLoginFrame), for a
 *  shell without node: printf in bash, zsh and fish alike (fish joins a quoted "$PATH" with colons). */
export function loginPathEmitter(nonce) {
  return `printf '\\n%s\\n%s\\n%s\\n' ${BEGIN}${nonce} "$PATH" ${END}${nonce}`;
}

/** The seed's session variables, per name from the first source that has it: (a) the creator, only
 *  when it is not an instance; (b) for an instance, the recorded server's global environment; (c)
 *  the platform's user session, read as data. */
function sessionVariables({ creatorEnv, instance, recorded, notes, user, toolPath }) {
  const out = {}, missing = [];
  for (const name of LOGIN_SESSION_ENV) {
    if (!instance && creatorEnv[name] !== undefined) out[name] = creatorEnv[name];
    else if (instance && recorded && Object.hasOwn(recorded, name)) out[name] = recorded[name];
    else missing.push(name);
  }
  if (!missing.length) return out;
  const platform = platformSession(missing, user, toolPath);
  if (platform.failure) notes.push(`could not read the user session's environment (${platform.failure}); ${missing.join(", ")} came only from your login shell`);
  for (const name of missing) if (Object.hasOwn(platform.env, name)) out[name] = platform.env[name];
  return out;
}

/** The user session's variables of `names`: `systemctl --user show-environment` on Linux,
 *  `launchctl getenv NAME` on macOS, each bounded, never through a shell. The tool is looked up on
 *  `toolPath` (TOOL_PATH; under the test seam, the creator's) and runs with an environment of
 *  the OS user's own (HOME, USER, LOGNAME and, on Linux, the user's runtime directory, where
 *  systemctl finds the user bus), never the creator's. A failed or unavailable read, a timeout or a
 *  missing tool leave every name absent. → `{ env, failure? }` */
function platformSession(names, user, toolPath = TOOL_PATH) {
  const toolEnv = { HOME: user.homedir, USER: user.username, LOGNAME: user.username, PATH: toolPath ?? TOOL_PATH, ...(process.platform === "linux" && user.uid >= 0 ? { XDG_RUNTIME_DIR: `/run/user/${user.uid}` } : {}) };
  const run = (file, args) => spawnSync(file, args, { env: toolEnv, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: PLATFORM_READ_TIMEOUT_MS, killSignal: "SIGKILL", maxBuffer: LOGIN_CAPTURE_MAX_BYTES, windowsHide: true });
  const why = (r, tool) => r.error ? (r.error.code === "ENOENT" ? `${tool} was not found` : r.error.code === "ETIMEDOUT" ? `${tool} timed out` : `${tool} failed (${r.error.code})`) : r.status !== 0 ? `${tool} exited with status ${r.status ?? r.signal}` : null;
  if (process.platform === "linux") {
    const r = run("systemctl", ["--user", "show-environment"]);
    const failure = why(r, "systemctl --user show-environment");
    return failure ? { env: {}, failure } : { env: parseSystemdEnvironment(r.stdout, names) };
  }
  if (process.platform === "darwin") {
    const env = {};
    for (const name of names) {
      const r = run("launchctl", ["getenv", name]);
      const failure = why(r, "launchctl getenv");
      if (failure) return { env, failure };
      const value = r.stdout.replace(/\n$/, "");
      if (value !== "") env[name] = value; // empty output: absent
    }
    return { env };
  }
  return { env: {} };
}

/**
 * `systemctl --user show-environment` read as data: lines `NAME=value`. A value systemd printed in
 * its `$'…'` C-escaped form (\a \b \e \f \n \r \t \v \\ \' \" \ooo \xHH) is decoded, as bytes, then as
 * UTF-8; one that cannot be decoded leaves its name absent. Only the names asked for are kept.
 */
export function parseSystemdEnvironment(text, names = LOGIN_SESSION_ENV) {
  const env = {};
  for (const line of String(text).split("\n")) {
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const name = line.slice(0, eq), raw = line.slice(eq + 1);
    if (!names.includes(name)) continue;
    if (!raw.startsWith("$'")) { env[name] = raw; continue; }
    const value = decodeCEscaped(raw);
    if (value !== null) env[name] = value;
  }
  return env;
}
const SIMPLE_ESCAPES = { a: 7, b: 8, e: 27, f: 12, n: 10, r: 13, t: 9, v: 11, "\\": 92, "'": 39, "\"": 34 };
function decodeCEscaped(raw) {
  if (!raw.endsWith("'") || raw.length < 3) return null;
  const body = raw.slice(2, -1);
  const bytes = [];
  for (let i = 0; i < body.length; i++) {
    const c = String.fromCodePoint(body.codePointAt(i));
    if (c === "'") return null; // an unescaped quote cannot be inside
    if (c !== "\\") { bytes.push(...Buffer.from(c, "utf8")); i += c.length - 1; continue; }
    const next = body[i + 1];
    if (next !== undefined && Object.hasOwn(SIMPLE_ESCAPES, next)) { bytes.push(SIMPLE_ESCAPES[next]); i += 1; continue; }
    const oct = /^[0-7]{3}/.exec(body.slice(i + 1, i + 4));
    if (oct && parseInt(oct[0], 8) < 256) { bytes.push(parseInt(oct[0], 8)); i += 3; continue; }
    const hex = /^x([0-9A-Fa-f]{2})/.exec(body.slice(i + 1, i + 4));
    if (hex) { bytes.push(parseInt(hex[1], 16)); i += 3; continue; }
    return null;
  }
  try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bytes)); } catch { return null; }
}
