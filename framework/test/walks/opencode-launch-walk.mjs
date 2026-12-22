#!/usr/bin/env node
// A walk, not a test: it starts the real opencode through the real launch path (`aweb spawn`) and
// records what the launcher saw. Run by hand or by the gate on a disposable user; no test runs it.
//
//   node opencode-launch-walk.mjs --root <empty dir> --out <dir> --label <word> [--count 15]
//        [--model anthropic/claude-haiku-4-5] [--start-limit 120] [--checkout <framework dir>] [--] <the aweb command and its leading words>
//
// e.g. `... -- aweb` for the installed pair. From a checkout, which has no released pair to fetch:
// `... --checkout framework -- node framework/aweb-framework` (it then serves that checkout's own
// oats-package from a repository under --root, as test/organisation.test.mjs does).
//
// It makes, under --root only: a bare repository holding one soul that takes no messaging, an
// organisation directory whose aweb-org.yaml offers it, a key file holding a made-up value, and
// this machine's launch configurations naming that file (OATS_HOME_DIR is set to a directory under
// --root for the commands it runs). No person, no sign-in, no server and no provider key are
// needed: a soul without messaging has no identity, and the made-up key fails at the provider.
// `opencode`, `git` and `tmux` are taken from PATH. Each start is retired before the next.
//
// It writes to --out: record.txt (one line per start, then the count), and for the first start
// first-frame.ansi (the pane, `capture-pane -p -e`), placeholder-row.txt (the row of opencode's
// "Ask anything" words with its escape sequences spelled out) and terminal.txt (TERM and COLORTERM
// of the pane's process, tmux's default-terminal, and whether this process has a terminal).
// Exit 0 when every start typed its task and was retired leaving nothing, 1 otherwise, 2 when the
// walk itself could not run. Its commands are given the caller's PATH, terminal and locale only,
// a HOME and a tmux
// socket directory under --root: nothing else of the caller reaches opencode, git or tmux, and the
// caller's own tmux server is never used. Keep --root short (a socket path has a length limit).
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, appendFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const argv = process.argv.slice(2), split = argv.indexOf("--");
const flags = split < 0 ? argv : argv.slice(0, split), aweb = split < 0 ? ["aweb"] : argv.slice(split + 1);
const flag = (name, fallback) => { const i = flags.indexOf(`--${name}`); return i >= 0 ? flags[i + 1] : fallback; };
const rootArg = flag("root"), outArg = flag("out"), label = flag("label", "walk");
const count = Number(flag("count", "15")), model = flag("model", "anthropic/claude-haiku-4-5");
const stop = (why) => { console.error(`opencode-launch-walk: ${why}`); process.exit(2); };
if (!rootArg || !outArg || !aweb.length || !Number.isInteger(count) || count < 1) stop("usage: --root <empty dir> --out <dir> --label <word> [--count N] [--model <provider>/<model>] [--] <aweb command>");
if (!/^[a-z0-9]+$/.test(label)) stop("--label is lower-case letters and digits");
if (existsSync(rootArg) && readdirSync(rootArg).length) stop(`--root ${rootArg} is not empty`);
mkdirSync(rootArg, { recursive: true }); mkdirSync(outArg, { recursive: true });
const root = realpathSync(rootArg), out = realpathSync(outArg);
const record = join(out, "record.txt");
const say = (line) => { console.log(line); appendFileSync(record, `${line}\n`); };
const tool = (name, ...args) => { try { return execFileSync(name, args, { encoding: "utf8", env, timeout: 30_000 }).trim(); } catch (e) { stop(`${name} ${args.join(" ")} did not run: ${e.message}`); } };
const git = (cwd, ...args) => execFileSync("git", ["-c", "user.name=walk", "-c", "user.email=walk@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd, encoding: "utf8", env, timeout: 60_000 });

// The fixture.
const bare = join(root, "souls.git"), seed = join(root, "souls"), org = join(root, "org"), oatsHome = join(root, "oats-home"), key = join(root, "opencode-key");
for (const dir of [bare, join(seed, "souls", "helper"), org, join(oatsHome, "config")]) mkdirSync(dir, { recursive: true });
// What the launch and every tool here is given: the caller's PATH, terminal and locale names and
// nothing else of the caller's, with a HOME of the fixture's own, so that no configuration,
// credential or variable of whoever runs the walk reaches opencode, git or tmux.
const userHome = join(root, "home");
mkdirSync(userHome);
const KEPT = /^(PATH|TERM|COLORTERM|LANG|LC_[A-Z]+|TZ|USER|LOGNAME|SHELL|TMPDIR|XDG_RUNTIME_DIR)$/;
const env = { ...Object.fromEntries(Object.entries(process.env).filter(([name]) => KEPT.test(name))),
  HOME: userHome, OATS_HOME_DIR: oatsHome, TMUX_TMPDIR: join(root, "t"), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
// The launch's tmux server is the walk's own (its socket under --root), never the caller's.
mkdirSync(env.TMUX_TMPDIR);
if (env.TMUX_TMPDIR.length > 60) stop(`--root ${root} is too long a path for a tmux socket under it: give a shorter one`);
writeFileSync(join(seed, "souls", "helper", "soul.yaml"), "schemaVersion: 2\nname: helper\ndescription: A helper for a launch walk.\nwork: directory\nmessaging: none\n");
writeFileSync(join(seed, "souls", "helper", "AGENTS.md"), "# helper\n\nAnswer in one word.\n");
git(bare, "init", "-q", "--bare");
git(seed, "init", "-q", "-b", "main"); git(seed, "add", "-A"); git(seed, "commit", "-qm", "souls"); git(seed, "push", "-q", bare, "HEAD:main");
git(bare, "symbolic-ref", "HEAD", "refs/heads/main");
writeFileSync(join(org, "aweb-org.yaml"), `organization: walk.example\nrepositories: [${pathToFileURL(bare).href}]\nteams:\n  product: { souls: [helper] }\n`);
writeFileSync(key, "made-up-not-a-key\n", { mode: 0o600 });
const provider = model.slice(0, model.indexOf("/")), variable = `OPENCODE_${provider.toUpperCase().replace(/[^A-Z0-9]/g, "_")}_API_KEY`;
writeFileSync(join(oatsHome, "config", "launch-configs.yaml"), JSON.stringify({ "launch-configs": { walk: { harness: "opencode", model, env: { [variable]: { fromFile: key } }, default: true } } }));
const checkout = flag("checkout");
if (checkout) {
  const pairBare = join(root, "pair.git"), pairSeed = join(root, "pair"), catalog = join(root, "catalog.json");
  mkdirSync(pairBare); mkdirSync(join(pairSeed, "framework"), { recursive: true });
  git(pairBare, "init", "-q", "--bare"); git(pairSeed, "init", "-q", "-b", "main");
  cpSync(join(checkout, "oats-package"), join(pairSeed, "framework", "oats-package"), { recursive: true, verbatimSymlinks: true });
  git(pairSeed, "add", "-A"); git(pairSeed, "commit", "-qm", "pair"); git(pairSeed, "push", "-q", pairBare, "HEAD:main");
  const commit = git(pairSeed, "rev-parse", "HEAD").trim();
  writeFileSync(catalog, JSON.stringify({ packages: { "oats.framework": { url: pathToFileURL(pairBare).href, ref: "framework/v1.32.0", path: "framework/oats-package", pair: { version: `1.32.0+${commit.slice(0, 12)}`, commit } } } }));
  env.OATS_PACKAGE_CATALOG = catalog;
}

say(`walk ${label}: ${count} starts of ${tool("opencode", "--version")} on ${model} through \`${aweb.join(" ")} spawn\`; ${tool("tmux", "-V")}; node ${process.version}; ${process.platform} ${process.arch}`);
say(`this process: stdin ${process.stdin.isTTY ? "a terminal" : "not a terminal"}, stdout ${process.stdout.isTTY ? "a terminal" : "not a terminal"}; TERM=${process.env.TERM ?? "(unset)"} COLORTERM=${process.env.COLORTERM ?? "(unset)"}`);

function run(...args) {
  const r = spawnSync(aweb[0], [...aweb.slice(1), ...args, "--json"], { cwd: org, env, encoding: "utf8", timeout: 120_000 });
  if (r.error) return { ok: false, error: { code: "E_WALK", message: r.error.message } };
  const last = r.stdout.trim().split("\n").at(-1) ?? "";
  try { return JSON.parse(r.stdout); } catch {}
  try { return JSON.parse(last); } catch { return { ok: false, error: { code: "E_WALK", message: `no JSON answer (exit ${r.status}): ${(r.stderr || r.stdout).trim().slice(-600)}` } }; }
}
const START_LIMIT_MS = Number(flag("start-limit", "120")) * 1000;
/** One spawn, with `watch` called every 40 ms while it runs. */
function start(name, watch) {
  if (!watch) return Promise.resolve(run("spawn", "helper", "--team", "product", "--harness", "opencode", "--name", name));
  return new Promise((resolve) => {
    const child = spawn(aweb[0], [...aweb.slice(1), "spawn", "helper", "--team", "product", "--harness", "opencode", "--name", name, "--json"], { cwd: org, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; }); child.stderr.on("data", (d) => { stderr += d; });
    const timer = setInterval(watch, 40);
    let settled = false;
    const done = (answer) => { if (settled) return; settled = true; clearInterval(timer); clearTimeout(limit); resolve(answer); };
    // At the limit the child is stopped and its pipes are let go: a descendant holding them open
    // must not delay the answer, and the caller retires whatever the start left.
    const limit = setTimeout(() => {
      child.kill("SIGKILL"); child.stdout.destroy(); child.stderr.destroy();
      done({ ok: false, error: { code: "E_WALK_TIMEOUT", message: `the start did not return within ${START_LIMIT_MS / 1000} s and was stopped` } });
    }, START_LIMIT_MS);
    child.on("error", (e) => done({ ok: false, error: { code: "E_WALK", message: e.message } }));
    child.on("close", (status) => { try { done(JSON.parse(stdout.trim().split("\n").at(-1) ?? "")); } catch { done({ ok: false, error: { code: "E_WALK", message: `no JSON answer (exit ${status}): ${(stderr || stdout).trim().slice(-600)}` } }); } });
  });
}
/** Whether tmux says the server on `pane`'s socket is gone: "gone", "there", or the words of a call
 *  that answered neither, which proves nothing. */
function serverState(pane, ...args) {
  const r = spawnSync("tmux", ["-u", "-S", pane.socket, ...args], { encoding: "utf8", env, timeout: 10_000 });
  if (r.status === 0) return { state: "there", out: r.stdout };
  const said = (r.error?.message ?? r.stderr ?? "").trim();
  if (!r.error && /no server running|error connecting to .*\((No such file or directory|Connection refused)\)/.test(said)) return { state: "gone" };
  if (!r.error && /can't find session/.test(said)) return { state: "there", out: "" };
  return { state: "unknown", said: said || `exit ${r.status}` };
}
const paneOf = (home) => { try { return JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).tmux ?? null; } catch { return null; } };
const tmux = (pane, ...args) => execFileSync("tmux", ["-u", "-S", pane.socket, ...args], { encoding: "utf8", env, timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] });
const spelled = (text) => JSON.stringify(text).slice(1, -1);
function terminalOf(pane, at) {
  const lines = [];
  try { lines.push(`tmux default-terminal: ${tmux(pane, "show-options", "-gv", "default-terminal").trim()}`); } catch (e) { lines.push(`tmux default-terminal: not read (${e.message.split("\n")[0]})`); }
  let pid = "";
  try { pid = tmux(pane, "display-message", "-p", "-t", at, "#{pane_pid}").trim(); } catch {}
  const environ = `/proc/${pid}/environ`;
  if (pid && existsSync(environ)) {
    // Two names only: the pane's environment also holds the launch's key variable.
    const seen = Object.fromEntries(readFileSync(environ, "utf8").split("\0").map((e) => [e.slice(0, e.indexOf("=")), e.slice(e.indexOf("=") + 1)]).filter(([name]) => name === "TERM" || name === "COLORTERM"));
    lines.push(`pane process ${pid}: TERM=${seen.TERM ?? "(unset)"} COLORTERM=${seen.COLORTERM ?? "(unset)"}`);
  } else lines.push(`pane process ${pid || "(unknown)"}: its environment cannot be read on this system`);
  return lines.join("\n") + "\n";
}

let typed = 0, unclean = 0, server = null;
for (let n = 1; n <= count; n++) {
  let pane = null;
  try {
    const name = `walk-${label}-${n}`, began = Date.now();
    const home = join(org, "agents", "helper", "instances", name);
    // The first start is watched while it runs: once the task is typed the placeholder is gone.
    let placeholder = "";
    const answer = await start(name, n === 1 ? () => {
      const pane = paneOf(home);
      if (!pane) return;
      try { const frame = tmux(pane, "capture-pane", "-p", "-e", "-t", `=${pane.session}:=${pane.window}`); if (frame.includes("Ask anything")) placeholder = frame; } catch {}
    } : null);
    pane = paneOf(home); const at = pane ? `=${pane.session}:=${pane.window}` : "";
    if (n === 1) {
      try {
        const frame = placeholder || (pane ? tmux(pane, "capture-pane", "-p", "-e", "-t", at) : "");
        writeFileSync(join(out, "first-frame.ansi"), frame);
        const rows = frame.split("\n").filter((row) => row.includes("Ask anything"));
        writeFileSync(join(out, "placeholder-row.txt"), rows.length ? rows.map(spelled).join("\n") + "\n" : "no frame with opencode's \"Ask anything\" words was caught while the start ran (first-frame.ansi is the pane after it)\n");
        if (pane) writeFileSync(join(out, "terminal.txt"), terminalOf(pane, at));
      } catch (e) { say(`${n}: the first pane could not be captured: ${e.message.split("\n")[0]}`); }
    }
    if (answer.ok) {
      typed++;
      // The launch returns once the task is typed. Wait, with a limit, for the provider's answer to the made-up key.
      let reply = "none within 20 s";
      for (const until = Date.now() + 20_000; pane && Date.now() < until;) {
        const error = tmux(pane, "capture-pane", "-p", "-t", at).split("\n").map((row) => /invalid[^┃]*|Error:[^┃]*|unavailable[^┃]*/i.exec(row)?.[0].trim()).find(Boolean);
        if (error) { reply = error; break; }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
      }
      say(`${n}: task typed after ${Date.now() - began} ms; the provider's answer: ${reply}`);
    } else say(`${n}: REFUSED ${answer.error?.code ?? "?"}: ${answer.error?.message ?? JSON.stringify(answer)}`);
  } catch (e) {
    say(`${n}: the walk failed on this start: ${e.message.split("\n")[0]}`);
  } finally {
    // Every attempted start is retired, and its ending is checked: a home or a pane left behind fails the walk.
    const name = `walk-${label}-${n}`, home = join(org, "agents", "helper", "instances", name);
    pane ??= paneOf(home);
    server = pane ?? server;
    const retired = run("retire", name, "--force");
    let left = existsSync(home) ? `its home is still there (${home})` : "";
    // A server that tmux says is gone, or a session it lists without the window, says the pane ended.
    // A call that answered neither proves nothing, and counts as left behind.
    if (!left && pane) {
      const seen = serverState(pane, "list-windows", "-t", `=${pane.session}`, "-F", "#{window_name}");
      if (seen.state === "unknown") left = `its tmux window could not be looked for (${seen.said})`;
      else if (seen.state === "there" && seen.out.split("\n").includes(pane.window)) left = `its tmux window is still there (${pane.window} in ${pane.session} on ${pane.socket})`;
    }
    if (left) { unclean++; say(`${n}: NOT CLEANED UP: ${left}; retire answered ${retired.error ? `${retired.error.code}: ${retired.error.message}` : "without an error"}`); }
  }
}
// The launch's tmux server is the walk's own: it ends with the walk.
if (server) {
  if (serverState(server, "kill-server").state === "unknown") say("the walk's tmux server did not take kill-server");
  const after = serverState(server, "list-sessions");
  if (after.state !== "gone") { unclean++; say(`NOT CLEANED UP: the walk's tmux server on ${server.socket} ${after.state === "there" ? "is still running" : `could not be shown to have ended (${after.said})`}`); }
}
say(`${typed} of ${count} starts typed the task (${label}); ${unclean ? `${unclean} thing(s) left behind or not shown gone` : "every start was retired and left nothing"}`);
process.exit(typed === count && !unclean ? 0 : 1);
