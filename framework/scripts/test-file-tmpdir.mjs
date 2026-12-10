// Preloaded into the process of each test file by the root run (scripts/run-tests.mjs gives it to
// node --test as --import). It gives the file a temporary directory of its own, inside the run's
// directory, before any code of the file runs.
//
// A test file leaves nothing behind (awebai/oats#1025): where a directory is made, its removal is
// registered. The root run reads each file's directory when the run has ended and fails when one
// is not empty. So everything a file makes in a temporary directory has to land in its own:
//   - TMPDIR: os.tmpdir() in the file's process and in every process it starts with its environment;
//   - TMUX_TMPDIR: tmux's default place. A tmux client that runs with no TMUX_TMPDIR of a fixture
//     then makes its socket directory here, where the run sees it, instead of reaching the host's
//     default server.
//
// No test reaches a tmux server it did not start: an agent's session lives on one. TMUX and TMUX_PANE
// are not inherited, and <n>.bin, first on PATH, holds the only tmux a test runs: it always gives
// tmux the socket's path (-S), and refuses a socket outside the file's directory, one in a directory
// that is gone (tmux itself would go to /tmp for it) and the server of a session it runs in.
//
// Beside the directory, <n>.file names the test file. The run reads it to name the file, and the
// fixture helpers that go to /tmp when the temporary directory's path is long know the directory by
// it and by its shape, and use it all the same (test/helpers/host-fixture.mjs fixtureParent).
//
// Only a test file's process takes a directory: node --test names it by NODE_TEST_CONTEXT. A process
// a file starts is not preloaded and inherits the file's directory; one that is preloaded all the
// same (it was given this process's execArgv) keeps the directory it inherited.
//
// Every test file imports this module first, too (test/every-test-is-guarded.test.mjs), so a file run
// alone, with node --test FILE, has the same: it makes a run's directory of its own and removes it
// when it exits.
//
// The per-user OATS store is the file's own too (awebai/oats#1390): OATS_HOME_DIR names <n>.oats-home
// beside its directory, so a test that runs the CLI with the environment it was given never writes
// the person's ~/.oats (this computer's deployments list, which any kernel command run in a
// deployment adds to, among the rest). Its deployments list is made with the ~/Agents import marked
// done, so no such test reads the person's ~/Agents either. A test that names its own OATS_HOME_DIR
// with the real HOME seeds the marker itself (test/helpers/host-fixture.mjs deploymentsImported).
// So every file's environment holds an OATS_HOME_DIR, as it holds a TMPDIR: a test that compares an
// environment it passed on (or the OATS_ variables of one) compares it with the environment it gave,
// never with {} (packages/tui/test/read.test.mjs, the preflight's exec).
//
// HOME is the file's own as well: <n>.home beside its directory, so nothing the file runs reads or
// writes the person's home.
//
// OATS_TEST_RUN_DIR, which names the run's directory, is how the run reaches this preload, and no test
// sees it: a test file's process takes it out of its environment before any code of the file runs, so
// no process the file starts inherits it either (a test that compares a whole environment, or the
// OATS_ variables of one, sees the environment it was given). node --test's own process keeps it:
// that process starts the files.
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, isAbsolute, join, sep } from "node:path";

const quote = (s) => `'${s.replace(/'/g, `'\\''`)}'`;

/** The tmux of the test file whose directory is `dir`, in `bin`. */
function guardTmux(bin, dir) {
  const real = (process.env.PATH ?? "").split(delimiter).filter(isAbsolute).map((d) => join(d, "tmux"))
    .find((file) => { try { accessSync(file, constants.X_OK); return true; } catch { return false; } });
  if (!real) return;
  mkdirSync(bin, { mode: 0o700 });
  writeFileSync(join(bin, "tmux"), `#!/bin/sh
real=${quote(real)} own=${quote(realpathSync(dir))} given=${quote(dir)}
[ "$*" = -V ] && exec "$real" -V
refuse() { printf 'test tmux refused: %s\\n' "$1" >&2; exit 1; }
socket= label= expect=
for arg do
  case "$expect" in
    S) socket=$arg; expect=; continue ;;
    L) label=$arg; expect=; continue ;;
    skip) expect=; continue ;;
  esac
  case "$arg" in
    -S) expect=S ;;
    -S*) socket=\${arg#-S} ;;
    -L) expect=L ;;
    -L*) label=\${arg#-L} ;;
    -f|-c|-T) expect=skip ;;
    -*[SL]*) refuse "$arg" ;;
    -*) ;;
    *) break ;;
  esac
done
if [ -z "$socket" ]; then
  if [ -z "$label" ]; then
    [ -z "$TMUX" ] || refuse "it would use the server of the session it runs in, $TMUX"
    label=default
  fi
  [ -d "$TMUX_TMPDIR" ] || refuse "TMUX_TMPDIR is no directory: '$TMUX_TMPDIR'"
  socket=$TMUX_TMPDIR/tmux-${process.getuid()}/$label
fi
case "$socket" in */../*|*/..) refuse "$socket" ;; esac
# Where the socket is, or is said to be when its directory is not there: tmux fails for that one.
parent=$(cd "\${socket%/*}" 2>/dev/null && pwd -P) || parent=\${socket%/*}
case "$parent/" in "$own"/*|"$given"/*) ;; *) refuse "$socket is not in this test file's directory, $own" ;; esac
[ -z "$label" ] || [ -d "\${socket%/*}" ] || /bin/mkdir -m 700 "\${socket%/*}" || exit 1
exec "$real" -S "$socket" "$@"
`, { mode: 0o755 });
  process.env.PATH = [bin, process.env.PATH].join(delimiter);
}

/** Whether this process has a test file's directory already: `<run>/ot-XXXXXX/<n>`, with `<n>.file`. */
const inherited = () => /[/\\]ot-[^/\\]+[/\\]\d+$/.test(process.env.TMPDIR ?? "") && existsSync(`${process.env.TMPDIR}.file`);

// test/helpers/host-fixture.mjs refuses a test file that has not imported this.
globalThis[Symbol.for("oats.test-file-guarded")] = true;

let run = process.env.OATS_TEST_RUN_DIR;
let take = run && process.env.NODE_TEST_CONTEXT && !`${process.env.TMPDIR}${sep}`.startsWith(`${run}${sep}`);
if (process.env.NODE_TEST_CONTEXT) delete process.env.OATS_TEST_RUN_DIR;
if (!run && !inherited()) {
  const own = run = mkdtempSync(join(tmpdir().length > 20 ? "/tmp" : tmpdir(), "ot-"));
  process.on("exit", () => rmSync(own, { recursive: true, force: true }));
  take = true;
}
if (take) {
  delete process.env.TMUX;
  delete process.env.TMUX_PANE;
  for (let n = 0; ; n++) {
    const dir = join(run, String(n)); // short: a socket path under it has about 104 bytes in all
    try { mkdirSync(dir, { mode: 0o700 }); } catch (e) { if (e.code === "EEXIST") continue; throw e; }
    writeFileSync(join(run, `${n}.file`), process.argv[1] ?? "");
    const oatsHome = join(run, `${n}.oats-home`);
    mkdirSync(join(oatsHome, "config"), { recursive: true, mode: 0o700 });
    writeFileSync(join(oatsHome, "config", "deployments.json"), JSON.stringify({ schemaVersion: 1, deployments: [], imports: { "agents-dir": new Date().toISOString() } }) + "\n", { mode: 0o600 });
    const home = join(run, `${n}.home`);
    mkdirSync(home, { mode: 0o700 });
    guardTmux(join(run, `${n}.bin`), dir);
    Object.assign(process.env, { HOME: home, TMPDIR: dir, TMUX_TMPDIR: dir, OATS_HOME_DIR: oatsHome });
    break;
  }
}
