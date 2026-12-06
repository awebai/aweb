//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// recordingFramework is a bound framework whose launcher hands each command
// to an OATS stand-in that records its arguments, one per line, and its
// stdin, writes a line to each stream and exits 7.
func recordingFramework(t *testing.T) (frameworkbundle.Framework, string) {
	t.Helper()
	record := filepath.Join(t.TempDir(), "record")
	oats := filepath.Join(t.TempDir(), "oats")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + record + "'\n" +
		"cat > '" + record + ".stdin'\n" +
		"echo framework-out\n" +
		"echo framework-err >&2\n" +
		"exit 7\n"
	if err := os.WriteFile(oats, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return frameworktest.Write(t, oats), record
}

// useFramework makes the foreground framework commands run framework.
func useFramework(t *testing.T, framework frameworkbundle.Framework) {
	t.Helper()
	previous := foregroundFramework
	foregroundFramework = func() (frameworkbundle.Framework, error) { return framework, nil }
	t.Cleanup(func() { foregroundFramework = previous })
}

func recordedArgs(t *testing.T, record string) []string {
	t.Helper()
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("the framework did not run: %v", err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// The spec's spelling (product spec §9) reaches the framework's spawn with
// every argument as given: --team names the framework's team, never the
// root's AWID team id, and --json is the framework's own.
func TestSpawnHandsEveryArgumentToTheFramework(t *testing.T) {
	framework, record := recordingFramework(t)
	useFramework(t, framework)
	var out, errOut bytes.Buffer

	code := runCLI([]string{"spawn", "oats-kernel-expert", "--team", "product", "--json", "look into issue 42"}, &out, &errOut)

	want := []string{"spawn", "oats-kernel-expert", "--team", "product", "--json", "look into issue 42"}
	if got := recordedArgs(t, record); !reflect.DeepEqual(got, want) {
		t.Fatalf("framework argv = %q, want %q", got, want)
	}
	if code != 7 {
		t.Fatalf("exit = %d, want the framework's 7", code)
	}
	if out.String() != "framework-out\n" {
		t.Fatalf("stdout = %q, want the framework's own", out.String())
	}
	if errOut.String() != "framework-err\n" {
		t.Fatalf("stderr = %q, want the framework's own", errOut.String())
	}
}

func TestSpawnExitsZeroWhenTheFrameworkDoes(t *testing.T) {
	oats := filepath.Join(t.TempDir(), "oats")
	if err := os.WriteFile(oats, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	useFramework(t, frameworktest.Write(t, oats))
	var out, errOut bytes.Buffer

	if code := runCLI([]string{"spawn", "oats-kernel-expert"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0; stderr %q", code, errOut.String())
	}
}

// A bundle that no longer matches the executable's binding is refused before
// the launcher runs.
func TestSpawnRefusesAnUnprovenFrameworkBeforeItRuns(t *testing.T) {
	framework, record := recordingFramework(t)
	if err := os.WriteFile(framework.Launcher, append(mustRead(t, framework.Launcher), []byte("\n// changed\n")...), 0o755); err != nil {
		t.Fatal(err)
	}
	useFramework(t, framework)
	var out, errOut bytes.Buffer

	code := runCLI([]string{"--json", "spawn", "oats-kernel-expert"}, &out, &errOut)

	if code != 2 {
		t.Fatalf("exit = %d, want a refusal's 2", code)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("the framework ran: %v", err)
	}
	if !strings.Contains(out.String(), `"framework_refused"`) {
		t.Fatalf("stdout = %q, want the refusal framework_refused", out.String())
	}
}

// The root's --team keeps its meaning for aweb's own commands: an AWID team
// id the root reads. Spawn hands its flags on unread
// (TestSpawnHandsEveryArgumentToTheFramework).
func TestTheRootTeamFlagKeepsItsMeaningBesideSpawn(t *testing.T) {
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)

	mail, rest, err := root.Find([]string{"mail", "inbox", "--team", "aweb:example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := mail.ParseFlags(rest); err != nil {
		t.Fatal(err)
	}
	if team, _ := mail.Flags().GetString("team"); team != "aweb:example.test" {
		t.Fatalf("mail inbox --team = %q, want the root's AWID team id", team)
	}
}

// aweb's --json before spawn asks for a machine answer from the whole
// command: it shapes aweb's own refusal and is handed on as the framework's
// --json, where the framework's spawn takes it: after the soul, which it
// reads first. Before a first argument that is a flag, the framework refuses
// whatever follows, so --json goes right after the verb to make that
// refusal JSON too.
func TestAwebJSONBeforeSpawnIsTheFrameworksToo(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--json", "spawn", "oats-kernel-expert", "--team", "product", "--task"}, []string{"spawn", "oats-kernel-expert", "--json", "--team", "product", "--task"}},
		{[]string{"--json=true", "spawn", "oats-kernel-expert"}, []string{"spawn", "oats-kernel-expert", "--json"}},
		{[]string{"--json", "spawn", "--preview", "oats-kernel-expert"}, []string{"spawn", "--json", "--preview", "oats-kernel-expert"}},
		{[]string{"--json", "spawn"}, []string{"spawn", "--json"}},
		{[]string{"--json=false", "spawn", "oats-kernel-expert"}, []string{"spawn", "oats-kernel-expert"}},
	} {
		framework, record := recordingFramework(t)
		useFramework(t, framework)
		var out, errOut bytes.Buffer

		runCLI(tc.args, &out, &errOut)

		if got := recordedArgs(t, record); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%q: framework argv = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// The argv aweb hands on is one this repository's framework kernel accepts:
// `aweb --json spawn <soul>` run through the bound launcher, outside any
// deployment, is the kernel's own JSON refusal that it has no deployment,
// not a usage refusal and not text.
func TestAwebJSONBeforeSpawnReachesTheKernelsSpawn(t *testing.T) {
	kernel, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", "framework", "bin", "oats.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	aweb, _ := releaseLayout(t, t.Context(), kernel)
	s := installedSpawn{dir: frameworktest.Dir(t)}
	found, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("the host has no node: %v", err)
	}
	if s.hostNode, err = filepath.EvalSymlinks(found); err != nil {
		t.Fatal(err)
	}
	node, _ := s.node(t, "bin", "", 0o755)

	run := exec.CommandContext(t.Context(), aweb, "--json", "spawn", "probe", "--preview")
	run.Env = []string{"PATH=" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + t.TempDir()}
	run.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	run.Stdout, run.Stderr = &stdout, &stderr
	err = run.Run()

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("run = %v, want the kernel's refusal, exit 1; stdout %q stderr %q", err, stdout.String(), stderr.String())
	}
	var answer struct {
		OK    bool `json:"ok"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
		t.Fatalf("stdout is not the kernel's JSON answer: %v; stdout %q stderr %q", err, stdout.String(), stderr.String())
	}
	if answer.OK || answer.Error.Code != "E_LOCAL_MISSING" {
		t.Fatalf("answer = %+v, want the kernel's E_LOCAL_MISSING; stdout %q", answer, stdout.String())
	}
}

// A root --team or --identity-home before spawn would name an AWID team or an
// identity the framework never reads, so spawn refuses it before anything
// runs rather than drop it.
func TestSpawnRefusesAwebTeamOrIdentityHomeBeforeIt(t *testing.T) {
	for _, before := range [][]string{
		{"--team", "aweb:example.test"},
		{"--identity-home", "/somewhere"},
	} {
		framework, record := recordingFramework(t)
		useFramework(t, framework)
		var out, errOut bytes.Buffer

		code := runCLI(append(append([]string{"--json"}, before...), "spawn", "oats-kernel-expert"), &out, &errOut)

		if code != 2 {
			t.Fatalf("%v: exit = %d, want a refusal's 2", before, code)
		}
		if _, err := os.Stat(record); !os.IsNotExist(err) {
			t.Fatalf("%v: the framework ran: %v", before, err)
		}
		if !strings.Contains(out.String(), before[0]) {
			t.Fatalf("%v: stdout = %q, want the refusal to name %s", before, out.String(), before[0])
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// installedSpawn is a bound release whose framework records what it is asked
// to run, and a protected directory to put interpreters and PATH entries in.
type installedSpawn struct {
	aweb, record, dir, hostNode string
}

func newInstalledSpawn(t *testing.T) installedSpawn {
	t.Helper()
	record := filepath.Join(t.TempDir(), "record")
	oats := filepath.Join(t.TempDir(), "oats")
	writeFileMode(t, oats, "#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+record+"'\n/bin/cat > '"+record+".stdin'\n", 0o755)
	aweb, _ := releaseLayout(t, t.Context(), oats)
	found, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("the host has no node: %v", err)
	}
	hostNode, err := filepath.EvalSymlinks(found)
	if err != nil {
		t.Fatal(err)
	}
	return installedSpawn{aweb: aweb, record: record, dir: frameworktest.Dir(t), hostNode: hostNode}
}

// node writes dir/name/node, an interpreter that appends the path it was run
// by to calls and answers --version with version, or runs the host's node
// when version is empty.
func (s installedSpawn) node(t *testing.T, name, version string, mode os.FileMode) (path, calls string) {
	t.Helper()
	bin := filepath.Join(s.dir, name)
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	path, calls = filepath.Join(bin, "node"), filepath.Join(bin, "calls")
	script := "#!/bin/sh\necho \"$0\" >> '" + calls + "'\n"
	if version != "" {
		script += "if [ \"$1\" = --version ]; then echo " + version + "; exit 0; fi\n"
	}
	writeFileMode(t, path, script+"exec '"+s.hostNode+"' \"$@\"\n", mode)
	return path, calls
}

// run runs the installed aweb with PATH as its only setting and no input.
func (s installedSpawn) run(t *testing.T, path string, args ...string) (int, string) {
	t.Helper()
	return s.runWithInput(t, path, "", args...)
}

func (s installedSpawn) runWithInput(t *testing.T, path, input string, args ...string) (int, string) {
	t.Helper()
	os.Remove(s.record)
	run := exec.CommandContext(t.Context(), s.aweb, args...)
	run.Env = []string{"PATH=" + path, "HOME=" + t.TempDir()}
	run.Stdin = strings.NewReader(input)
	out, err := run.CombinedOutput()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

func (s installedSpawn) frameworkRan() bool {
	_, err := os.Stat(s.record)
	return err == nil
}

// The installed aweb selects its interpreter as install does
// (docs/design/aweb-cli.md section 2.8.1, The host interpreter): node on the
// person's PATH, by its real path, admitted by CheckNode, and executed by
// that path. Neither the launcher nor oats is found on PATH.
func TestInstalledSpawnSelectsTheHostNodeAsInstallDoes(t *testing.T) {
	s := newInstalledSpawn(t)

	t.Run("a linked node is checked and run at its real path", func(t *testing.T) {
		real, calls := s.node(t, "linked", "", 0o755)
		onPath := filepath.Join(s.dir, "linked-path")
		if err := os.Mkdir(onPath, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(onPath, "node")); err != nil {
			t.Fatal(err)
		}

		code, out := s.run(t, onPath, "spawn", "oats-kernel-expert", "--team", "product")

		if code != 0 {
			t.Fatalf("exit = %d: %s", code, out)
		}
		if got, want := recordedArgs(t, s.record), []string{"spawn", "oats-kernel-expert", "--team", "product"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("framework argv = %q, want %q", got, want)
		}
		ran := strings.Split(strings.TrimSpace(string(mustRead(t, calls))), "\n")
		if len(ran) < 2 {
			t.Fatalf("node ran %d times, want the check and the launcher: %q", len(ran), ran)
		}
		for _, path := range ran {
			if path != real {
				t.Fatalf("node ran as %q, want its real path %q", path, real)
			}
		}
	})

	t.Run("the framework reads the command's input", func(t *testing.T) {
		node, _ := s.node(t, "with-input", "", 0o755)

		code, out := s.runWithInput(t, filepath.Dir(node), "the task text\n", "spawn", "oats-kernel-expert")

		if code != 0 {
			t.Fatalf("exit = %d: %s", code, out)
		}
		if stdin := string(mustRead(t, s.record+".stdin")); stdin != "the task text\n" {
			t.Fatalf("framework stdin = %q", stdin)
		}
	})

	t.Run("a poisoned oats and launcher first on PATH never run", func(t *testing.T) {
		node, _ := s.node(t, "beside-poison", "", 0o755)
		poison := filepath.Join(s.dir, "poison")
		if err := os.Mkdir(poison, 0o755); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(t.TempDir(), "poisoned")
		for _, name := range []string{"oats", "aweb-framework"} {
			writeFileMode(t, filepath.Join(poison, name), "#!/bin/sh\ntouch '"+marker+"'\n", 0o755)
		}

		code, out := s.run(t, poison+":"+filepath.Dir(node), "spawn", "oats-kernel-expert")

		if code != 0 || !s.frameworkRan() {
			t.Fatalf("exit = %d, framework ran %v: %s", code, s.frameworkRan(), out)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("a program found on PATH ran: %v", err)
		}
	})

	for _, refused := range []struct {
		name, version string
		mode          os.FileMode
		want          []string
	}{
		{"group-writable", "", 0o775, []string{"writable by another user"}},
		{"other-writable", "", 0o757, []string{"writable by another user"}},
		{"unsupported", "v20.0.0", 0o755, []string{frameworkbundle.ReasonNodeUnsupported, "is Node.js 20.0.0", frameworkbundle.SupportedNode}},
	} {
		t.Run("a "+refused.name+" node is refused before anything runs", func(t *testing.T) {
			node, _ := s.node(t, refused.name, refused.version, refused.mode)

			code, out := s.run(t, filepath.Dir(node), "--json", "spawn", "oats-kernel-expert")

			if code != 2 || s.frameworkRan() {
				t.Fatalf("exit = %d, framework ran %v, want a refusal before it runs: %s", code, s.frameworkRan(), out)
			}
			message := frameworkRefusal(t, out)
			for _, want := range refused.want {
				if !strings.Contains(message, want) {
					t.Fatalf("refusal %q does not name %q", message, want)
				}
			}
		})
	}

	t.Run("a PATH without node is refused before anything runs", func(t *testing.T) {
		empty := filepath.Join(s.dir, "no-node")
		if err := os.Mkdir(empty, 0o755); err != nil {
			t.Fatal(err)
		}

		code, out := s.run(t, empty, "--json", "spawn", "oats-kernel-expert")

		if code != 2 || s.frameworkRan() {
			t.Fatalf("exit = %d, framework ran %v, want a refusal before it runs: %s", code, s.frameworkRan(), out)
		}
		if message := frameworkRefusal(t, out); !strings.Contains(message, "no node on PATH") {
			t.Fatalf("refusal %q does not name the missing node", message)
		}
	})
}

// frameworkRefusal is the message of out, a --json framework_refused refusal.
func frameworkRefusal(t *testing.T, out string) string {
	t.Helper()
	var refusal struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal([]byte(out), &refusal); err != nil || refusal.Error.Code != codeFrameworkRefused {
		t.Fatalf("output %q is not a %s refusal: %v", out, codeFrameworkRefused, err)
	}
	return refusal.Error.Message
}

// aweb's help lists spawn among its commands, not as a help topic.
func TestHelpListsSpawnAsACommand(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := runCLI([]string{"--help"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d: %s", code, errOut.String())
	}

	commands, _, _ := strings.Cut(out.String(), "Additional help topics")
	if !strings.Contains(commands, "\n  spawn ") {
		t.Fatalf("help does not list spawn as a command:\n%s", out.String())
	}
}

// The spawn command cobra runs hands the framework its arguments as given.
func TestTheSpawnCommandRunsTheFramework(t *testing.T) {
	framework, record := recordingFramework(t)
	useFramework(t, framework)
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)
	root.SetArgs([]string{"spawn", "oats-kernel-expert", "--team", "product"})

	err := root.Execute()

	var retained *retainedResult
	if !errors.As(err, &retained) || retained.exit != 7 {
		t.Fatalf("Execute = %v, want the framework's exit 7", err)
	}
	if got, want := recordedArgs(t, record), []string{"spawn", "oats-kernel-expert", "--team", "product"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("framework argv = %q, want %q", got, want)
	}
}

// signalledSpawn runs `aweb spawn` from a bound release whose framework is
// launcher, with a node on PATH, in a process group of its own as a
// terminal's foreground job is. Once the framework prints "ready" it sends
// sig to the whole group, as a person's Ctrl-C does; with sig 0 it sends
// nothing. It returns aweb's exit status and everything it printed.
func signalledSpawn(t *testing.T, launcher string, sig syscall.Signal) (int, string) {
	t.Helper()
	code, printed, _ := spawnSignalled(t, launcher, "", sig, true)
	return code, printed
}

// spawnSignalled is signalledSpawn, sending sig to aweb's process alone
// when group is false, and with interpreter as the node on PATH's script
// after its --version answer when it is not empty. It reports whether a
// signal ended aweb itself, and reads the output to its end: everything the
// framework printed, whoever is still running.
func spawnSignalled(t *testing.T, launcher, interpreter string, sig syscall.Signal, group bool) (int, string, bool) {
	t.Helper()
	aweb, _ := releaseLayoutLauncher(t, t.Context(), launcher)
	s := installedSpawn{dir: frameworktest.Dir(t)}
	found, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("the host has no node: %v", err)
	}
	if s.hostNode, err = filepath.EvalSymlinks(found); err != nil {
		t.Fatal(err)
	}
	node, _ := s.node(t, "bin", "", 0o755)
	if interpreter != "" {
		writeFileMode(t, node, "#!/bin/sh\nif [ \"$1\" = --version ]; then echo v22.13.0; exit 0; fi\n"+interpreter, 0o755)
	}

	run := exec.CommandContext(t.Context(), aweb, "spawn", "oats-kernel-expert")
	run.Env = []string{"PATH=" + filepath.Dir(node), "HOME=" + t.TempDir()}
	run.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output, err := run.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	run.Stderr = run.Stdout
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	var printed strings.Builder
	lines := bufio.NewScanner(output)
	for lines.Scan() {
		printed.WriteString(lines.Text() + "\n")
		if lines.Text() == "ready" && sig != 0 {
			target := run.Process.Pid
			if group {
				target = -target
			}
			if err := syscall.Kill(target, sig); err != nil {
				t.Fatal(err)
			}
		}
	}
	err = run.Wait()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status := exitErr.Sys().(syscall.WaitStatus); status.Signaled() {
			if group {
				t.Fatalf("aweb itself was ended by %v; printed %q", status.Signal(), printed.String())
			}
			return 0, printed.String(), true
		}
		return exitErr.ExitCode(), printed.String(), false
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, printed.String(), false
}

// The framework writes to aweb's own stdout itself: what it prints reaches
// the person even once aweb is gone.
func TestSpawnFrameworkOutputDoesNotPassThroughAweb(t *testing.T) {
	_, printed, awebEnded := spawnSignalled(t, `console.log("ready");
setTimeout(() => { console.log("still here"); process.exit(0); }, 500);
`, "", syscall.SIGKILL, false)

	if !awebEnded {
		t.Fatal("aweb was not ended by the SIGKILL sent to it")
	}
	if !strings.Contains(printed, "still here") {
		t.Fatalf("printed %q; the framework's output after aweb ended was lost", printed)
	}
}

// A person's Ctrl-C reaches the framework, which cleans up and ends: aweb
// waits for it, delivers what it prints and ends with its status.
func TestSpawnLetsTheFrameworkHandleAnInterrupt(t *testing.T) {
	code, printed := signalledSpawn(t, `process.on("SIGINT", () => setTimeout(() => { console.log("cleaned up"); process.exit(7); }, 300));
console.log("ready");
setInterval(() => {}, 1000);
`, syscall.SIGINT)

	if code != 7 || !strings.Contains(printed, "cleaned up") {
		t.Fatalf("exit = %d, printed %q; want the framework's 7 and its cleanup line", code, printed)
	}
}

// A framework that does not handle an interrupt is ended by it, as a shell
// reports: 128 + SIGINT. aweb's own handling is not inherited.
func TestSpawnReportsAFrameworkEndedByAnInterrupt(t *testing.T) {
	code, printed := signalledSpawn(t, `console.log("ready");
setInterval(() => {}, 1000);
`, syscall.SIGINT)

	if code != 128+int(syscall.SIGINT) {
		t.Fatalf("exit = %d, printed %q; want 128+SIGINT", code, printed)
	}
}

func TestSpawnReportsAFrameworkEndedBySIGKILL(t *testing.T) {
	code, printed := signalledSpawn(t, `process.kill(process.pid, "SIGKILL");
`, 0)

	if code != 128+int(syscall.SIGKILL) {
		t.Fatalf("exit = %d, printed %q; want 137", code, printed)
	}
}

// A --json after the verb is the framework's: aweb's own refusal stays in
// its text form.
func TestSpawnReadsOnlyItsOwnFlagsForItsRefusal(t *testing.T) {
	var out, errOut bytes.Buffer

	code := runCLI([]string{"spawn", "oats-kernel-expert", "--json"}, &out, &errOut)

	if code != 2 {
		t.Fatalf("exit = %d, want a refusal's 2", code)
	}
	if strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
		t.Fatalf("the framework's --json shaped aweb's refusal: stdout %q", out.String())
	}
}

// The framework's process starts with an interrupt's default disposition,
// whatever aweb does with its own copy: a process that handles nothing is
// ended by Ctrl-C.
func TestSpawnLeavesTheFrameworkAnInterruptsDefault(t *testing.T) {
	code, printed, _ := spawnSignalled(t, "", "echo ready\nexec /bin/sleep 30\n", syscall.SIGINT, true)

	if code != 128+int(syscall.SIGINT) {
		t.Fatalf("exit = %d, printed %q; want 128+SIGINT", code, printed)
	}
}
