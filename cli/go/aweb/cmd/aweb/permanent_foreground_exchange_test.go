package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestPermanentForegroundSocketAuthenticatesPeer(t *testing.T) {
	socket := &net.UnixAddr{Name: filepath.Join(frameworktest.Dir(t), "owner"), Net: "unix"}
	listener, err := net.ListenUnix("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid, err := foregroundConnectionPeer(conn)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("creator = %d, %v, want %d", pid, err, os.Getpid())
	}
	path, err := permanentForegroundExecutable(pid)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil || path != self {
		t.Fatalf("creator executable = %q, want %q (%v)", path, self, err)
	}
	parent, err := permanentForegroundParent(os.Getpid())
	if err != nil || parent != os.Getppid() {
		t.Fatalf("kernel parent = %d, want %d (%v)", parent, os.Getppid(), err)
	}
	file, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := permanentForegroundPeer(int(file.Fd())); err == nil {
		t.Fatal("a regular file authenticated as a connected foreground process")
	}
}

func TestPermanentForegroundPairedCustodyRefusal(t *testing.T) {
	// A private copy of the interpreter, not a wrapper: the bundle's proof
	// refuses a node others can write, as the CI runner's tool cache is, and
	// the foreground checks the very interpreter it ran.
	node := privateNodeCopy(t)
	bin, _ := releaseLayoutLauncher(t, t.Context(), `
const assert = require("node:assert/strict");
const { fstatSync } = require("node:fs");
const { spawnSync } = require("node:child_process");
const { join } = require("node:path");
const fd = Number(process.env._AWEB_PERMANENT_FOREGROUND_FD);
delete process.env._AWEB_PERMANENT_FOREGROUND_FD;
assert.ok(fstatSync(fd).isSocket());
assert.deepEqual(process.argv.slice(2), ["spawn", "resident-soul", "--permanent", "resident"]);
const probe = spawnSync(process.execPath, ["-e",
  "const fs = require('node:fs'); if (process.env._AWEB_PERMANENT_FOREGROUND_FD) process.exit(9); try { if (fs.fstatSync(" +
  fd + ").ino === " + fstatSync(fd).ino + ") process.exit(10) } catch {}"
]);
assert.equal(probe.status, 0, probe.stderr.toString());
const args = ["id", "permanent-run", "prepare", "--request-json", "-", "--json"];
const request = { organization: "example.test", team_id: "crew:example.test", name: "resident",
  soul: "resident-soul", owner_did_aw: "did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW" };
const child = spawnSync(join(__dirname, "..", "aweb"), args, {
  input: JSON.stringify(request), stdio: ["pipe", "pipe", "pipe", fd], encoding: "utf8",
});
assert.notEqual(child.status, 0);
const answer = JSON.parse(child.stdout);
assert.match(answer.error.message, /no verified resident custody provider/);
console.log(process.pid);
`)
	actor := personlocal.Selection{
		Version: 1, Kind: "founder", Home: canonicalDir(t), Domain: "owner.test",
		Registry: "https://registry.test", ID: "did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW",
	}
	t.Setenv("HOME", canonicalDir(t))
	if err := personlocal.Select(actor); err != nil {
		t.Fatal(err)
	}
	resident := filepath.Join(canonicalDir(t), "resident")
	if err := standinghome.WriteMarker(resident); err != nil {
		t.Fatal(err)
	}
	run := exec.CommandContext(t.Context(), bin, "--identity-home", resident, "spawn", "resident-soul", "--permanent", "resident")
	// Without the runner's loader settings (setup-python sets
	// LD_LIBRARY_PATH): the verified foreground refuses any loader override,
	// which this test is not about.
	var env []string
	for _, entry := range foregroundExecEnv() {
		key, _, _ := strings.Cut(entry, "=")
		if key != "NODE_OPTIONS" && !strings.HasPrefix(key, "LD_") && !strings.HasPrefix(key, "DYLD_") {
			env = append(env, entry)
		}
	}
	run.Env = append(env, "PATH="+filepath.Dir(node))
	var output strings.Builder
	run.Stdout, run.Stderr = &output, &output
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	if err := run.Wait(); err != nil {
		t.Fatalf("paired foreground = %v\n%s", err, output.String())
	}
	if want := strconv.Itoa(run.Process.Pid); strings.TrimSpace(output.String()) != want {
		t.Fatalf("framework PID = %q, want native launcher PID %s", output.String(), want)
	}
	t.Run("an unrelated connected descriptor cannot supply a result", func(t *testing.T) {
		address := &net.UnixAddr{Name: filepath.Join(frameworktest.Dir(t), "owner"), Net: "unix"}
		listener, err := net.ListenUnix("unix", address)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		connected, err := net.DialUnix("unix", nil, address)
		if err != nil {
			t.Fatal(err)
		}
		defer connected.Close()
		file, err := connected.File()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		cmd := exec.CommandContext(t.Context(), bin, "id", "permanent-run", "prepare", "--request-json", "-", "--json")
		cmd.ExtraFiles = []*os.File{file}
		cmd.Stdin = strings.NewReader("{}")
		got, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(got), "permanent_owner_scope_mismatch") {
			t.Fatalf("unrelated descriptor = %v, %s", err, got)
		}
	})
}

func TestPermanentForegroundExchangeRejectsCrossedOperations(t *testing.T) {
	declaration := permanentRunDeclaration{
		Organization: "example.test", TeamID: "crew:example.test",
		Name: "resident", Soul: "oats.framework/resident", OwnerDID: "owner",
	}
	binding := permanentRunBinding{
		permanentRunDeclaration: declaration, Address: "example.test/resident",
		ResidentDID: "resident", DefinitionCommit: "commit", RegistryURL: "https://registry.test",
		ServiceURL: "https://service.test/api",
	}
	run := permanentRunRequest{
		Binding: binding, RunID: "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882",
		RuntimeHome: filepath.Join(t.TempDir(), "worker"),
	}
	var calls []string
	open := func(_ context.Context, operation string) (permanentRunOwner, error) {
		calls = append(calls, operation)
		return permanentRunOwner{}, nil
	}
	spawn := &permanentForegroundExchange{verb: "spawn", target: declaration.Soul, prepared: &binding, open: open}
	call := func(e *permanentForegroundExchange, op string, req any, want string) {
		t.Helper()
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.run(t.Context(), op, raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s = %v, want %q", op, err, want)
		}
	}
	const scope = "does not match the verified foreground invocation"
	const owner = "no verified selected person"
	crossed := run
	crossed.Binding.DefinitionCommit = "different commit"
	call(spawn, "prepare", declaration, scope)
	call(spawn, "release", permanentRunRelease{permanentRunRequest: run}, scope)
	call(spawn, "mint", permanentRunMint{permanentRunRequest: crossed, GrantHome: run.grantHome()}, scope)
	call(spawn, "mint", permanentRunMint{permanentRunRequest: run, GrantHome: run.grantHome()}, owner)
	call(spawn, "mint", permanentRunMint{permanentRunRequest: run, GrantHome: run.grantHome()}, scope)
	call(spawn, "release", permanentRunRelease{permanentRunRequest: crossed}, scope)
	call(spawn, "release", permanentRunRelease{permanentRunRequest: run}, owner)
	retire := &permanentForegroundExchange{verb: "retire", target: "worker", open: open}
	call(retire, "mint", permanentRunMint{permanentRunRequest: run, GrantHome: run.grantHome()}, scope)
	call(retire, "release", permanentRunRelease{permanentRunRequest: run}, owner)
	crossed = run
	crossed.RuntimeHome = filepath.Join(t.TempDir(), "worker")
	call(retire, "release", permanentRunRelease{permanentRunRequest: crossed}, scope)
	if want := []string{"mint", "release", "release"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("owner calls = %q, want %q", calls, want)
	}
}

// privateNodeCopy is the host's node when only its owner can write it, and
// otherwise (the CI runner's tool cache is world-writable) that binary copied
// into a private directory with mode 0755, for a test whose proof refuses an
// interpreter others can write. A node that loads libraries beside it, as
// Homebrew's does, cannot be moved; the official binaries a runner installs
// are self-contained.
func privateNodeCopy(t *testing.T) string {
	t.Helper()
	path := testHostNode(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o022 == 0 {
		return path
	}
	host, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(frameworktest.Dir(t), "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(bin, "node")
	writeFileMode(t, node, string(host), 0o755)
	return node
}
