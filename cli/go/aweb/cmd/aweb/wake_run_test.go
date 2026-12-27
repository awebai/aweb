package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

// wakeRunStatus is the part of wake status --json the run controls read.
type wakeRunStatus struct {
	DaemonRunning bool   `json:"daemon_running"`
	DaemonPID     int    `json:"daemon_pid"`
	DaemonVersion string `json:"daemon_version"`
	DaemonCommit  string `json:"daemon_commit"`
	MaxStreams    int    `json:"max_streams"`
}

// writeTerminalOATS is the OATS session surface a wake worker types into,
// as the wake package's own controls stand it in
// (internal/wake/channel_core_runner_test.go writeStateOATS): the instance is
// present and idle, and every submitted input is appended to inputPath,
// each ended by an ASCII record separator.
func writeTerminalOATS(t *testing.T, root, inputPath string) string {
	t.Helper()
	path := filepath.Join(root, "oats")
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"session inspect\" ]; then printf '{\"ok\":true,\"result\":{\"present\":true,\"state\":\"idle\"}}\\n'; exit 0; fi\nif [ \"$1 $2\" = \"session input\" ]; then cat >> " + shellQuoteForTest(inputPath) + "; printf '\\036' >> " + shellQuoteForTest(inputPath) + "; printf '{\"ok\":true,\"result\":{\"submitted\":true}}\\n'; exit 0; fi\nprintf '{\"ok\":false,\"error\":{\"message\":\"bad oats\"}}\\n'; exit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// runningBroker is a started `aweb wake run`.
type runningBroker struct {
	cmd    *exec.Cmd
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	done   chan error
}

// startWakeRun starts `wake run` and returns once the broker's control socket
// exists for storeDir.
func startWakeRun(t *testing.T, ctx context.Context, bin, dir string, env []string, args ...string) *runningBroker {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, append([]string{"wake", "run"}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	b := &runningBroker{cmd: cmd, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, done: make(chan error, 1)}
	cmd.Stdout, cmd.Stderr = b.stdout, b.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { b.done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-b.done:
		case <-time.After(10 * time.Second):
		}
	})
	return b
}

func (b *runningBroker) waitForSocket(t *testing.T, socket string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(socket); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the broker never created its control socket %s; stderr:\n%s", socket, b.stderr)
		}
		select {
		case err := <-b.done:
			t.Fatalf("wake run exited before binding: %v\nstdout:\n%s\nstderr:\n%s", err, b.stdout, b.stderr)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// stop interrupts the broker and requires a clean exit within the bound.
func (b *runningBroker) stop(t *testing.T) {
	t.Helper()
	if err := b.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-b.done:
		if err != nil {
			t.Fatalf("wake run did not stop cleanly: %v\nstderr:\n%s", err, b.stderr)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("wake run did not stop within 30s of an interrupt; stderr:\n%s", b.stderr)
	}
}

// Only register initializes the standing store: run on a missing store
// refuses as not standing, telling the caller to register first, and writes
// no store, lock or socket.
func TestWakeRunRefusesAMissingStoreBeforeAnyWrite(t *testing.T) {
	w := newWakeWorld(t)
	r := w.runJSON("", "wake", "run")
	wantRefused(t, r, "wake_store_not_standing")
	if !strings.Contains(r.stdout, "wake register") {
		t.Fatalf("the refusal does not say to register first: %s", r.stdout)
	}
	explicit := filepath.Join(filepath.Dir(w.home), "explicit-store")
	wantRefused(t, w.runJSON("", "wake", "run", "--state-dir", explicit), "wake_store_not_standing")
	if _, err := os.Stat(explicit); !os.IsNotExist(err) {
		t.Fatalf("run created the selected store: %v", err)
	}
	w.wantNoStore()
}

// aw's run control (cli/go/cmd/aw/wake_test.go testWakeRunAndControl) on the
// standing store: the broker holds the host lock and answers status with its
// own build's version and commit and the --max-streams bound, a second start
// exits 0 naming the running broker, register reaches it over the socket,
// and an interrupt stops it cleanly.
func TestWakeRunHoldsTheLockAnswersStatusAndStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newWakeWorld(t)
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, w.instance, filepath.Join(w.instance, "typed")))
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", w.verifiedHome("seat"), "--delivery", "session"); r.exit != 0 {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	env := []string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH"), "AW_WAKE_STATE_DIR=" + w.frozen, "AWEB_IDENTITY_HOME=" + w.frozen}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = w.instance
		cmd.Env = env
		return cmd.CombinedOutput()
	}

	// The release's own layout: the launcher is found beside the executable.
	broker := startWakeRun(t, ctx, bin, w.instance, env, "--framework-node", framework.Node, "--max-streams", "7")
	broker.waitForSocket(t, wakeSocketPath(w.defaultStore()))
	if pid, alive, err := wake.LockOwner(filepath.Join(w.defaultStore(), "daemon.lock")); err != nil || !alive || pid != broker.cmd.Process.Pid {
		t.Fatalf("the broker does not own the host lock: pid=%d alive=%t err=%v", pid, alive, err)
	}

	out, err := run("wake", "run", "--framework-node", framework.Node)
	if err != nil || !strings.Contains(string(out), "already running") || !strings.Contains(string(out), "pid ") {
		t.Fatalf("a second start must exit 0 naming the running broker: %v\n%s", err, out)
	}

	out, err = run("wake", "status", "--json")
	if err != nil {
		t.Fatalf("status against the running broker: %v\n%s", err, out)
	}
	var status wakeRunStatus
	if err := json.Unmarshal(out, &status); err != nil {
		t.Fatalf("status --json: %v\n%s", err, out)
	}
	if !status.DaemonRunning || status.DaemonPID != broker.cmd.Process.Pid || status.MaxStreams != 7 ||
		status.DaemonVersion != "0.1.0" || status.DaemonCommit != "abc1234" {
		t.Fatalf("status of the running broker: %+v", status)
	}

	out, err = run("wake", "pause", "--home", w.instance)
	if err != nil {
		t.Fatalf("pause over the running broker: %v\n%s", err, out)
	}
	broker.stop(t)
	w.wantFrozenUntouched()
}

// The acceptance case: the built foreground broker, on a real standing home
// bound to the real stack, presents a chat that home can no longer decrypt as
// held while it presents a readable neighbour in full. The recovery the
// notice prints, run unchanged through a shell in the instance's session
// environment, is the same binary's chat pending listing the held chat. After
// delivery the home is still standing, the delivered IDs are in the wake
// store, and the worker never read or wrote aw's pin store. A broker
// restarted beside the stale lock of a killed save starts, and its writer
// reclaims the lock and persists the next delivery.
func TestWakeRunPresentsAHeldChatWhoseRecoveryRunsThroughTheShell(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newTeamWorld(t, ctx)
	alice, aliceKey, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, carol := keyedMember(t, ctx, w, "carol")
	lost, err := carol.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "sealed to alice's first key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("carol starts a chat: %v", err)
	}
	firstKey := activeEncryptionKey(t, alice)
	publishKey(t, ctx, alice, aliceKey, aliceClient, time.Now)
	_, _, bob := keyedMember(t, ctx, w, "bob")
	if _, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "sealed to alice's second key", EncryptE2EE: true}); err != nil {
		t.Fatalf("bob starts a chat: %v", err)
	}
	if err := os.Remove(filepath.Join(alice.Root, firstKey.PrivateKeyPath)); err != nil {
		t.Fatal(err)
	}

	userHome := canonicalDir(t)
	instance := canonicalDir(t)
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, instance, typed))
	// A relocated copy of the same complete bundle, named by --framework-bin.
	relocated := relocateFramework(t, framework)
	frameworkArgs := []string{"--framework-bin", relocated, "--framework-node", framework.Node}
	env := append(callerEnvironment(), "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	register := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome},
		"wake", "register", "--home", instance, "--identity-home", alice.Root, "--delivery", "session")
	if register.exit != 0 {
		t.Fatalf("register: exit %d; stdout=%s stderr=%s", register.exit, register.stdout, register.stderr)
	}
	// The frozen pin store is a decoy no native worker may read or write: a
	// worker that loaded it could not parse it, and would deliver nothing.
	frozenPins := filepath.Join(userHome, ".config", "aw", "known_agents.yaml")
	decoy := []byte("not: [a pin store\n")
	if err := os.MkdirAll(filepath.Dir(frozenPins), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frozenPins, decoy, 0o600); err != nil {
		t.Fatal(err)
	}
	broker := startWakeRun(t, ctx, bin, instance, env, frameworkArgs...)

	// The broker types its one line for the chat alice cannot decrypt,
	// and presents the readable neighbour in full.
	var notice string
	deadline := time.Now().Add(2 * time.Minute)
	for {
		data, _ := os.ReadFile(typed)
		i := strings.Index(string(data), "[aweb] Messages wait that were not shown: 1 refused (the sender is contradicted, or the text cannot be opened). To list them: ")
		if i >= 0 && strings.Contains(string(data), "sealed to alice's second key") {
			notice, _, _ = strings.Cut(string(data[i:]), "\x1e")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the held notice and the readable chat were not both typed; typed:\n%s\nbroker stderr:\n%s", data, broker.stderr)
		}
		select {
		case err := <-broker.done:
			t.Fatalf("wake run exited: %v\nstderr:\n%s", err, broker.stderr)
		case <-time.After(100 * time.Millisecond):
		}
	}
	_, recovery, _ := strings.Cut(notice, "To list them: ")
	if want := shellQuoteForTest(bin) + " chat pending"; recovery != want {
		t.Fatalf("the held notice teaches %q, want %q", recovery, want)
	}

	// Chat is marked read on presentation, so the presented neighbour leaves
	// the pending sessions and the held chat stays.
	for {
		pending := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "chat", "pending", "--json")
		var answer chatPendingAnswer
		if err := json.Unmarshal(pending.stdout, &answer); err != nil {
			t.Fatalf("chat pending --json %q: %v", pending.stdout, err)
		}
		if len(answer.Pending) == 1 && answer.Pending[0].SessionID == lost.SessionID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending sessions after delivery: %s", pending.stdout)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The instance's session selects its standing home by the native selector.
	shell := exec.CommandContext(ctx, "/bin/sh", "-c", recovery)
	shell.Dir = instance
	shell.Env = append(env, standinghome.EnvVar+"="+alice.Root)
	var shellStderr bytes.Buffer
	shell.Stderr = &shellStderr
	listed, err := shell.Output()
	if err != nil {
		t.Fatalf("the emitted recovery failed: %v; stdout=%s stderr=%s", err, listed, shellStderr.String())
	}
	hint := `[undecryptable: encryption_key_missing] — Run "aweb chat history --session-id ` + lost.SessionID + `"`
	if !strings.Contains(string(listed), "CHATS: 1 unread conversation(s)") || !strings.Contains(string(listed), hint) {
		t.Fatalf("the emitted recovery listed:\n%s", listed)
	}
	// Delivery left the identity home standing, with the worker's stores in
	// their native places.
	selected := alice.Root
	if resolved, err := standinghome.Resolve("", &selected); err != nil || resolved.State != standinghome.StateStanding {
		t.Fatalf("after delivery %s resolves %+v, %v", alice.Root, resolved, err)
	}
	if found, _ := filepath.Glob(filepath.Join(alice.Root, "*delivered*")); len(found) != 0 {
		t.Fatalf("delivery wrote into the identity home: %v", found)
	}
	if found, _ := filepath.Glob(filepath.Join(userHome, ".config", "aweb-standing", "wake", "delivered", "*.json")); len(found) != 1 {
		t.Fatalf("delivered IDs in the wake store: %v", found)
	}
	if got, err := os.ReadFile(frozenPins); err != nil || !bytes.Equal(got, decoy) {
		t.Fatalf("the frozen pin store changed: %q, %v", got, err)
	}

	pending := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "chat", "pending", "--json")
	var answer chatPendingAnswer
	if err := json.Unmarshal(pending.stdout, &answer); err != nil {
		t.Fatalf("chat pending --json %q: %v", pending.stdout, err)
	}
	found := false
	for _, row := range answer.Pending {
		if row.SessionID == lost.SessionID && row.LastDecryptError != nil && *row.LastDecryptError == "encryption_key_missing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the held chat is not the listed unreadable preview: %s", pending.stdout)
	}
	broker.stop(t)

	// A save killed while it held its lock leaves the lock directory beside
	// the delivered IDs. The restarted broker starts with it present, and its
	// worker's writer reclaims the stale lock and persists the next delivery.
	stored, _ := filepath.Glob(filepath.Join(userHome, ".config", "aweb-standing", "wake", "delivered", "*.json"))
	if len(stored) != 1 {
		t.Fatalf("delivered IDs before the restart: %v", stored)
	}
	deliveredIDs := stored[0]
	before, err := os.ReadFile(deliveredIDs)
	if err != nil {
		t.Fatal(err)
	}
	staleLock := deliveredIDs + ".lock"
	if err := os.Mkdir(staleLock, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-65 * time.Second)
	if err := os.Chtimes(staleLock, stale, stale); err != nil {
		t.Fatal(err)
	}
	restarted := startWakeRun(t, ctx, bin, instance, env, frameworkArgs...)
	restarted.waitForSocket(t, wakeSocketPath(filepath.Join(userHome, ".config", "aweb-standing", "wake")))
	next, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "after the restart", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("bob chats after the restart: %v", err)
	}
	for {
		data, _ := os.ReadFile(typed)
		persisted, _ := os.ReadFile(deliveredIDs)
		_, lockErr := os.Stat(staleLock)
		if strings.Contains(string(data), "after the restart") && os.IsNotExist(lockErr) && strings.Contains(string(persisted), next.MessageID) {
			break
		}
		if time.Now().After(deadline.Add(time.Minute)) {
			t.Fatalf("after the restart: typed has the chat=%t, lock: %v, delivered IDs before %s, now %s\nbroker stderr:\n%s",
				strings.Contains(string(data), "after the restart"), lockErr, before, persisted, restarted.stderr)
		}
		select {
		case err := <-restarted.done:
			t.Fatalf("the restarted broker exited: %v\nstderr:\n%s", err, restarted.stderr)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if found, _ := filepath.Glob(filepath.Join(alice.Root, "*delivered*")); len(found) != 0 {
		t.Fatalf("the restarted delivery wrote into the identity home: %v", found)
	}
	restarted.stop(t)
}
