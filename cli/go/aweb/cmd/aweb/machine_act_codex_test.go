package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// codexWorld is what TestAnOwnersActsRunTheRealFramework gives its Codex
// part: the real Codex, the machine's framework and the owner's acts.
type codexWorld struct {
	codex, pair, directory string
	framework              frameworkbundle.Framework
	start                  func(name, soul, harness string) awid.MachineActAnswer
	stop                   func(name string) awid.MachineActAnswer
	is                     func(what string, answer awid.MachineActAnswer, outcome, code string)
	seatOf                 func(name string) string
}

// codexWakes starts a Codex agent on the real Codex, whose model is the
// stand-in model. A mail's notice, as the wake broker types it, is typed into
// its session; Codex's turn runs the reply the model asks for, with the
// mail's ID from the notice. Its row then reads
// idle, from Codex's own rollout; stopped and continued, Codex goes on in
// the same conversation.
func codexWakes(t *testing.T, ctx context.Context, c codexWorld) {
	t.Helper()
	dir := canonicalDir(t)
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	// The repository's stand-in model, beside this file's module.
	_, here, _, _ := runtime.Caller(0)
	standInModel := filepath.Join(filepath.Dir(here), "..", "..", "..", "..", "..", "framework", "test", "helpers", "stand-in-model.mjs")
	if _, err := os.Stat(standInModel); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()

	// The model: the mail's notice names its ID; the turn runs the reply.
	reply := shellQuoteForTest(filepath.Join(c.pair, "aweb")) + " mail reply {{1}} --body 'Codex answers.'"
	turns, _ := json.Marshal([]map[string]string{
		{"when": `--message-id ([0-9A-Za-z_-]+)`, "run": reply, "then": "Replied."},
		{"when": `OATS continued this session`, "text": "Back in the same conversation."},
	})
	turnsFile, modelLog := filepath.Join(dir, "turns.json"), filepath.Join(dir, "model.jsonl")
	writeFileMode(t, turnsFile, string(turns), 0o600)
	model := exec.CommandContext(ctx, node, standInModel, strconv.Itoa(port), turnsFile, modelLog)
	var modelOut bytes.Buffer
	model.Stdout, model.Stderr = &modelOut, &modelOut
	if err := model.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = model.Process.Kill(); _ = model.Wait() })
	for listening := time.Now().Add(10 * time.Second); ; {
		if conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(listening) {
			t.Fatalf("the stand-in model did not listen: %s", modelOut.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Codex's own home: the stand-in model as its provider, and nothing that
	// reaches another host (no update check, no app-server daemon of its own).
	codexHome := filepath.Join(dir, "codex")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(codexHome, "config.toml"), fmt.Sprintf(`model = "stand-in"
model_provider = "standin"
check_for_update_on_startup = false

[features]
daemon_auto_start = false
daemon_updates = false

[model_providers.standin]
name = "standin"
base_url = "http://127.0.0.1:%d/v1"
env_key = "STANDIN_KEY"
wire_api = "responses"
`, port), 0o600)
	// This machine's launch configuration runs the real Codex, in yolo: the
	// reply reaches the aweb server, which Codex's sandbox would refuse.
	configs := filepath.Join(os.Getenv("OATS_HOME_DIR"), "config")
	if err := os.MkdirAll(configs, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(configs, "launch-configs.yaml"), "launch-configs:\n"+
		"  codex-real: { harness: codex, executable: "+c.codex+", yolo: true, default: true, env: { CODEX_HOME: "+codexHome+", STANDIN_KEY: stand-in } }\n", 0o600)
	t.Cleanup(func() { _ = os.Remove(filepath.Join(configs, "launch-configs.yaml")) })

	home := filepath.Dir(c.seatOf("rev-cx"))
	aweb := filepath.Join(c.pair, "aweb")
	c.is("a start of a Codex agent", c.start("rev-cx", "reviewer", "codex"), awid.MachineActStarted, "")
	send := exec.CommandContext(ctx, aweb, "--identity-home", c.seatOf("rev-1"), "mail", "send", "--to", "rev-cx", "--subject", "codex wake", "--body", "Are you there, Codex?", "--json")
	send.Dir = dir
	out, err := send.Output()
	var sent struct {
		MessageID string `json:"message_id"`
	}
	if err != nil || json.Unmarshal(out, &sent) != nil || sent.MessageID == "" {
		t.Fatalf("rev-1 mails rev-cx: %v %s", err, out)
	}
	// What the wake broker types for the mail, with the command it types it
	// with: the event, and the recovery that names the message. (The broker's
	// own path to that command is TestWakeRunPresentsAHeldChatWhoseRecoveryRunsThroughTheShell's;
	// this framework's pair is not a bundle a broker proves.)
	notice := fmt.Sprintf("aweb mail event received. type=mail from=rev-1 message_id=%s subject=%q\nRecovery: %s --identity-home %s mail show --message-id %s",
		sent.MessageID, "codex wake", shellQuoteForTest(aweb), shellQuoteForTest(c.seatOf("rev-cx")), sent.MessageID)
	if typed, stderr, exit, err := captureFramework(ctx, c.framework, c.directory, []byte(notice), "session", "input", "--home", home, "--json"); err != nil || exit != 0 {
		t.Fatalf("the notice was not typed into rev-cx's session: %v %d %s %s", err, exit, typed, stderr)
	}
	answered := time.Now().Add(120 * time.Second)
	for {
		inbox := exec.CommandContext(ctx, aweb, "--identity-home", c.seatOf("rev-1"), "mail", "inbox", "--json")
		inbox.Dir = dir
		got, _ := inbox.CombinedOutput()
		if bytes.Contains(got, []byte("Codex answers.")) {
			break
		}
		if time.Now().After(answered) {
			t.Fatalf("rev-cx did not answer rev-1's mail; the model was asked: %s", readOr(modelLog))
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Its row reads idle once the turn has ended, from Codex's own rollout.
	activity := func() any {
		got, _, _, err := captureFramework(ctx, c.framework, c.directory, nil, "status", "--json")
		var status struct {
			Agents []struct {
				Instances []map[string]any `json:"instances"`
			} `json:"agents"`
		}
		if err != nil || json.Unmarshal(got, &status) != nil {
			t.Fatalf("the framework's status: %v %s", err, got)
		}
		for _, agent := range status.Agents {
			for _, instance := range agent.Instances {
				if instance["instance"] == "rev-cx" {
					return instance["activity"]
				}
			}
		}
		return "absent"
	}
	for idle := time.Now().Add(30 * time.Second); activity() != "idle"; {
		if time.Now().After(idle) {
			t.Fatalf("rev-cx's row reads %v after its turn, not idle", activity())
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Stopped and continued, Codex goes on in its one rollout.
	c.is("a stop of the Codex agent", c.stop("rev-cx"), awid.MachineActStopped, "")
	if got, stderr, exit, err := captureFramework(ctx, c.framework, c.directory, nil, "session", "start", "--continue", "--home", home, "--json"); err != nil || exit != 0 {
		t.Fatalf("rev-cx did not continue: %v %d %s %s", err, exit, got, stderr)
	}
	rollouts := func() []string {
		var found []string
		_ = filepath.WalkDir(filepath.Join(codexHome, "sessions"), func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".jsonl") {
				found = append(found, path)
			}
			return nil
		})
		return found
	}
	for continued := time.Now().Add(60 * time.Second); ; {
		found := rollouts()
		if len(found) == 1 && strings.Contains(readOr(found[0]), "OATS continued this session") {
			break
		}
		if time.Now().After(continued) {
			t.Fatalf("the continued Codex did not go on in its one rollout: %v; the model was asked: %s", found, readOr(modelLog))
		}
		time.Sleep(500 * time.Millisecond)
	}
	c.is("a last stop of the Codex agent", c.stop("rev-cx"), awid.MachineActStopped, "")
}

func readOr(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}
