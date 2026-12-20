package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A signed state change is visible to both participants without being routed
// to a running or reconnecting agent as actionable mail.
func TestThreadStateChangesDoNotWakeAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	dns := fmt.Sprintf("require('node:dns').setServers([%q]);\n", w.op.stack.zoneAddress())
	if err := os.WriteFile(preload, []byte(dns), 0o600); err != nil {
		t.Fatal(err)
	}
	startReceiver := func(t *testing.T, channel bool) (<-chan string, func()) {
		t.Helper()
		receiverCtx, stop := context.WithCancel(ctx)
		args := []string{"--identity-home", seat.Root, "events", "stream", "--json"}
		if channel {
			args = []string{"--identity-home", seat.Root, "channel", "stdio"}
		}
		cmd := exec.CommandContext(receiverCtx, executable, args...)
		cmd.Env = append(os.Environ(), clientZoneEnv+"="+w.op.stack.zoneAddress(),
			"SSL_CERT_FILE="+w.op.stack.RegistryCAFile, "NODE_EXTRA_CA_CERTS="+w.op.stack.RegistryCAFile,
			"NODE_OPTIONS=--require="+preload)
		if channel {
			// A restarted runtime may have no local dispatch history.
			cmd.Env = append(cmd.Env, "HOME="+t.TempDir())
		}
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			stop()
			t.Fatal(err)
		}
		input, err := cmd.StdinPipe()
		if err != nil {
			stop()
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			stop()
			t.Fatal(err)
		}
		lines := make(chan string, 32)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer close(lines)
			scan := bufio.NewScanner(stdout)
			for scan.Scan() {
				select {
				case lines <- scan.Text():
				case <-receiverCtx.Done():
					return
				}
			}
		}()
		finish := sync.OnceFunc(func() {
			stop()
			_ = input.Close()
			<-done
			_ = cmd.Wait()
			if stderr.Len() > 0 {
				t.Logf("receiver diagnostics: %s", stderr.String())
			}
		})
		t.Cleanup(finish)
		return lines, finish
	}

	receiveThrough := func(t *testing.T, lines <-chan string, connected bool, until string) []string {
		t.Helper()
		var received []string
		timer := time.NewTimer(20 * time.Second)
		defer timer.Stop()
		for {
			select {
			case raw, ok := <-lines:
				if !ok {
					t.Fatalf("receiver ended before %q; saw %v", until, received)
				}
				var line struct {
					Type           string            `json:"type"`
					State          string            `json:"state"`
					Kind           string            `json:"kind"`
					DeliveryIntent string            `json:"deliveryIntent"`
					MessageID      string            `json:"message_id"`
					Meta           map[string]string `json:"meta"`
				}
				if err := json.Unmarshal([]byte(raw), &line); err != nil {
					t.Fatalf("receiver line %s: %v", raw, err)
				}
				if connected && (line.State == "connected" || line.Type == "connected") {
					return nil
				}
				id := line.MessageID
				if line.Kind == "mail" && line.DeliveryIntent == "wake" {
					id = line.Meta["message_id"]
				}
				if id != "" {
					received = append(received, id)
					if id == until {
						return received
					}
				}
			case <-timer.C:
				t.Fatalf("receiver did not reach %q; saw %v", until, received)
			}
		}
	}

	agent := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, append([]string{"mail"}, args...)...)
	}
	person := func(args ...string) commandRun {
		return w.personRun(t, &prompts, append([]string{"mail"}, args...)...)
	}
	for _, question := range []bool{false, true} {
		name := "ordinary"
		if question {
			name = "answered question"
		}
		t.Run(name, func(t *testing.T) {
			events, stopEvents := startReceiver(t, false)
			wakes, stopWakes := startReceiver(t, true)
			receiveThrough(t, events, true, "")
			receiveThrough(t, wakes, true, "")

			var initial threadRun
			if question {
				asked := agent("ask", "--subject", "Colour", "--body", "Which?", "--choice", "Blue").thread(t)
				got := message(t, person("inbox").inbox(t), asked.MessageID)
				if signed := got.ThreadAct(); signed == nil || signed.Act != awid.ThreadAsk || got.VerificationStatus != awid.Verified {
					t.Fatalf("question delivery: %+v", got)
				}
				initial = person("answer", asked.MessageID, "1").thread(t)
			} else {
				initial = person("send", "--to", "helper", "--subject", "Schedule", "--body", "Tomorrow?").thread(t)
			}
			conversation := initial.ConversationID
			receiveThrough(t, events, false, initial.MessageID)
			receiveThrough(t, wakes, false, initial.MessageID)
			agent("inbox").inbox(t) // Acknowledge the genuine message before the state changes.

			var administrative []string
			for _, act := range []string{"resolve", "reopen"} {
				changed := person(act, conversation).thread(t)
				administrative = append(administrative, changed.MessageID)
				again := person(act, conversation).thread(t)
				if again.MessageID != "" || again.ConversationID != conversation {
					t.Fatalf("repeated %s: %+v", act, again)
				}
				got := agent("show", "--conversation-id", conversation).thread(t)
				if changed.MessageID == "" || changed.ConversationID != conversation ||
					got.Thread.Resolved != (act == "resolve") ||
					!reflect.DeepEqual(got.Thread, changed.Thread) {
					t.Fatalf("%s state after passive read: %+v; want %+v", act, got.Thread, changed.Thread)
				}
				entry := message(t, awid.InboxResponse{Messages: got.Messages}, changed.MessageID)
				if signed := entry.ThreadAct(); signed == nil || signed.Act != act || entry.VerificationStatus != awid.Verified {
					t.Fatalf("retained %s history: %+v", act, entry)
				}
			}

			// Exact same text as a state act, sent as genuine mail. It is
			// the barrier on both delivery paths and must still wake.
			barrier := person("send", "--conversation-id", conversation, "--body", "Reopened.").thread(t)
			want := []string{barrier.MessageID}
			if seen := receiveThrough(t, events, false, barrier.MessageID); !reflect.DeepEqual(seen, want) {
				t.Errorf("live actionable mail %v; state-change IDs %v; want only %v", seen, administrative, want)
			}
			if seen := receiveThrough(t, wakes, false, barrier.MessageID); !reflect.DeepEqual(seen, want) {
				t.Errorf("live channel wakes %v; state-change IDs %v; want only %v", seen, administrative, want)
			}
			stopEvents()
			stopWakes()
			wakes, _ = startReceiver(t, true)
			if seen := receiveThrough(t, wakes, false, barrier.MessageID); !reflect.DeepEqual(seen, want) {
				t.Errorf("reconnect channel wakes %v; state-change IDs %v; want only %v", seen, administrative, want)
			}

			// The direct stream resumes from its applied cursor. Leave the
			// first barrier unread, then make state changes and send a new
			// barrier while that stream is disconnected.
			var offlineActs []string
			for _, act := range []string{"resolve", "reopen"} {
				offlineActs = append(offlineActs, person(act, conversation).thread(t).MessageID)
			}
			offline := person("send", "--conversation-id", conversation, "--body", "Reopened.").thread(t)
			events, _ = startReceiver(t, false)
			wantReplay := []string{offline.MessageID}
			if seen := receiveThrough(t, events, false, offline.MessageID); !reflect.DeepEqual(seen, wantReplay) {
				t.Errorf("cursor replay mail %v; offline state-change IDs %v; want only %v", seen, offlineActs, wantReplay)
			}
			var ids []string
			for _, msg := range agent("inbox").inbox(t).Messages {
				ids = append(ids, msg.MessageID)
			}
			if wantInbox := []string{offline.MessageID, barrier.MessageID}; !reflect.DeepEqual(ids, wantInbox) {
				t.Errorf("unread inbox %v; state-change IDs %v; want only %v", ids, append(administrative, offlineActs...), wantInbox)
			}
		})
	}
}
