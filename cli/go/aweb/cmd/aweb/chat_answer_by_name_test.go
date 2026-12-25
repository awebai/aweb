package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The stream bridge tells its agent to answer a chat whose sender waits with
// `chat send-and-wait <from>`, and from is what the channel shows: the name of
// a teammate with no permanent ID, and the address of one who has an address
// (framework/oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs,
// BRIDGE_RULES). Such an answer reaches the sender who waits, in their session.
func TestAChatAnsweredByTheNameThatTheChannelShowsReachesTheOneWhoWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	bob, _, _ := keyedMember(t, ctx, w, "bob")
	ada, adaKey, _ := registeredMember(t, ctx, w, "ada", "agent")
	publishAtRegistry(t, ctx, w, ada, adaKey)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(home standinghome.Home, args ...string) (*exec.Cmd, *bytes.Buffer) {
		t.Helper()
		cmd := exec.CommandContext(ctx, executable, append([]string{"--identity-home", home.Root, "--team", w.teamID, "chat", "send-and-wait"}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), clientZoneEnv+"="+w.stack.zoneAddress(), "SSL_CERT_FILE="+w.stack.RegistryCAFile)
		out := new(bytes.Buffer)
		cmd.Stdout, cmd.Stderr = out, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, out
	}

	for _, tc := range []struct {
		name, from string
		waits      standinghome.Home
	}{
		{"a teammate with no permanent ID", "bob", bob},
		{"an agent who has an address", w.domain + "/ada", ada},
	} {
		t.Run(tc.name, func(t *testing.T) {
			waiting, got := run(tc.waits, "alice", "--wait", "90", "--start-conversation", "--body-file", bodyFile(t, "ping"), "--json")
			var line channelLine
			for id, came := range readChannel(t, ctx, w.stack, alice, 1, time.Minute) {
				line = came
				if line.Meta["type"] != "chat" || line.Meta["from"] != tc.from || line.Meta["sender_waiting"] != "true" || line.Content != "ping" {
					t.Fatalf("the channel shows %s as %+v", id, line)
				}
			}
			// The answer waits for the next message too, longer than this test does:
			// it is ended when the other one has it.
			answers, _ := run(alice, line.Meta["from"], "--body-file", bodyFile(t, "pong"))
			err := waiting.Wait()
			_ = answers.Process.Kill()
			_ = answers.Wait()
			var answer chatSendAnswer
			if err != nil || json.Unmarshal(got.Bytes(), &answer) != nil || answer.Reply != "pong" || answer.SessionID != line.Meta["session_id"] {
				t.Fatalf("the one who waits: %v, %s, in the session %s", err, got, line.Meta["session_id"])
			}
		})
	}
}
