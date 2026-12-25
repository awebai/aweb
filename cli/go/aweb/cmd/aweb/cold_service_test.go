package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// coldService makes a service that has no registry answer kept lose its
// registry, which the clients still reach, and returns what gives it back.
func coldService(t *testing.T, stack realStack, away string) (back func()) {
	t.Helper()
	if err := os.WriteFile(away, []byte("service"), 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", stack.redis)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("FLUSHDB\r\n")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 16)
	if n, err := conn.Read(answer); err != nil || string(answer[:n]) != "+OK\r\n" {
		t.Fatalf("FLUSHDB: %q, %v", answer[:n], err)
	}
	return func() {
		if err := os.Remove(away); err != nil {
			t.Fatal(err)
		}
	}
}

// memberStanding runs test against a service that requires member standing,
// and against one that does not.
func memberStanding(t *testing.T, test func(t *testing.T)) {
	for name, value := range map[string]string{"standing required": "true", "standing not required": "false"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("AWEB_MEMBER_STANDING", value)
			test(t)
		})
	}
}

// Without its registry, and with nothing kept, the service can neither check
// the sender nor say who a teammate is. Each send says that nothing was sent,
// with the reason, and the same one goes once when the registry is back. That
// nobody has an address is said only when the team has answered too.
func TestASendThroughAColdServiceIsNotSentAndGoesLater(t *testing.T) {
	memberStanding(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		t.Setenv("HOME", canonicalDir(t))
		away := filepath.Join(t.TempDir(), "away")
		w := newTeamWorld(t, ctx, "AW_COMMAND_REGISTRY_AWAY_FILE="+away)
		local, _, _ := keyedMember(t, ctx, w, "lena")
		registered, _, _ := registeredMemberAt(t, ctx, w, "sam", "agent", nil, "")
		_, _, _ = keyedMember(t, ctx, w, "zoe")
		run := func(home string, args ...string) (commandRun, cliErrorBody) {
			t.Helper()
			got := runCommandLine(t, w.stack.TXTResolver(), home, append([]string{"--team", w.teamID}, append(args, "--json")...)...)
			var failed cliErrorEnvelope
			_ = json.Unmarshal(got.stdout, &failed)
			return got, failed.Error
		}
		type send struct {
			what, home, id string
			args           []string
		}
		var sends []send
		for who, home := range map[string]string{"a key alone": local.Root, "an ID and no address": registered.Root} {
			for _, to := range []string{"zoe", w.domain + "/zoe"} {
				id := newMessageID(t)
				mail := []string{"mail", "send", "--to", to, "--subject", "Later", "--body", "Once"}
				sends = append(sends,
					send{who + ", mail with an ID to " + to, home, id, append(mail, "--message-id", id)},
					send{who + ", mail to " + to, home, "", mail},
					send{who + ", chat to " + to, home, "", []string{"chat", "send-and-leave", to, "Later", "--start-conversation"}})
			}
		}
		back := coldService(t, w.stack, away)
		for _, s := range sends {
			got, failed := run(s.home, s.args...)
			if got.exit != 2 || failed.Code == "error" || failed.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
				t.Errorf("%s: exit %d; %s %s", s.what, got.exit, got.stdout, got.stderr)
			}
		}
		back()
		if got := stackSQL(t, ctx, w.stack, "SELECT (SELECT count(*) FROM aweb.messages) + (SELECT count(*) FROM aweb.chat_messages);"); got != "0" {
			t.Errorf("%s messages were stored", got)
		}
		apart := &secondApart{}
		for _, s := range sends {
			if s.id == "" {
				continue
			}
			for _, result := range []string{resultSent, resultSentBefore} {
				apart.wait()
				got, _ := run(s.home, s.args...)
				apart.done()
				var sent struct {
					Result string `json:"result"`
				}
				if err := json.Unmarshal(got.stdout, &sent); err != nil || got.exit != 0 || sent.Result != result {
					t.Errorf("%s, the registry back, want %s: exit %d; %s %s", s.what, result, got.exit, got.stdout, got.stderr)
				}
			}
		}
	})
}

// The same for a person, by the command and by mail sync, to a teammate's
// name and into a thread.
func TestAPersonsSendThroughAColdServiceGoesLater(t *testing.T) {
	memberStanding(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		away := filepath.Join(t.TempDir(), "away")
		proxy, thread, _, asFounder, run := syncBehindIDProxy(t, ctx, "AW_COMMAND_REGISTRY_AWAY_FILE="+away)
		sync := startMailSync(t, asFounder...)
		sync.until("synced line", lineIs("synced"))
		apart := &secondApart{}
		viaSync := func(op syncOp) map[string]any {
			t.Helper()
			apart.wait()
			defer apart.done()
			line, err := json.Marshal(op)
			if err != nil {
				t.Fatal(err)
			}
			sync.write(string(line))
			lines := sync.until("the answer of "+op.ID, func(line map[string]any) bool {
				return (line["type"] == "sent" || line["type"] == "error") && line["id"] == op.ID
			})
			return lines[len(lines)-1]
		}
		toName := syncOp{Op: "send", ID: "name", To: "bob", Subject: "Later", Body: "Once", MessageID: newMessageID(t)}
		inThread := syncOp{Op: "send", ID: "thread", ConversationID: thread, Body: "Once", MessageID: newMessageID(t)}
		command := func(target ...string) []string {
			args := append([]string{"mail", "send"}, target...)
			return append(append(args, "--body", "Once", "--message-id", newMessageID(t)), asFounder...)
		}
		commands := map[string][]string{
			"a name": command("--to", "bob", "--subject", "Later"), "a thread": command("--conversation-id", thread),
		}
		back := coldService(t, proxy.world.stack, away)
		for what, args := range commands {
			got := run(args...)
			var failed cliErrorEnvelope
			if err := json.Unmarshal(got.stdout, &failed); err != nil || got.exit != 2 || failed.Error.Code == "error" ||
				failed.Error.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
				t.Errorf("the command, to %s: exit %d; %s %s", what, got.exit, got.stdout, got.stderr)
			}
		}
		for _, op := range []syncOp{toName, inThread} {
			line := viaSync(op)
			if line["type"] != "error" || line["code"] != syncNotSent || line["reason"] != awid.ErrorCodeRecipientRegistryUnavailable {
				t.Errorf("mail sync, %s: %v", op.ID, line)
			}
			if said, _ := line["message"].(string); strings.Contains(said, "No one has") {
				t.Errorf("mail sync, %s: %v", op.ID, line)
			}
		}
		back()
		for what, args := range commands {
			for range 2 {
				if got := run(args...); got.exit != 0 {
					t.Errorf("the command, to %s, the registry back: exit %d; %s %s", what, got.exit, got.stdout, got.stderr)
				}
			}
		}
		for _, op := range []syncOp{toName, inThread} {
			for _, result := range []string{resultSent, resultSentBefore} {
				if line := viaSync(op); line["type"] != "sent" || line["result"] != result {
					t.Errorf("mail sync, %s, the registry back, want %s: %v", op.ID, result, line)
				}
			}
		}
		// The thread's first mail, and each of the four once.
		if got := stackSQL(t, ctx, proxy.world.stack, "SELECT count(*) FROM aweb.messages;"); got != "5" {
			t.Errorf("%s mails are stored", got)
		}
	})
}
