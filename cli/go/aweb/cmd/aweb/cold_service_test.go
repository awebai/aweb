package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// outageAnswerLimit is how long a test waits for the answer of mail sync while
// the service cannot check an ID: the client makes such a request again up to
// six times, and pauses before each.
const outageAnswerLimit = 2 * time.Minute

// outageSettings are the settings of a stack whose service can lose its registry
// (loseRegistry), by the file away, and whose registries write down what they
// answered (feedReads).
func outageSettings(away string) []string {
	return []string{"AW_COMMAND_REGISTRY_AWAY_FILE=" + away, "AW_COMMAND_HTTP_RECEIPTS=" + away + ".requests"}
}

// feedReads counts how often the service has read the feed of each registry.
func feedReads(t *testing.T, away string) map[string]int {
	t.Helper()
	reads := map[string]int{}
	for _, answered := range readStandingReceipts(t, away+".requests") {
		if answered.Path == revocationFeed && answered.Status == http.StatusOK {
			reads[answered.Service]++
		}
	}
	return reads
}

// loseRegistry makes the service lose its registry, which the clients still
// reach, in one of two ways: each request is answered 503, or its connection
// is refused. It returns what gives the registry back.
func loseRegistry(t *testing.T, away, how string) (back func()) {
	t.Helper()
	if err := os.WriteFile(away, []byte(how), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(away); err != nil {
			t.Fatal(err)
		}
	}
}

// coldService is loseRegistry for a service that has no registry answer kept.
func coldService(t *testing.T, stack realStack, away, how string) (back func()) {
	t.Helper()
	back = loseRegistry(t, away, how)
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
	return back
}

// untilServed waits until the service answers a member again: one that requires
// member standing does so once it has read the registry's feed anew. An answer
// alone does not show that: while the last reading from before the outage is not
// 30 seconds old, the service answers by it, and refuses the next request. So each
// feed is read two times first, and the first reading is then applied.
func untilServed(t *testing.T, away string, ask func() commandRun) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for registry, before := range feedReads(t, away) {
		for feedReads(t, away)[registry] < before+2 {
			if time.Now().After(deadline) {
				t.Fatalf("the service does not read the feed of the %s after the outage", registry)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for {
		got := ask()
		if got.exit == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service answers no member after the outage: exit %d; %s %s", got.exit, got.stdout, got.stderr)
		}
		time.Sleep(time.Second)
	}
}

// eachOutage runs test with member standing required by the service and not,
// each with the registry lost in one of the two ways.
func eachOutage(t *testing.T, test func(t *testing.T, standing, how string)) {
	for _, c := range []struct{ name, standing, how string }{
		{"standing required, connection refused", "true", "refused"},
		{"standing not required, connection refused", "false", "refused"},
		{"standing not required, answered 503", "false", "unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) { test(t, "AWEB_MEMBER_STANDING="+c.standing, c.how) })
	}
}

// Without its registry, and with nothing kept, the service can neither check
// the sender nor say who a teammate is. Each send says that nothing was sent,
// with the reason, and the same one goes once when the registry is back. That
// nobody has an address is said only when the team has answered too.
func TestASendThroughAColdServiceIsNotSentAndGoesLater(t *testing.T) {
	eachOutage(t, func(t *testing.T, standing, how string) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		t.Setenv("HOME", canonicalDir(t))
		away := filepath.Join(t.TempDir(), "away")
		w := newTeamWorld(t, ctx, append(outageSettings(away), standing)...)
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
			// A thread that both are in already. A service that requires member
			// standing reads its members from the feed, and sends there also
			// without its registry.
			if strings.HasSuffix(standing, "=true") {
				continue
			}
			got, _ := run(home, "mail", "send", "--to", "zoe", "--subject", "Before", "--body", "Before")
			var begun struct {
				ConversationID string `json:"conversation_id"`
			}
			if err := json.Unmarshal(got.stdout, &begun); err != nil || begun.ConversationID == "" {
				t.Fatalf("%s begins a thread: %s %s", who, got.stdout, got.stderr)
			}
			id := newMessageID(t)
			sends = append(sends, send{who + ", mail into a thread", home, id, []string{"mail", "send", "--conversation-id", begun.ConversationID, "--body", "Once", "--message-id", id}})
		}
		before := stackSQL(t, ctx, w.stack, "SELECT (SELECT count(*) FROM aweb.messages) + (SELECT count(*) FROM aweb.chat_messages);")
		back := coldService(t, w.stack, away, how)
		for _, s := range sends {
			got, failed := run(s.home, s.args...)
			if got.exit != 2 || failed.Code == "error" || failed.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
				t.Errorf("%s: exit %d; %s %s", s.what, got.exit, got.stdout, got.stderr)
			}
			if !strings.Contains(failed.Message, "Nothing was sent; send it again later") || strings.Contains(failed.Message, "retry or use") {
				t.Errorf("%s: a person is told %q", s.what, failed.Message)
			}
		}
		back()
		untilServed(t, away, func() commandRun {
			got, _ := run(local.Root, "mail", "inbox")
			return got
		})
		if got := stackSQL(t, ctx, w.stack, "SELECT (SELECT count(*) FROM aweb.messages) + (SELECT count(*) FROM aweb.chat_messages);"); got != before {
			t.Errorf("%s messages are stored, %s before the outage", got, before)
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
	eachOutage(t, func(t *testing.T, standing, how string) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		away := filepath.Join(t.TempDir(), "away")
		proxy, thread, _, asFounder, run := syncBehindIDProxy(t, ctx, append(outageSettings(away), standing)...)
		sync := startMailSync(t, asFounder...)
		sync.limit = outageAnswerLimit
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
		back := coldService(t, proxy.world.stack, away, how)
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
		untilServed(t, away, func() commandRun { return run(append([]string{"mail", "inbox"}, asFounder...)...) })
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

// A service that requires member standing takes no message once its view of
// the registry's feed is 30 seconds old. It says that nothing was sent, and
// mail sync goes on trying: an outage ends no membership.
func TestMailSyncOutlivesAnOutageOfTheRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	away := filepath.Join(t.TempDir(), "away")
	_, thread, _, asFounder, run := syncBehindIDProxy(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_REGISTRY_AWAY_FILE="+away)
	sync := startMailSync(t, asFounder...)
	sync.limit = outageAnswerLimit
	sync.until("synced line", lineIs("synced"))
	back := loseRegistry(t, away, "refused")
	time.Sleep(45 * time.Second)
	for id, op := range map[string]syncOp{
		"name":   {To: "bob", Subject: "Later", Body: "Once"},
		"thread": {ConversationID: thread, Body: "Once"},
	} {
		target := []string{"--to", op.To, "--subject", op.Subject}
		if op.ConversationID != "" {
			target = []string{"--conversation-id", op.ConversationID}
		}
		args := append(append([]string{"mail", "send"}, target...), "--body", "Once", "--message-id", newMessageID(t))
		got := run(append(args, asFounder...)...)
		var failed cliErrorEnvelope
		if err := json.Unmarshal(got.stdout, &failed); err != nil || got.exit != 2 || failed.Error.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
			t.Errorf("the command, to a %s: exit %d; %s %s", id, got.exit, got.stdout, got.stderr)
		}
		op.Op, op.ID, op.MessageID = "send", id, newMessageID(t)
		line, err := json.Marshal(op)
		if err != nil {
			t.Fatal(err)
		}
		answer := func() map[string]any {
			t.Helper()
			sync.write(string(line))
			lines := sync.until("the answer of "+id, func(line map[string]any) bool {
				return (line["type"] == "sent" || line["type"] == "error") && line["id"] == id
			})
			return lines[len(lines)-1]
		}
		if said := answer(); said["code"] != syncNotSent || said["reason"] != awid.ErrorCodeRecipientRegistryUnavailable {
			t.Errorf("mail sync, to a %s: %v", id, said)
		}
	}
	back()
	deadline := time.Now().Add(90 * time.Second)
	for {
		sync.write(`{"op":"send","id":"after","conversation_id":"` + thread + `","body":"After"}`)
		lines := sync.until("the answer after the outage", func(line map[string]any) bool {
			return (line["type"] == "sent" || line["type"] == "error") && line["id"] == "after"
		})
		last := lines[len(lines)-1]
		if last["type"] == "sent" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mail sync sends nothing after the outage: %v", last)
		}
		time.Sleep(2 * time.Second)
	}
}
