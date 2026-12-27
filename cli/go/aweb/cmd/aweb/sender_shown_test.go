package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, no command shows an address for a sender without a
// permanent ID, though the service's rows give them a label of that form, which
// here is somebody else's address: JSON has no such field, and text says the
// name, with the team when it is another one. A registered sender keeps their
// address. Every one of them can be answered.
func TestASenderWithoutAPermanentIDIsShownByNameAndTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	reader, readerKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, reader, readerKey)
	run := func(home standinghome.Home, args ...string) commandRun {
		t.Helper()
		got := runCommandLine(t, w.stack.TXTResolver(), home.Root, args...)
		if got.exit != 0 {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", args, got.exit, got.stdout, got.stderr)
		}
		return got
	}
	runText := func(home standinghome.Home, args ...string) string {
		t.Helper()
		previous := teamServiceResolver
		teamServiceResolver = w.stack.TXTResolver()
		defer func() { teamServiceResolver = previous }()
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append([]string{"--identity-home", home.Root}, args...), &stdout, &stderr); exit != 0 {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", args, exit, stdout.String(), stderr.String())
		}
		return stdout.String()
	}

	// Yara of the reader's team and Ola of another have no permanent ID. The
	// address of Yara's name is of a registered Yara, in the other team.
	yara, yaraKey, _ := keyedMember(t, ctx, w, "yara")
	ola, olaKey, _ := keyedMember(t, ctx, &ops, "ola")
	other, otherKey, _ := registeredMember(t, ctx, &ops, "yara", "agent")
	publishAtRegistry(t, ctx, w, other, otherKey)
	senders := []struct {
		home                     standinghome.Home
		name, did, shown, stable string
	}{
		{yara, "yara", didOf(yaraKey), "yara", ""},
		{ola, "ola", didOf(olaKey), "ops~ola", ""},
		{other, "yara", didOf(otherKey), w.domain + "/yara", awid.ComputeStableID(otherKey.Public().(ed25519.PublicKey))},
	}

	events := exec.CommandContext(ctx, os.Args[0], "--identity-home", reader.Root, "events", "stream", "--json")
	events.Env = append(os.Environ(), clientZoneEnv+"="+w.stack.zoneAddress(), "SSL_CERT_FILE="+w.stack.RegistryCAFile)
	var stream syncBuffer
	events.Stdout = &stream
	if err := events.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = events.Process.Kill(); _ = events.Wait() })

	type sent struct {
		MessageID      string `json:"message_id"`
		ConversationID string `json:"conversation_id"`
		SessionID      string `json:"session_id"`
	}
	from := map[string]int{} // the sender, by message, conversation and session ID
	var mails, chats []sent
	for i, sender := range senders {
		for _, mode := range []string{"--plaintext", "--e2ee"} {
			var mail, chat sent
			for _, send := range []struct {
				args []string
				to   *sent
			}{
				{[]string{"mail", "send", "--to-address", w.domain + "/bob", "--subject", "S"}, &mail},
				{[]string{"chat", "send-and-leave", w.domain + "/bob", "--start-conversation"}, &chat},
			} {
				if err := json.Unmarshal(run(sender.home, append(send.args, mode, "--body-file", bodyFile(t, "from "+sender.did))...).stdout, send.to); err != nil {
					t.Fatal(err)
				}
			}
			mails, chats = append(mails, mail), append(chats, chat)
			for _, id := range []string{mail.MessageID, mail.ConversationID, chat.MessageID, chat.SessionID} {
				from[id] = i
			}
		}
	}

	// check looks at every object of answer that says who sent something, or
	// who takes part.
	var check func(command string, value any) int
	check = func(command string, value any) (seen int) {
		switch node := value.(type) {
		case map[string]any:
			i, known := -1, false
			for _, field := range []string{"message_id", "session_id", "conversation_id"} {
				if id, _ := node[field].(string); !known && id != "" {
					i, known = from[id], id != "" && has(from, id)
				}
			}
			for _, prefix := range []string{"from_", "last_from_"} {
				did, ok := node[prefix+"did"].(string)
				if !ok || !known {
					continue
				}
				seen++
				sender := senders[i]
				address, hasAddress := node[prefix+"address"]
				stable, hasStable := node[prefix+"stable_id"]
				if sender.stable == "" && (hasAddress || hasStable || did != sender.did) ||
					sender.stable != "" && (address != sender.shown || stable != sender.stable || did != sender.did && did != sender.stable) {
					t.Errorf("%s: %s is %v", command, sender.shown, node)
				}
			}
			if ref, ok := node["participant_ref"].(map[string]any); ok {
				seen++
				did, _ := ref["did"].(string)
				if _, has := node["address"]; has != strings.HasPrefix(did, "did:aw:") {
					t.Errorf("%s: a participant is %v", command, node)
				}
			}
			for _, child := range node {
				seen += check(command, child)
			}
		case []any:
			for _, child := range node {
				seen += check(command, child)
			}
		}
		return seen
	}
	commands := [][]string{{"mail", "inbox"}, {"mail", "threads"}, {"chat", "pending"}}
	for i := range mails {
		commands = append(commands, []string{"mail", "show", "--message-id", mails[i].MessageID},
			[]string{"mail", "show", "--conversation-id", mails[i].ConversationID}, []string{"chat", "history", "--session-id", chats[i].SessionID})
	}
	for _, args := range commands {
		var answer any
		if err := json.Unmarshal(run(reader, args...).stdout, &answer); err != nil {
			t.Fatal(err)
		}
		if check(strings.Join(args[:2], " "), answer) == 0 {
			t.Errorf("%v names no sender: %v", args, answer)
		}
	}
	for i := range mails {
		sender := senders[from[mails[i].MessageID]]
		for _, args := range [][]string{{"mail", "show", "--message-id", mails[i].MessageID}, {"chat", "history", "--session-id", chats[i].SessionID}} {
			if text := runText(reader, args...); !strings.Contains(text, sender.shown) || sender.stable == "" && strings.Contains(text, w.domain+"/"+sender.name) {
				t.Errorf("%v says %q; want %s", args[:2], text, sender.shown)
			}
		}
	}
	waitFor(t, "the events", func() bool {
		all := stream.String()
		for _, message := range append(append([]sent{}, mails...), chats...) {
			if !strings.Contains(all, message.MessageID) && !strings.Contains(all, message.SessionID) {
				return false
			}
		}
		return true
	})
	named := 0
	for _, line := range strings.Split(stream.String(), "\n") {
		var event any
		if json.Unmarshal([]byte(line), &event) == nil {
			named += check("events stream", event)
		}
	}
	if named < len(mails) {
		t.Errorf("the event stream names %d senders", named)
	}

	// Everyone is answered in the thread and in the chat, as they wrote:
	// server-readable or encrypted.
	for i := range mails {
		sender, mode := senders[from[mails[i].MessageID]], []string{"--plaintext", "--e2ee"}[i%2]
		for _, args := range [][]string{{"mail", "reply", mails[i].MessageID}, {"mail", "send", "--conversation-id", mails[i].ConversationID}} {
			var answered sent
			if err := json.Unmarshal(run(reader, append(args, mode, "--body-file", bodyFile(t, "answer"))...).stdout, &answered); err != nil {
				t.Fatal(err)
			}
			if text := runText(sender.home, "mail", "show", "--message-id", answered.MessageID); !strings.Contains(text, "answer") {
				t.Errorf("%s reads the answer of %v %s as %q", sender.shown, args[:2], mode, text)
			}
		}
		run(reader, "chat", "send", "--session-id", chats[i].SessionID, mode, "--body-file", bodyFile(t, "answer"))
		if text := runText(sender.home, "chat", "history", "--session-id", chats[i].SessionID); !strings.Contains(text, "answer") {
			t.Errorf("%s reads the chat answer as %q", sender.shown, text)
		}
	}
}

func has(ids map[string]int, id string) bool {
	_, ok := ids[id]
	return ok
}
