package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A command that sends more than one mail, whose first went: what stops the
// rest never says that nothing was sent, nor to send it again, which would
// open a second thread. It names the thread, what is missing and the command
// that sends only that, and that command does. The rest is stopped by the read
// of who the thread is with, and by the service's own refusal, whose words are
// those of a send of its own. The command is run as printed, by somebody whose
// own mailbox is another agent's.
func TestAMailWhoseFirstHalfWentIsNeverCalledUnsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	proxy := &idProxy{mount: "/api"}
	origin := strings.Replace(eventsProxyServing(t, proxy.serve), "127.0.0.1", "localhost", 1)
	h := newHelperWorldBehind(t, ctx, func(listener string) { proxy.backend = strings.TrimSuffix(listener, "/api") }, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+origin)
	t.Cleanup(withTeamServiceResolver(h.w.op.stack.TXTResolver()))
	w := taskWorld{helperWorld: h, to: h.w.person.Person.StableID}
	apart := &secondApart{}
	agent := apart.runs(w.agent)
	parent := agent("send", "--to-did", w.to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID
	other, _ := h.newSeat("other")
	printed := func(args ...string) commandRun {
		t.Helper()
		t.Setenv("AWEB_IDENTITY_HOME", other.Root)
		defer t.Setenv("AWEB_IDENTITY_HOME", "")
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"mail"}, args...), "--json"), &stdout, &stderr)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	into := []string{"send", "--conversation-id", "THREAD"}
	command := regexp.MustCompile(`(?m)^  aweb mail ((?:send|ask) .*)$`)

	send := []string{"send", "--to-did", w.to, "--subject", "Child", "--body", "The mail."}
	ask := []string{"ask", "--subject", "Child", "--body", "The mail.", "--choice", "Yes", "--choice", "No, wait"}
	stops := map[string]func(p *idProxy){
		"the read of who is in it": func(p *idProxy) {
			p.before = func(r *http.Request, path string) {
				if r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/conversations/") {
					panic(http.ErrAbortHandler)
				}
			}
		},
		"the service's refusal": func(p *idProxy) { p.refusal, p.refusalStatus = noRegistryAnswer, http.StatusServiceUnavailable },
	}
	for name, c := range map[string]struct {
		args    []string
		after   int // the mails that go before the rest is stopped
		missing string
		holds   []string // the thread, once the missing part is sent
		// commands is how many send it, when more than one.
		commands int
	}{
		"send --parent":                      {append(slices.Clone(send), "--parent", parent), 1, "the mail", []string{"parent: " + parent, "The mail."}, 0},
		"send --parent none":                 {append(slices.Clone(send), "--parent", "none"), 1, "the parent line", []string{"The mail.", "parent: none"}, 0},
		"send --task":                        {append(slices.Clone(send), "--task", "a-task"), 1, "the task line", []string{"The mail.", "task: a-task"}, 0},
		"send --parent none --task":          {append(slices.Clone(send), "--parent", "none", "--task", "a-task"), 1, "the parent line, the task line", []string{"The mail.", "parent: none", "task: a-task"}, 2},
		"send --parent --task":               {append(slices.Clone(send), "--parent", parent, "--task", "a-task"), 1, "the task line, the mail", []string{"parent: " + parent, "task: a-task", "The mail."}, 0},
		"send --parent --task, two mails in": {append(slices.Clone(send), "--parent", parent, "--task", "a-task"), 2, "the mail", []string{"parent: " + parent, "task: a-task", "The mail."}, 0},
		"ask --parent":                       {append(slices.Clone(ask), "--parent", parent), 1, "the mail", []string{"parent: " + parent, "The mail."}, 0},
		"into a thread, --parent":            {append(slices.Clone(into), "--parent", parent, "--body", "The mail."), 1, "the parent line", []string{"Old.", "The mail.", "parent: " + parent}, 0},
		"into a thread, --task":              {append(slices.Clone(into), "--task", "a-task", "--priority", "high", "--body", "The mail."), 1, "the mail", []string{"Old.", "task: a-task", "The mail."}, 0},
		"into a thread, lines alone":         {append(slices.Clone(into), "--parent", parent, "--task", "a-task"), 1, "the task line", []string{"Old.", "parent: " + parent, "task: a-task"}, 0},
		"ask --task":                         {append(slices.Clone(ask), "--task", "a-task"), 1, "the task line", []string{"The mail.", "task: a-task"}, 0},
	} {
		for stop, stopped := range stops {
			at := slices.Index(c.args, "THREAD")
			if at > 0 && stop != "the service's refusal" {
				continue // Who is in a thread that exists is read once, before the first mail.
			}
			t.Run(name+", "+stop, func(t *testing.T) {
				args := slices.Clone(c.args)
				if at > 0 {
					args[at] = agent("send", "--to-did", w.to, "--subject", "Old", "--body", "Old.").thread(t).ConversationID
				}
				went := 0
				proxy.set(func(p *idProxy) {
					p.hold = func() func() {
						if went++; went == c.after {
							proxy.set(stopped)
						}
						return func() {}
					}
				})
				args = append(args, "--message-id", newMessageID(t))
				run := agent(args...)
				proxy.set(func(p *idProxy) { p.hold, p.before, p.refusal, p.refusalStatus = nil, nil, "", 0 })
				var failed cliErrorEnvelope
				if err := json.Unmarshal(run.stdout, &failed); err != nil || run.exit == 0 || went != c.after {
					t.Fatalf("exit %d, %d mails went; %s %s", run.exit, went, run.stdout, run.stderr)
				}
				said := failed.Error.Message
				lower := strings.ToLower(said)
				if strings.Contains(lower, "nothing was sent") || strings.Contains(lower, "send it again") || !strings.Contains(said, "not sent: "+c.missing+". ") {
					t.Fatalf("a person is told %q", said)
				}
				// The commands as printed: one, or one for each line when one
				// cannot give their IDs.
				found := command.FindAllStringSubmatch(said, -1)
				if len(found) != max(c.commands, 1) {
					t.Fatalf("%d commands send the rest: %q", len(found), said)
				}
				thread := ""
				for _, line := range found {
					if strings.Contains(line[1], "--body-file") != strings.HasSuffix(c.missing, "the mail") || strings.Contains(line[1], "--priority high") != slices.Contains(c.args, "high") {
						t.Fatalf("missing %s: %q", c.missing, line[1])
					}
					words, err := shellWords(strings.Replace(line[1], "--body-file FILE", "--body 'The mail.'", 1))
					if err != nil {
						t.Fatal(err)
					}
					thread = words[slices.Index(words, "--conversation-id")+1]
					if rest := apart.runs(printed)(words...); rest.exit != 0 {
						t.Fatalf("%q: exit %d; %s %s", line[1], rest.exit, rest.stdout, rest.stderr)
					}
				}
				if !strings.Contains(strings.SplitN(said, ";", 2)[0], thread) {
					t.Fatalf("the thread %s is not named first: %q", thread, said)
				}
				// The first command again, whose ID names each of its mails,
				// finds them all there.
				if again := agent(args...); again.exit != 0 {
					t.Fatalf("the first command again: exit %d; %s %s", again.exit, again.stdout, again.stderr)
				}
				got := w.bodies(t, thread)
				for i := range got {
					got[i], _, _ = strings.Cut(got[i], "\n\n1. Yes\n2. No, wait\n")
				}
				if !slices.Equal(got, c.holds) {
					t.Fatalf("the thread holds %q, want %q", got, c.holds)
				}
			})
		}
	}
}

// The rest of an encrypted command stays encrypted: the command for it asks for
// that by name, also where the thread does not say.
func TestTheRestOfAnEncryptedMailStaysEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w.teamWorld, "alice")
	_, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")
	stopAfterOne := func(p *idProxy) {
		p.hold = func() func() {
			w.proxy.set(func(p *idProxy) { p.refusal, p.refusalStatus = noRegistryAnswer, http.StatusServiceUnavailable })
			return func() {}
		}
	}
	for flag, mode := range map[string]string{"--e2ee": awid.ContentModeEncryptedV2, "--plaintext": ""} {
		w.proxy.set(stopAfterOne)
		run := w.mail(t, alice, "send", "--to", "bob", flag, "--subject", "Sealed", "--body", "secret", "--task", "a-task")
		w.proxy.set(func(p *idProxy) { p.hold, p.refusal, p.refusalStatus = nil, "", 0 })
		var failed cliErrorEnvelope
		if err := json.Unmarshal(run.stdout, &failed); err != nil || !strings.Contains(failed.Error.Message, "not sent: the task line. ") {
			t.Fatalf("%s: exit %d; %s %s", flag, run.exit, run.stdout, run.stderr)
		}
		_, rest, _ := strings.Cut(failed.Error.Message, "\n  aweb mail ")
		rest, _, _ = strings.Cut(rest, "\n")
		if !strings.Contains(rest, " "+flag+" ") {
			t.Fatalf("%s is lost: %q", flag, rest)
		}
		words, err := shellWords(rest)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := idAnswer(t, w.mail(t, alice, words...))["message_id"].(string)
		if got := received(t, ctx, bob, id); got.Body != "task: a-task" || mode != "" && got.ContentMode != mode || mode == "" && got.ContentMode == awid.ContentModeEncryptedV2 {
			t.Fatalf("%s: the rest came as %q in mode %q", flag, got.Body, got.ContentMode)
		}
	}
}
