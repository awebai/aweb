package main

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// A command that sends more than one mail, whose first went: what stops the
// rest never says that nothing was sent, nor to send it again, which would
// open a second thread. It names the thread, what is missing and the command
// that sends only that, and that command does. The rest is stopped by the read
// of who the thread is with, and by the service's own refusal, whose words are
// those of a send of its own.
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
	}{
		"send --parent":                      {append(slices.Clone(send), "--parent", parent), 1, "the mail", []string{"parent: " + parent, "The mail."}},
		"send --parent none":                 {append(slices.Clone(send), "--parent", "none"), 1, "the parent line", []string{"The mail.", "parent: none"}},
		"send --task":                        {append(slices.Clone(send), "--task", "a-task"), 1, "the task line", []string{"The mail.", "task: a-task"}},
		"send --parent --task":               {append(slices.Clone(send), "--parent", parent, "--task", "a-task"), 1, "the task line, the mail", []string{"parent: " + parent, "task: a-task", "The mail."}},
		"send --parent --task, two mails in": {append(slices.Clone(send), "--parent", parent, "--task", "a-task"), 2, "the mail", []string{"parent: " + parent, "task: a-task", "The mail."}},
		"ask --parent":                       {append(slices.Clone(ask), "--parent", parent), 1, "the mail", []string{"parent: " + parent, "The mail."}},
		"ask --task":                         {append(slices.Clone(ask), "--task", "a-task"), 1, "the task line", []string{"The mail.", "task: a-task"}},
	} {
		for stop, stopped := range stops {
			t.Run(name+", "+stop, func(t *testing.T) {
				went := 0
				proxy.set(func(p *idProxy) {
					p.hold = func() func() {
						if went++; went == c.after {
							proxy.set(stopped)
						}
						return func() {}
					}
				})
				run := agent(c.args...)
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
				found := command.FindStringSubmatch(said)
				if found == nil {
					t.Fatalf("no command sends the rest: %q", said)
				}
				words, err := shellWords(strings.Replace(found[1], "--body-file FILE", "--body 'The mail.'", 1))
				if err != nil {
					t.Fatal(err)
				}
				thread := words[slices.Index(words, "--conversation-id")+1]
				if !strings.Contains(strings.SplitN(said, ";", 2)[0], thread) {
					t.Fatalf("the thread %s is not named first: %q", thread, said)
				}
				if rest := agent(words...); rest.exit != 0 {
					t.Fatalf("%q: exit %d; %s %s", found[1], rest.exit, rest.stdout, rest.stderr)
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
