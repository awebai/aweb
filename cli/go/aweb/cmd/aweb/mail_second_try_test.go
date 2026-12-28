package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// restartsBetweenTries lets the service store the next send and lose its
// answer, as when it restarts, and has it cold and without its registry before
// the client tries again. tried is how often the client did, gives the registry
// back, and waits until the service has read each feed anew, which feeds says:
// it trusts a view for 30 seconds, and one from before the outage can end between
// a client's read and its send, whose first try is then refused and not stored.
func restartsBetweenTries(t *testing.T, proxy *idProxy, stack realStack, away string, feeds registryRequests) (tried func() int) {
	t.Helper()
	tries, back := 0, func() {}
	proxy.set(func(p *idProxy) {
		p.lose = 1
		p.before = func(r *http.Request, path string) {
			if r.Method == http.MethodPost && (path == "/v1/messages" || idProxyChat.MatchString(path)) {
				if tries++; tries == 2 {
					back = coldService(t, stack, away, "refused")
				}
			}
		}
	})
	return func() int {
		t.Helper()
		proxy.set(func(p *idProxy) { p.before = nil })
		before := feeds.feedHeads(t)
		back()
		untilHeads(t, feeds, before)
		return tries
	}
}

// untilHeads waits until the service has applied a complete head of each feed
// in before, by its issuer, beyond those counted there.
func untilHeads(t *testing.T, feeds registryRequests, before map[string]int) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		now, waits := feeds.feedHeads(t), ""
		for issuer, count := range before {
			if now[issuer] <= count {
				waits = issuer
			}
		}
		if waits == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service has not read the feed of %s anew", waits)
		}
	}
}

// What the tests wait by: while the registry answers each read with a failure,
// the service reads on and applies no head, and once it is back it does.
func TestAFailedReadOfAFeedIsNoHead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	away := filepath.Join(t.TempDir(), "away")
	feeds := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+feeds.receipts, "AW_COMMAND_REGISTRY_AWAY_FILE="+away)
	begun := feeds.feedHeads(t)
	if len(begun) == 0 {
		t.Fatal("the service has read no feed")
	}
	for _, how := range []string{"unavailable", "refused"} {
		back := loseRegistry(t, away, how)
		// A read under way may still end; then the feed is asked once a second.
		time.Sleep(2 * time.Second)
		during := feeds.feedHeads(t)
		time.Sleep(4 * time.Second)
		if after := feeds.feedHeads(t); !maps.Equal(after, during) {
			t.Fatalf("%s: heads while the registry is away: %v, then %v", how, during, after)
		}
		back()
		untilHeads(t, feeds, during)
	}
}

func saysThatItIsNotKnown(t *testing.T, what string, r commandRun) {
	t.Helper()
	var failed cliErrorEnvelope
	said := string(r.stdout) + string(r.stderr)
	if err := json.Unmarshal(r.stdout, &failed); err != nil || r.exit != exitUnknownOutcome || failed.Error.Code != unknownOutcomeCode ||
		strings.Contains(strings.ToLower(said), "nothing was sent") {
		t.Errorf("%s, whose first try is stored: exit %d; %s", what, r.exit, said)
	}
}

// The client tries a send again by itself when no answer came. What the service
// refuses then says nothing of the first try, which may be stored: the client
// reads the mail by its ID, and where it cannot, says that it is not known. The
// same send under its ID makes no second mail.
func TestARefusedSecondTryDoesNotSayThatNothingWasSent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	away := filepath.Join(t.TempDir(), "away")
	feeds := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	proxy, thread, _, asFounder, run := syncBehindIDProxy(t, ctx, "AW_COMMAND_REGISTRY_AWAY_FILE="+away, "AW_COMMAND_HTTP_RECEIPTS="+feeds.receipts)
	stack := proxy.world.stack
	stored := func(body string) string {
		t.Helper()
		return stackSQL(t, ctx, stack, "SELECT count(*) FROM aweb.messages WHERE body = :'body';", "body="+body)
	}
	command := func(body string, more ...string) []string {
		return append(append([]string{"mail", "send", "--conversation-id", thread, "--body", body}, more...), asFounder...)
	}
	readable := func(yes bool) { proxy.set(func(p *idProxy) { p.failReads = !yes }) }
	for body, more := range map[string][]string{"By no ID": nil, "By an ID": {"--message-id", newMessageID(t)}} {
		for _, read := range []bool{true, false} {
			body := fmt.Sprintf("%s, read %v", body, read)
			if more != nil {
				more = []string{"--message-id", newMessageID(t)}
			}
			readable(read)
			tried := restartsBetweenTries(t, proxy, stack, away, feeds)
			r := run(command(body, more...)...)
			if tries := tried(); tries < 2 || stored(body) != "1" {
				t.Fatalf("%s: %d tries, %s stored; %s", body, tries, stored(body), r.stderr)
			}
			if !read {
				saysThatItIsNotKnown(t, body, r)
			} else if answer := idAnswer(t, r); answer["result"] != resultSentBefore {
				t.Errorf("%s: %v", body, answer)
			}
		}
	}

	sync := startMailSync(t, asFounder...)
	sync.limit = outageAnswerLimit
	sync.until("synced line", lineIs("synced"))
	op, err := json.Marshal(syncOp{Op: "send", ID: "once", ConversationID: thread, Body: "By sync", MessageID: newMessageID(t)})
	if err != nil {
		t.Fatal(err)
	}
	answer := func() map[string]any {
		t.Helper()
		sync.write(string(op))
		lines := sync.until("the answer", func(line map[string]any) bool {
			return (line["type"] == "sent" || line["type"] == "error") && line["id"] == "once"
		})
		return lines[len(lines)-1]
	}
	tried := restartsBetweenTries(t, proxy, stack, away, feeds)
	line := answer()
	readable(true)
	if tries := tried(); tries < 2 || line["type"] != "error" || line["code"] != syncUnknownOutcome {
		t.Errorf("mail sync, %d tries: %v", tries, line)
	}
	// The service reads the registry's feed again before it takes a send.
	apart := &secondApart{}
	for line = answer(); line["code"] == syncUnknownOutcome && ctx.Err() == nil; line = answer() {
		apart.wait()
		apart.done()
	}
	if line["type"] != "sent" || line["result"] != resultSentBefore || stored("By sync") != "1" {
		t.Errorf("mail sync, the same send again: %v", line)
	}
}

// A send that the service stored, and no try of which got an answer, is not a
// failed one. The client reads the mail by its ID, and where nothing can be read
// says that it is not known: also of a thread's first mail, which it sends once.
func TestASendWithoutAnAnswerIsLookedUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	proxy, thread, _, asFounder, run := syncBehindIDProxy(t, ctx)
	send := func(body string, to ...string) commandRun {
		return run(append(append([]string{"mail", "send", "--body", body}, to...), asFounder...)...)
	}
	stored := func(body string) string {
		t.Helper()
		return stackSQL(t, ctx, proxy.world.stack, "SELECT count(*) FROM aweb.messages WHERE body = :'body';", "body="+body)
	}
	for what, to := range map[string][]string{"a new thread": {"--to", "bob", "--subject", "New"}, "a known one": {"--conversation-id", thread}} {
		for _, as := range []string{"", "502", "cut"} {
			for _, read := range []bool{true, false} {
				body, tries := fmt.Sprintf("To %s, %q, read %v", what, as, read), 0
				proxy.set(func(p *idProxy) {
					p.lose, p.loseAs, p.failReads = 1, as, !read
					// Whatever comes after the first try finds nobody.
					p.before = func(r *http.Request, path string) {
						if r.Method == http.MethodPost && path == "/v1/messages" {
							if tries++; tries > 1 {
								panic(http.ErrAbortHandler)
							}
						}
					}
				})
				r := send(body, to...)
				proxy.set(func(p *idProxy) { p.lose, p.loseAs, p.failReads, p.before = 0, "", false, nil })
				if stored(body) != "1" {
					t.Fatalf("%s: %s stored after %d tries; %s", body, stored(body), tries, r.stderr)
				}
				if !read {
					saysThatItIsNotKnown(t, body, r)
				} else if answer := idAnswer(t, r); r.exit != 0 || answer["result"] != resultSentBefore {
					t.Errorf("%s: exit %d; %v", body, r.exit, answer)
				}
			}
		}
	}
}

// A command that sends a line beside its mail names the mail's ID when an answer
// is lost, whichever of the two it was: the same command again under that ID makes
// one thread with one mail.
func TestALostAnswerNamesTheMailAndNotItsLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	proxy := &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, proxy.serve)
	start := newPersonTeamWorldBehind(t, ctx, false, func(listener string) { proxy.backend = strings.TrimSuffix(listener, "/api") }, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	w, agent, _, _ := personAndHelperIn(t, ctx, start)
	to := w.person.Person.StableID
	thread := agent("send", "--to-did", to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID
	count := func(query string, vars ...string) string {
		t.Helper()
		return stackSQL(t, ctx, w.op.stack, query, vars...)
	}
	for what, args := range map[string][]string{
		"mail send --parent": {"send", "--to-did", to, "--subject", "Child", "--parent", thread, "--body"},
		"mail ask --parent":  {"ask", "--subject", "Question", "--choice", "Yes", "--parent", thread, "--body"},
		"mail send --task":   {"send", "--conversation-id", thread, "--task", "the-task", "--body"},
	} {
		for nth := 1; nth <= 2; nth++ {
			body, sends := fmt.Sprintf("%s, answer %d", what, nth), 0
			threads := count("SELECT count(*) FROM aweb.conversations;")
			proxy.set(func(p *idProxy) {
				p.failReads, p.loseAs = true, "502"
				if nth == 1 {
					p.lose = 1
				}
				p.before = func(r *http.Request, path string) {
					if r.Method == http.MethodPost && path == "/v1/messages" {
						if sends++; sends == nth-1 {
							p.set(func(p *idProxy) { p.lose = 1 }) // The next one's.
						}
					}
				}
			})
			command := append(append([]string{}, args...), body)
			lost := agent(command...)
			proxy.set(func(p *idProxy) { p.lose, p.loseAs, p.failReads, p.before = 0, "", false, nil })
			saysThatItIsNotKnown(t, body, lost)
			id, _ := idAnswer(t, lost)["message_id"].(string)
			// A person reads that ID in the text, and no line's, whose own would
			// make a second thread.
			var failed cliErrorEnvelope
			_ = json.Unmarshal(lost.stdout, &failed)
			said := failed.Error.Message
			if id == "" || !strings.Contains(said, id) || strings.Contains(said, parentLineMessageID(id)) || strings.Contains(said, taskLineMessageID(id)) {
				t.Fatalf("%s: a person is told %q, and the mail is %s", body, said, id)
			}
			if nth == 1 {
				// The rest is run as the text says it, with the ID read there.
				_, told, found := strings.Cut(said, "Run the whole command again with --message-id ")
				if id, _, _ = strings.Cut(told, ":"); !found || id == "" {
					t.Fatalf("%s: a person is told %q", body, said)
				}
			}
			if again := agent(append(command, "--message-id", id)...); again.exit != 0 {
				t.Fatalf("%s, again under %q: exit %d; %s %s", body, id, again.exit, again.stdout, again.stderr)
			}
			if stored := count("SELECT count(*) FROM aweb.messages WHERE body LIKE :'body' || '%' AND message_id::text = :'id';", "body="+body, "id="+id); stored != "1" {
				t.Errorf("%s: %s mails under the ID that it named", body, stored)
			}
			if lines := count("SELECT count(*) FROM aweb.messages WHERE message_id::text IN (:'parent', :'task');", "parent="+parentLineMessageID(id), "task="+taskLineMessageID(id)); lines != "1" {
				t.Errorf("%s: its line is stored %s times", body, lines)
			}
			if all := count("SELECT count(*) FROM aweb.messages WHERE body LIKE :'body' || '%';", "body="+body); all != "1" {
				t.Errorf("%s: %s mails", body, all)
			}
			want := map[bool]int{true: 1, false: 0}[!strings.Contains(what, "--task")]
			if before, _ := strconv.Atoi(threads); count("SELECT count(*) FROM aweb.conversations;") != strconv.Itoa(before+want) {
				t.Errorf("%s: %s threads after %s, want %d more", body, count("SELECT count(*) FROM aweb.conversations;"), threads, want)
			}
		}
	}
}

func TestARefusedSecondTryOfAChatDoesNotSayThatNothingWasSent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	away := filepath.Join(t.TempDir(), "away")
	proxy := &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, proxy.serve)
	feeds := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	w := newTeamWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+feeds.receipts, "AW_COMMAND_REGISTRY_AWAY_FILE="+away, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	keyedMember(t, ctx, w, "bob")
	tried := restartsBetweenTries(t, proxy, w.stack, away, feeds)
	r := runCommandLine(t, w.stack.TXTResolver(), alice.Root, "--team", w.teamID, "chat", "send-and-leave", "bob", "Hello", "--start-conversation", "--json")
	if tries, stored := tried(), stackSQL(t, ctx, w.stack, "SELECT count(*) FROM aweb.chat_messages;"); tries < 2 || stored != "1" {
		t.Fatalf("%d tries, %s stored; %s", tries, stored, r.stderr)
	}
	saysThatItIsNotKnown(t, "a chat", r)
}
