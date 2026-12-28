package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The parent line's ID is the name-based UUID of "parent" in the namespace
// of the mail's ID, as Python's uuid.uuid5 makes it: fixed, so a retry
// writes no second parent line.
func TestParentLineMessageIDIsUUID5OfTheMessageID(t *testing.T) {
	// python3 -c 'import uuid; print(uuid.uuid5(uuid.UUID("6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"), "parent"))'
	if got := parentLineMessageID("6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"); got != "6a64c530-3021-5c1e-b53b-e2def7bd6c2b" {
		t.Fatalf("parent line ID %s", got)
	}
	if !conversationUUID.MatchString(parentLineMessageID("00000000-0000-4000-8000-000000000000")) {
		t.Fatal("the parent line ID is not in the form aweb prints")
	}
}

// --message-id in another form than aweb prints is refused before any
// request, by every command that takes it.
func TestMessageIDInAnotherFormIsRefusedBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	uuid := "6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"
	for _, bad := range []string{strings.ToUpper(uuid), "m-1", uuid + "0", "{" + uuid + "}", ""} {
		for name, args := range map[string][]string{
			"send":     {"mail", "send", "--to", "bob", "--subject", "Plans", "--body", "What next?"},
			"reply":    {"mail", "reply", uuid, "--body", "Yes"},
			"ask":      {"mail", "ask", "--subject", "Plans", "--choice", "Yes", "--body", "Go?"},
			"answer":   {"mail", "answer", uuid, "1"},
			"answered": {"mail", "answered", uuid, "--by", uuid},
		} {
			run := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, append(args, "--message-id", bad, "--json")...)
			if run.exit != 2 || !strings.Contains(string(run.stdout), "--message-id must be a lowercase UUID") {
				t.Fatalf("%s --message-id %q: exit %d; stdout=%s stderr=%s", name, bad, run.exit, run.stdout, run.stderr)
			}
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// idProxy stands before the service, at its public origin. It passes every
// request on, and can lose the answer of a send, leave a send unanswered,
// fail the read of a message by its ID, answer a send itself, or say that a
// conversation holds more mails than its page.
type idProxy struct {
	// mount is the service's path prefix, and backend its listener.
	mount, backend string
	mu             sync.Mutex
	// lose is how many of the next sends are passed on and get no answer.
	lose int
	// loseAs is what comes in place of a lost answer: "" for none, "502" for a
	// proxy's own, or "cut" for the answer's beginning.
	loseAs string
	// unanswered sends are not passed on, and get no answer.
	unanswered bool
	// failReads answers each read of a message by its ID with a 500.
	failReads bool
	// failPath, when set, answers each read of a path that begins with it with
	// a 500.
	failPath string
	// refusal, when set, answers each send with this body, and the status
	// refusalStatus (409 when it is 0).
	refusal       string
	refusalStatus int
	// world is the one the proxy stands in (syncBehindIDProxy).
	world foundedWorld
	// long answers each read of a conversation as one that holds more mails
	// than the page has, as the service answers for a thread of more than 500,
	// from a server that does not say whether the conversation holds an
	// encrypted mail.
	long bool
	// sends are the bodies of the sends that reached the proxy.
	sends [][]byte
	// hold, when set, is told each send that the service has answered, and
	// keeps the answer until the function that it gives returns.
	hold func() (answer func())
	// before, when set, is called with each request before it is passed on.
	before func(r *http.Request, path string)
	// clientEnv is what a client that is a process of its own needs in its
	// environment to reach the service.
	clientEnv []string
	// encryptionReads counts the reads that awid.MailConversationEncryption
	// makes first: one row, with the server's `encrypted` field.
	encryptionReads int
}

var idProxyRead = regexp.MustCompile(`^/v1/messages/[0-9a-f-]{36}$`)

var idProxyChat = regexp.MustCompile(`^/v1/chat/sessions(/[0-9a-f-]{36}/messages)?$`)

func (p *idProxy) set(change func(p *idProxy)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

func (p *idProxy) sent() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.sends...)
}

// readsOfEncryption is how many reads of a conversation's encryption reached
// the proxy since the last call.
func (p *idProxy) readsOfEncryption() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	reads := p.encryptionReads
	p.encryptionReads = 0
	return reads
}

func (p *idProxy) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, p.mount)
	send := r.Method == http.MethodPost && (path == "/v1/messages" || idProxyChat.MatchString(path))
	read := r.Method == http.MethodGet && idProxyRead.MatchString(path)
	p.mu.Lock()
	lose, unanswered, failReads, refusal, refusalStatus := false, p.unanswered, p.failReads, p.refusal, p.refusalStatus
	failPath := r.Method == http.MethodGet && p.failPath != "" && strings.HasPrefix(path, p.failPath)
	hold, before, loseAs := p.hold, p.before, p.loseAs
	long := p.long && r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/messages/conversations/")
	if r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/messages/conversations/") && r.URL.RawQuery == "order=desc&limit=1" {
		p.encryptionReads++
	}
	if send {
		p.sends = append(p.sends, plainBody(r, body))
		if p.lose > 0 && !unanswered && refusal == "" {
			p.lose--
			lose = true
		}
	}
	p.mu.Unlock()
	if before != nil {
		before(r, path)
	}
	hangUp := func() {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = conn.Close()
		}
	}
	switch {
	case send && unanswered:
		hangUp()
		return
	case send && refusal != "":
		if refusalStatus == 0 {
			refusalStatus = http.StatusConflict
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(refusalStatus)
		_, _ = io.WriteString(w, refusal)
		return
	case read && failReads, failPath:
		http.Error(w, `{"detail":"the read failed"}`, http.StatusInternalServerError)
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), r.Method, p.backend+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	request.Header = r.Header.Clone()
	if long {
		// The transport's own compression, which it undoes.
		request.Header.Del("Accept-Encoding")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	if send && hold != nil {
		hold()()
	}
	if lose {
		// The service stored the mail; its answer is lost on the way back.
		stored, _ := io.ReadAll(response.Body)
		switch loseAs {
		case "502":
			http.Error(w, "<html>Bad Gateway</html>", http.StatusBadGateway)
		case "cut":
			w.Header().Set("Content-Length", strconv.Itoa(len(stored)))
			_, _ = w.Write(stored[:len(stored)/2])
		default:
			hangUp()
		}
		return
	}
	if long {
		var page map[string]any
		if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		page["has_more"] = true
		// A server of before the conversation's `encrypted` field, which
		// leaves the client its page to read.
		delete(page, "encrypted")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(response.StatusCode)
		_ = json.NewEncoder(w).Encode(page)
		return
	}
	for name, values := range response.Header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	// An event stream's answer goes on as it comes.
	flusher, _ := w.(http.Flusher)
	buffer := make([]byte, 16*1024)
	for {
		n, err := response.Body.Read(buffer)
		if n > 0 {
			if _, werr := w.Write(buffer[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// plainBody is a request's body, unzipped when the client zipped it.
func plainBody(r *http.Request, body []byte) []byte {
	if r.Header.Get("Content-Encoding") != "gzip" {
		return body
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return body
	}
	plain, err := io.ReadAll(unzipped)
	if err != nil {
		return body
	}
	return plain
}

// secondApart keeps the runs that it wraps a second apart. The signed
// timestamp of a plain mail has whole seconds, so a repeat in the same second
// is the same signed bytes, which the service answers as it answered the
// first send (an exact replay). Each wrapped run signs in a later second
// than the run before it, as a real retry does.
type secondApart struct{ last time.Time }

func (s *secondApart) wait() {
	if !s.last.IsZero() {
		time.Sleep(time.Until(s.last.Truncate(time.Second).Add(time.Second)))
	}
}

func (s *secondApart) done() { s.last = time.Now() }

func (s *secondApart) runs(run func(...string) commandRun) func(...string) commandRun {
	return func(args ...string) commandRun {
		s.wait()
		defer s.done()
		return run(args...)
	}
}

// idWorld is a team on the real service, behind an idProxy, with connected
// members.
type idWorld struct {
	*teamWorld
	proxy *idProxy
	apart *secondApart
}

func newIDWorld(t *testing.T, ctx context.Context) idWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	proxy := &idProxy{mount: "/mount"}
	origin := eventsProxyServing(t, proxy.serve)
	w := newTeamWorld(t, ctx, "AW_COMMAND_SERVER_MOUNT=/mount", "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+origin)
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/mount")
	return idWorld{teamWorld: w, proxy: proxy, apart: &secondApart{}}
}

// mail runs `aweb mail` as home, with --json, a second after the last run.
func (w idWorld) mail(t *testing.T, home standinghome.Home, args ...string) commandRun {
	t.Helper()
	return w.apart.runs(func(args ...string) commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), home.Root, append([]string{"--team", w.teamID, "mail"}, args...)...)
	})(args...)
}

// idAnswer is a run's JSON answer.
func idAnswer(t *testing.T, run commandRun) map[string]any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		t.Fatalf("exit %d: stdout %q: %v; stderr %s", run.exit, run.stdout, err, run.stderr)
	}
	return answer
}

// result checks that run made result, with exit 0, and returns its answer.
func result(t *testing.T, run commandRun, want, messageID string) map[string]any {
	t.Helper()
	answer := idAnswer(t, run)
	if run.exit != 0 || answer["result"] != want || answer["message_id"] != messageID {
		t.Fatalf("exit %d, answer %s; want result %s for %s; stderr %s", run.exit, run.stdout, want, messageID, run.stderr)
	}
	return answer
}

// failure checks that run's result is want (conflict or unknown), with its
// code and exit status, and returns its answer.
func failure(t *testing.T, run commandRun, want, messageID string) map[string]any {
	t.Helper()
	answer := idAnswer(t, run)
	code, exit := messageIDConflictCode, 2
	if want == resultUnknown {
		code, exit = unknownOutcomeCode, exitUnknownOutcome
	}
	refused, _ := answer["error"].(map[string]any)
	if run.exit != exit || answer["result"] != want || answer["message_id"] != messageID || refused["code"] != code {
		t.Fatalf("exit %d, answer %s; want %s (%s, exit %d) for %s; stderr %s", run.exit, run.stdout, want, code, exit, messageID, run.stderr)
	}
	return answer
}

func newMessageID(t *testing.T) string {
	t.Helper()
	id, err := awid.GenerateUUID4()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// thread is the whole mail of a conversation, as client reads it.
func thread(t *testing.T, ctx context.Context, client *awid.Client, conversationID string) []awid.InboxMessage {
	t.Helper()
	page, err := client.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 500, KeepUndecryptable: true})
	if err != nil {
		t.Fatalf("read conversation %s: %v", conversationID, err)
	}
	return page.Messages
}

// holdsOnce checks that the conversation holds the mail messageID once, and
// count mails in all.
func holdsOnce(t *testing.T, ctx context.Context, client *awid.Client, conversationID, messageID string, count int) {
	t.Helper()
	messages := thread(t, ctx, client, conversationID)
	seen := 0
	for _, m := range messages {
		if m.MessageID == messageID {
			seen++
		}
	}
	if seen != 1 || len(messages) != count {
		t.Fatalf("conversation %s holds %s %d times, and %d mails; want once, and %d", conversationID, messageID, seen, len(messages), count)
	}
}

// threadsTitled counts client's mail threads titled title.
func threadsTitled(t *testing.T, ctx context.Context, client *awid.Client, title string) int {
	t.Helper()
	page, err := client.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: 100, ConversationType: "mail"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, item := range page.Conversations {
		if item.Title == title || item.Subject == title {
			n++
		}
	}
	return n
}

// A new thread under a chosen ID is sent; the same command again was sent
// before, names the thread, and the thread holds the mail once. The same ID
// with another body, subject, recipient or conversation is another message.
// A continuation under a chosen ID is the same. Without --json, each result
// is one plain line.
func TestMailSendUnderAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	_, _, _ = member(t, ctx, w.teamWorld, "carol")
	id := newMessageID(t)
	send := func(args ...string) commandRun {
		return w.mail(t, alice, append([]string{"send"}, args...)...)
	}
	start := []string{"--to", "bob", "--subject", "Plans", "--body", "What next?", "--message-id", id}

	first := result(t, send(start...), resultSent, id)
	conversation, _ := first["conversation_id"].(string)
	if conversation == "" {
		t.Fatalf("the first send names no conversation: %v", first)
	}
	again := result(t, send(start...), resultSentBefore, id)
	if again["conversation_id"] != conversation {
		t.Fatalf("sent before in %v; want %s", again["conversation_id"], conversation)
	}
	holdsOnce(t, ctx, bob, conversation, id, 1)

	var stdout, stderr bytes.Buffer
	w.apart.wait()
	exit := runCLI(append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "send"}, start...), &stdout, &stderr)
	w.apart.done()
	if want := "Sent before: message " + id + " is in conversation " + conversation + " already; nothing was sent again.\n"; exit != 0 || stdout.String() != want {
		t.Fatalf("the plain line: exit %d, %q; want %q; stderr %s", exit, stdout.String(), want, stderr.String())
	}

	for what, args := range map[string][]string{
		"another body":      {"--to", "bob", "--subject", "Plans", "--body", "Something else", "--message-id", id},
		"another subject":   {"--to", "bob", "--subject", "Other plans", "--body", "What next?", "--message-id", id},
		"another recipient": {"--to", "carol", "--subject", "Plans", "--body", "What next?", "--message-id", id},
	} {
		t.Run(what, func(t *testing.T) {
			answer := failure(t, send(args...), resultConflict, id)
			if answer["conversation_id"] != conversation {
				t.Fatalf("the conflict names conversation %v; want the stored one, %s", answer["conversation_id"], conversation)
			}
		})
	}
	holdsOnce(t, ctx, bob, conversation, id, 1)

	// A continuation.
	next := newMessageID(t)
	more := []string{"--conversation-id", conversation, "--body", "And then?", "--message-id", next}
	result(t, send(more...), resultSent, next)
	if answer := result(t, send(more...), resultSentBefore, next); answer["conversation_id"] != conversation {
		t.Fatalf("a continuation sent before: %v", answer)
	}
	holdsOnce(t, ctx, bob, conversation, next, 2)
	other := idAnswer(t, send("--to", "carol", "--subject", "Elsewhere", "--body", "Hello"))["conversation_id"].(string)
	t.Run("another conversation", func(t *testing.T) {
		answer := failure(t, send("--conversation-id", other, "--body", "And then?", "--message-id", next), resultConflict, next)
		if answer["conversation_id"] != conversation {
			t.Fatalf("the conflict names conversation %v; want %s", answer["conversation_id"], conversation)
		}
	})

	stdout.Reset()
	stderr.Reset()
	w.apart.wait()
	exit = runCLI([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--conversation-id", conversation, "--body", "Other words", "--message-id", next}, &stdout, &stderr)
	w.apart.done()
	if exit != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "message ID "+next+" is taken by another message (another body)") || strings.Count(strings.TrimSpace(stderr.String()), "\n") != 0 {
		t.Fatalf("the plain line of a conflict: exit %d, stdout %q, stderr %q", exit, stdout.String(), stderr.String())
	}
}

// A new thread whose first send's answer is lost: the send cannot tell
// (unknown, exit 75), and the same command again was sent before, in the one
// thread that the first send opened. A continuation that the service never
// answers is unknown in its conversation; sent again when the service
// answers, it is sent once. A read by ID that fails after the ID is refused
// as taken cannot tell either.
func TestMailSendUnderAMessageIDWhenTheAnswerIsLost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	id := newMessageID(t)
	start := []string{"send", "--to", "bob", "--subject", "Lost answer", "--body", "Are you there?", "--message-id", id}

	w.proxy.set(func(p *idProxy) { p.lose, p.failReads = 1, true })
	lost := failure(t, w.mail(t, alice, start...), resultUnknown, id)
	w.proxy.set(func(p *idProxy) { p.failReads = false })
	if _, named := lost["conversation_id"]; named {
		t.Fatalf("a new thread's unknown send names a conversation: %v", lost)
	}
	again := result(t, w.mail(t, alice, start...), resultSentBefore, id)
	conversation, _ := again["conversation_id"].(string)
	if conversation == "" {
		t.Fatalf("sent before names no conversation: %v", again)
	}
	holdsOnce(t, ctx, bob, conversation, id, 1)
	if n := threadsTitled(t, ctx, bob, "Lost answer"); n != 1 {
		t.Fatalf("bob has %d threads titled %q; want 1", n, "Lost answer")
	}

	next := newMessageID(t)
	more := []string{"send", "--conversation-id", conversation, "--body", "Still there?", "--message-id", next}
	w.proxy.set(func(p *idProxy) { p.unanswered = true })
	unanswered := failure(t, w.mail(t, alice, more...), resultUnknown, next)
	if unanswered["conversation_id"] != conversation {
		t.Fatalf("a continuation's unknown send names %v; want %s", unanswered["conversation_id"], conversation)
	}
	w.proxy.set(func(p *idProxy) { p.unanswered = false })
	result(t, w.mail(t, alice, more...), resultSent, next)
	holdsOnce(t, ctx, bob, conversation, next, 2)

	w.proxy.set(func(p *idProxy) { p.failReads = true })
	failure(t, w.mail(t, alice, more...), resultUnknown, next)
	w.proxy.set(func(p *idProxy) { p.failReads = false })
	result(t, w.mail(t, alice, more...), resultSentBefore, next)
	holdsOnce(t, ctx, bob, conversation, next, 2)
}

// A 409 that is not about the message ID is the refusal it is, as without
// --message-id: a conversation that exists, and a chat's stored
// participants.
func TestMailSendUnderAMessageIDKeepsOtherConflicts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, _ = member(t, ctx, w.teamWorld, "bob")
	for name, detail := range map[string]string{
		"conversation exists": "conversation_exists",
		"chat participants":   "The stored chat participants differ from the resolved recipients. Retry the original conversation and recipient identities unchanged.",
	} {
		t.Run(name, func(t *testing.T) {
			w.proxy.set(func(p *idProxy) { p.refusal = `{"detail":"` + detail + `"}` })
			defer w.proxy.set(func(p *idProxy) { p.refusal = "" })
			id := newMessageID(t)
			run := w.mail(t, alice, "send", "--to", "bob", "--subject", "Refused", "--body", "No", "--message-id", id)
			answer := idAnswer(t, run)
			refused, _ := answer["error"].(map[string]any)
			if _, has := answer["result"]; has || run.exit != 2 || refused["http_status"] != float64(http.StatusConflict) || refused["detail"] != detail {
				t.Fatalf("exit %d, answer %s; want the 409 %q as it is", run.exit, run.stdout, detail)
			}
		})
	}
}

// A refusal of a retry says nothing about the first send: the service
// checks admission before the ID, so a recipient that no longer admits the
// sender refuses the retry of a mail that is stored. One read by the ID
// then shows the mail: sent before. A refusal whose read shows no such mail
// is the refusal as without --message-id.
func TestMailSendUnderAMessageIDAfterARefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	id := newMessageID(t)
	start := []string{"send", "--to", "bob", "--subject", "Admitted", "--body", "Still there?", "--message-id", id}
	conversation, _ := result(t, w.mail(t, alice, start...), resultSent, id)["conversation_id"].(string)

	w.proxy.set(func(p *idProxy) {
		p.refusal, p.refusalStatus = `{"detail":"The recipient does not admit the sender."}`, http.StatusForbidden
	})
	if again := result(t, w.mail(t, alice, start...), resultSentBefore, id); again["conversation_id"] != conversation {
		t.Fatalf("a refused retry of a stored mail: %v; want sent before in %s", again, conversation)
	}
	if _, has := idAnswer(t, w.mail(t, alice, start...))["status"]; has {
		t.Fatal("a sent_before answer has a status")
	}
	holdsOnce(t, ctx, bob, conversation, id, 1)

	without := w.mail(t, alice, "send", "--conversation-id", conversation, "--body", "Refused")
	refused, _ := idAnswer(t, without)["error"].(map[string]any)
	if without.exit == 0 || refused == nil {
		t.Fatalf("the refusal without --message-id: exit %d, %s", without.exit, without.stdout)
	}
	for what, args := range map[string][]string{
		"a new ID":                  {"send", "--conversation-id", conversation, "--body", "Refused", "--message-id", newMessageID(t)},
		"the same ID, another body": {"send", "--to", "bob", "--subject", "Admitted", "--body", "Something else", "--message-id", id},
	} {
		run := w.mail(t, alice, args...)
		answer := idAnswer(t, run)
		got, _ := answer["error"].(map[string]any)
		if _, has := answer["result"]; has || run.exit != without.exit || got["code"] != refused["code"] || got["http_status"] != refused["http_status"] {
			t.Fatalf("%s: exit %d, %s; want the refusal as without --message-id: exit %d, %s", what, run.exit, run.stdout, without.exit, without.stdout)
		}
	}
}

// A reply under a chosen ID is sent, and again was sent before.
func TestMailReplyUnderAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "Plans", Body: "What next?"})
	if err != nil {
		t.Fatal(err)
	}
	id := newMessageID(t)
	reply := []string{"reply", source.MessageID, "--body", "Lunch.", "--message-id", id}
	if answer := result(t, w.mail(t, alice, reply...), resultSent, id); answer["conversation_id"] != source.ConversationID {
		t.Fatalf("the reply went to %v", answer["conversation_id"])
	}
	if answer := result(t, w.mail(t, alice, reply...), resultSentBefore, id); answer["conversation_id"] != source.ConversationID {
		t.Fatalf("the reply sent before: %v", answer)
	}
	holdsOnce(t, ctx, bob, source.ConversationID, id, 2)
	failure(t, w.mail(t, alice, "reply", source.MessageID, "--body", "Dinner.", "--message-id", id), resultConflict, id)
	if run := w.mail(t, alice, "reply", source.MessageID, "--body", "Lunch.", "--message-id", id, "--draft-message-id", newMessageID(t)); run.exit != 2 || !strings.Contains(string(run.stdout), "name one mail") {
		t.Fatalf("two IDs for one reply: exit %d, %s", run.exit, run.stdout)
	}
}

// An encrypted mail under a chosen ID is sent; again, its stored copy is
// encrypted, so it was sent before and its body was not compared. A retry
// after the first artifact's expires_at, which the service refuses to
// replay, is a fresh artifact under the same ID, and the thread still holds
// the mail once.
func TestMailSendUnderAMessageIDEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	// Keys made ten minutes ago, so an envelope may be dated before now.
	early := func() time.Time { return time.Now().Add(-10 * time.Minute) }
	alice, aliceKey, aliceClient := member(t, ctx, w.teamWorld, "alice")
	publishKey(t, ctx, alice, aliceKey, aliceClient, early)
	bobHome, bobKey, bob := member(t, ctx, w.teamWorld, "bob")
	publishKey(t, ctx, bobHome, bobKey, bob, early)
	id := newMessageID(t)
	sealed := []string{"send", "--to", "bob", "--subject", "Sealed", "--body", "A secret", "--e2ee", "--message-id", id}
	first := result(t, w.mail(t, alice, sealed...), resultSent, id)
	conversation, _ := first["conversation_id"].(string)
	// A retry is a fresh envelope, compared with the stored mail through the
	// sender's own copy of it: another body is another message, and is not
	// reported as sent (aweb-aegn.18).
	other := []string{"send", "--to", "bob", "--subject", "Sealed", "--body", "Another secret", "--e2ee", "--message-id", id}
	if conflict := failure(t, w.mail(t, alice, other...), resultConflict, id); conflict["conversation_id"] != conversation {
		t.Fatalf("the conflict names %v; want %s", conflict["conversation_id"], conversation)
	}
	if again := result(t, w.mail(t, alice, sealed...), resultSentBefore, id); again["conversation_id"] != conversation {
		t.Fatalf("sent before in %v; want %s", again["conversation_id"], conversation)
	}
	holdsOnce(t, ctx, bob, conversation, id, 1)

	// The artifact of a continuation, made as the client makes it, but
	// created so long ago that it expires in seconds.
	sends := w.proxy.sent()
	var made struct {
		Encrypted *awid.E2EEMessageEnvelope `json:"encrypted_envelope"`
	}
	if err := json.Unmarshal(sends[len(sends)-1], &made); err != nil || made.Encrypted == nil {
		t.Fatalf("the proxy saw no encrypted send: %v", err)
	}
	old := newMessageID(t)
	envelope := expiringEnvelope(t, alice, bobHome, aliceKey, made.Encrypted, old, conversation, "An old secret")
	stale := &awid.SendMessageRequest{
		ConversationID: conversation, ContentMode: awid.ContentModeEncryptedV2, MessageVersion: awid.E2EEMessageVersion,
		Encrypted: envelope, MessageID: old, Timestamp: envelope.CreatedAt, FromDID: envelope.From.DID,
		ToDID: envelope.Routing.ToDID, ToStableID: envelope.Routing.ToStableID,
	}
	var stored awid.SendMessageResponse
	if err := aliceClient.Post(ctx, "/v1/messages", stale, &stored); err != nil || stored.MessageID != old {
		t.Fatalf("the old artifact: %+v, %v", stored, err)
	}
	expires, _ := time.Parse(time.RFC3339, envelope.ExpiresAt)
	// The service refuses once its clock is past expires_at, which has
	// whole seconds.
	awaitSecondAfter(t, ctx, expires)
	if err := aliceClient.Post(ctx, "/v1/messages", stale, &stored); err == nil || !strings.Contains(awid.DescribeError(err).Detail, "expired") {
		t.Fatalf("the service replayed an expired artifact: %v", err)
	}
	retry := []string{"send", "--conversation-id", conversation, "--body", "An old secret", "--e2ee", "--message-id", old}
	if again := result(t, w.mail(t, alice, retry...), resultSentBefore, old); again["conversation_id"] != conversation {
		t.Fatalf("the retry after expires_at: %v", again)
	}
	holdsOnce(t, ctx, bob, conversation, old, 2)
}

// expiringEnvelope encrypts body from the home alice to the home bob, as
// like is made, in conversation under messageID, created so long ago that
// it expires in about ten seconds.
func expiringEnvelope(t *testing.T, alice, bob standinghome.Home, aliceKey ed25519.PrivateKey, like *awid.E2EEMessageEnvelope, messageID, conversation, body string) *awid.E2EEMessageEnvelope {
	t.Helper()
	aliceActive, err := standinghome.LoadActiveEncryptionKey(alice.Root)
	if err != nil {
		t.Fatal(err)
	}
	bobActive, err := standinghome.LoadActiveEncryptionKey(bob.Root)
	if err != nil {
		t.Fatal(err)
	}
	if len(like.Recipients) != 1 {
		t.Fatalf("the client's envelope has %d recipients", len(like.Recipients))
	}
	to := like.Recipients[0]
	envelope, err := awid.EncryptE2EEMail(awid.E2EEEncryptMailParams{
		Sender: awid.E2EESenderKey{
			Address: like.From.Address, DID: like.From.DID, StableID: like.From.StableID, TeamID: like.From.TeamID,
			EncryptionKey: aliceActive.Assertion, SigningKey: aliceKey,
		},
		Recipients:          []awid.E2EERecipientKey{{Address: to.Address, DID: to.DID, StableID: to.StableID, TeamID: to.TeamID, DeliveryOrigin: like.Routing.DeliveryOrigin, InboundMode: like.Routing.SenderObservedInboundMode, EncryptionKey: bobActive.Assertion}},
		Body:                body,
		MessageID:           messageID,
		ConversationID:      conversation,
		CreatedAt:           time.Now().UTC().Truncate(time.Second).Add(-5*time.Minute + 10*time.Second),
		DeliveryOrigin:      like.Routing.DeliveryOrigin,
		ObservedInboundMode: like.Routing.SenderObservedInboundMode,
	})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// once checks that messages hold messageID once, and count messages in all.
func once(t *testing.T, messages []awid.InboxMessage, messageID string, count int) {
	t.Helper()
	seen := 0
	for _, m := range messages {
		if m.MessageID == messageID {
			seen++
		}
	}
	if seen != 1 || len(messages) != count {
		t.Fatalf("the thread holds %s %d times, and %d mails; want once, and %d: %+v", messageID, seen, len(messages), count, messages)
	}
}

// The person as the sender: a thread that the person starts, and an answer
// to the agent's question. The agent's question, in a thread and as a new
// thread. Each under a chosen ID is sent, and again was sent before; the
// same ID with other choices is another message.
func TestPersonAndAgentActsUnderAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	_, agent, person, _ := personAndHelper(t, ctx)
	apart := &secondApart{}
	agent, person = apart.runs(agent), apart.runs(person)

	m := newMessageID(t)
	start := []string{"send", "--to", "helper", "--subject", "Schedule", "--body", "When can we start?", "--message-id", m}
	conversation, _ := result(t, person(start...), resultSent, m)["conversation_id"].(string)
	if again := result(t, person(start...), resultSentBefore, m); again["conversation_id"] != conversation || conversation == "" {
		t.Fatalf("the person's send, again: %v; the first was in %q", again, conversation)
	}
	once(t, agent("show", "--conversation-id", conversation).thread(t).Messages, m, 1)
	failure(t, person("send", "--to", "helper", "--subject", "Schedule", "--body", "When can we stop?", "--message-id", m), resultConflict, m)

	q := newMessageID(t)
	ask := []string{"ask", "--conversation-id", conversation, "--body", "Monday?", "--choice", "Yes", "--choice", "No", "--message-id", q}
	result(t, agent(ask...), resultSent, q)
	if again := result(t, agent(ask...), resultSentBefore, q); again["conversation_id"] != conversation {
		t.Fatalf("the question, again: %v", again)
	}
	failure(t, agent("ask", "--conversation-id", conversation, "--body", "Monday?", "--choice", "Yes", "--choice", "Later", "--message-id", q), resultConflict, q)
	once(t, person("show", "--conversation-id", conversation).thread(t).Messages, q, 2)

	a := newMessageID(t)
	answer := []string{"answer", q, "1", "--message-id", a}
	result(t, person(answer...), resultSent, a)
	if again := result(t, person(answer...), resultSentBefore, a); again["conversation_id"] != conversation {
		t.Fatalf("the answer, again: %v", again)
	}
	failure(t, person("answer", q, "2", "--message-id", a), resultConflict, a)
	shown := agent("show", "--conversation-id", conversation).thread(t)
	once(t, shown.Messages, a, 3)
	if questions := shown.Thread.Questions; len(questions) != 1 || questions[0].State != "answered" || questions[0].ClosedBy != a || questions[0].Choice != 1 {
		t.Fatalf("the question: %+v; want it answered with choice 1 by %s", questions, a)
	}

	n := newMessageID(t)
	newAsk := []string{"ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red", "--choice", "Blue", "--message-id", n}
	asked, _ := result(t, agent(newAsk...), resultSent, n)["conversation_id"].(string)
	if again := result(t, agent(newAsk...), resultSentBefore, n); again["conversation_id"] != asked || asked == "" {
		t.Fatalf("a new question, again: %v; the first was in %q", again, asked)
	}
	once(t, person("show", "--conversation-id", asked).thread(t).Messages, n, 1)
	if conflict := failure(t, agent("ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red", "--choice", "Green", "--message-id", n), resultConflict, n); conflict["conversation_id"] != asked {
		t.Fatalf("the conflict names %v; want %s", conflict["conversation_id"], asked)
	}
}

// With --parent, --message-id names the mail; the parent line has the ID
// derived from it. A new thread with a parent, sent again, is sent before,
// and its thread holds one parent line and the mail once: for a send and
// for a question.
func TestParentLineUnderAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	// The person's read of a parent line checks the agent's ID at the
	// registry of the agent's domain, which the test stack's DNS names.
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	apart := &secondApart{}
	agent, person = apart.runs(agent), apart.runs(person)
	to := w.person.Person.StableID
	parent := agent("send", "--to-did", to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID

	for name, args := range map[string][]string{
		"send": {"send", "--to-did", to, "--subject", "Child", "--body", "Work starts.", "--parent", parent},
		"ask":  {"ask", "--subject", "Sign off", "--body", "Sign off?", "--choice", "Yes", "--choice", "No", "--parent", parent},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMessageID(t)
			args = append(args, "--message-id", m)
			child, _ := result(t, agent(args...), resultSent, m)["conversation_id"].(string)
			if again := result(t, agent(args...), resultSentBefore, m); again["conversation_id"] != child || child == "" {
				t.Fatalf("again: %v; the first was in %q", again, child)
			}
			shown := agent("show", "--conversation-id", child).thread(t)
			once(t, shown.Messages, m, 2)
			if line := shown.Messages[0]; line.MessageID != parentLineMessageID(m) || line.Body != "parent: "+parent {
				t.Fatalf("the parent line: %s %q; want %s", line.MessageID, line.Body, parentLineMessageID(m))
			}
			if got := person("show", "--conversation-id", child).thread(t).Thread.ParentConversationID; got != parent {
				t.Fatalf("the person reads parent %q; want %q", got, parent)
			}
		})
	}
}

// syncBehindIDProxy is a founded world whose service is behind an idProxy, and
// a thread of Bob's with its founder. asBob and asFounder are the flags of
// their commands, and run runs one.
func syncBehindIDProxy(t *testing.T, ctx context.Context, env ...string) (proxy *idProxy, thread string, asBob, asFounder []string, run func(args ...string) commandRun) {
	t.Helper()
	proxy = &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, proxy.serve)
	w := newFoundedWorld(t, ctx, append(env, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))...)
	proxy.backend, proxy.world = strings.TrimSuffix(w.stack.ServerListenerURL, "/api"), w
	proxy.clientEnv = []string{clientZoneEnv + "=" + w.stack.zoneAddress(), "SSL_CERT_FILE=" + w.stack.RegistryCAFile}
	founder, teamID, run := w.mailing(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), base, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	asBob = []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder = []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	started := idAnswer(t, run(append([]string{"mail", "send", "--to", "founder", "--subject", "Plans", "--body", "From Bob"}, asBob...)...))
	thread, _ = started["conversation_id"].(string)
	if thread == "" {
		t.Fatalf("Bob's thread: %v", started)
	}
	return proxy, thread, asBob, asFounder, run
}

// A send of mail sync with a message_id: its sent line or its error line
// says the result, beside the op's own id. Sent, then sent before; another
// body under the same ID is a conflict; a send whose answer is lost is
// unknown, and again it was sent before; a message_id in another form is a
// bad line. The thread holds each mail once.
func TestMailSyncSendUnderAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	proxy, thread, asBob, asFounder, run := syncBehindIDProxy(t, ctx)

	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	apart := &secondApart{}
	send := func(id, body, messageID string) map[string]any {
		t.Helper()
		apart.wait()
		defer apart.done()
		sync.write(`{"op":"send","id":"` + id + `","conversation_id":"` + thread + `","body":"` + body + `","message_id":"` + messageID + `"}`)
		lines := sync.until("the line of "+id, func(line map[string]any) bool {
			return (line["type"] == "sent" || line["type"] == "error") && line["id"] == id
		})
		return lines[len(lines)-1]
	}
	is := func(line map[string]any, kind, result, messageID string) {
		t.Helper()
		if line["type"] != kind || line["result"] != result || line["message_id"] != messageID || line["conversation_id"] != thread {
			t.Fatalf("the line %v; want a %s line, %s, for %s in %s", line, kind, result, messageID, thread)
		}
	}

	m := newMessageID(t)
	is(send("s-1", "From the founder", m), "sent", resultSent, m)
	is(send("s-2", "From the founder", m), "sent", resultSentBefore, m)
	conflict := send("s-3", "Other words", m)
	is(conflict, "error", resultConflict, m)
	if conflict["code"] != messageIDConflictCode {
		t.Fatalf("the conflict's code: %v", conflict)
	}

	n := newMessageID(t)
	proxy.set(func(p *idProxy) { p.lose, p.failReads = 100, true })
	lost := send("s-4", "Lost on the way back", n)
	proxy.set(func(p *idProxy) { p.lose, p.failReads = 0, false })
	is(lost, "error", resultUnknown, n)
	if lost["code"] != unknownOutcomeCode {
		t.Fatalf("the unknown's code: %v", lost)
	}
	is(send("s-5", "Lost on the way back", n), "sent", resultSentBefore, n)

	bad := send("s-6", "Bad ID", strings.ToUpper(newMessageID(t)))
	if bad["type"] != "error" || bad["code"] != syncBadLine {
		t.Fatalf("a message_id in another form: %v", bad)
	}

	inbox := run(append([]string{"mail", "inbox"}, asBob...)...).inbox(t)
	seen := map[string]int{}
	for _, mail := range inbox.Messages {
		seen[mail.MessageID]++
	}
	if seen[m] != 1 || seen[n] != 1 {
		t.Fatalf("Bob received %s %d times and %s %d times; want each once", m, seen[m], n, seen[n])
	}
}

// A federated send under a chosen ID is settled as a local one: the
// recipient's service refuses another mail under the ID, the sender's service
// relays that refusal, and the client says conflict, not the bare refusal
// (aweb-aegn.18).
func TestFederatedMailSendUnderAMessageID(t *testing.T) {
	p := newPermanentMailWorld(t, true, admittedMailResident)
	for who, at := range map[string]struct {
		home standinghome.Home
		team string
	}{"sender": {p.sender, p.senderTeam.teamID}, "resident": {p.resident, p.w.teamID}} {
		if r := p.runMailCLI(t, at.home.Root, at.team, "id", "encryption-key", "setup"); r.exit != 0 {
			t.Fatalf("%s's encryption key: exit %d; stdout=%s stderr=%s", who, r.exit, r.stdout, r.stderr)
		}
	}
	id := newMessageID(t)
	send := func(body string) awebRun {
		return p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, "mail", "send", "--e2ee",
			"--to-address", p.target.Address, "--subject", "Sealed", "--body", body, "--message-id", id)
	}
	answer := func(r awebRun) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(r.stdout, &out); err != nil {
			t.Fatalf("exit %d: stdout %q: %v; stderr %s", r.exit, r.stdout, err, r.stderr)
		}
		return out
	}
	first := send("A secret")
	if got := answer(first); first.exit != 0 || got["result"] != resultSent {
		t.Fatalf("the first send: exit %d %s; stderr %s", first.exit, first.stdout, first.stderr)
	}
	p.checkDeliveryRoute(t, "server")
	other := send("Another secret")
	refused, _ := answer(other)["error"].(map[string]any)
	if got := answer(other); other.exit != 2 || got["result"] != resultConflict || refused["code"] != messageIDConflictCode {
		t.Fatalf("another mail under the ID: exit %d %s; stderr %s", other.exit, other.stdout, other.stderr)
	}
	again := send("A secret")
	if got := answer(again); again.exit != 0 || got["result"] != resultSentBefore {
		t.Fatalf("the same mail again: exit %d %s; stderr %s", again.exit, again.stdout, again.stderr)
	}
}

// A home that no longer holds the encryption key its mail was sealed to
// cannot open its own stored copy: the retry is still a mail sent before,
// exit 0, with the result that says the body was not compared, and one line
// on stderr that says why (aweb-aegn.18).
func TestMailSendUnderAMessageIDWhenTheStoredCopyCannotBeOpened(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	early := func() time.Time { return time.Now().Add(-10 * time.Minute) }
	alice, aliceKey, aliceClient := member(t, ctx, w.teamWorld, "alice")
	publishKey(t, ctx, alice, aliceKey, aliceClient, early)
	bobHome, bobKey, bob := member(t, ctx, w.teamWorld, "bob")
	publishKey(t, ctx, bobHome, bobKey, bob, early)
	id := newMessageID(t)
	sealed := []string{"send", "--to", "bob", "--subject", "Sealed", "--body", "A secret", "--e2ee", "--message-id", id}
	first := result(t, w.mail(t, alice, sealed...), resultSent, id)

	// alice's home gets a new key and loses the one the mail was sealed to.
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(alice.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	sealedTo := filepath.Join(alice.Root, state.ActiveRecord().PrivateKeyPath)
	publishKey(t, ctx, alice, aliceKey, aliceClient, time.Now)
	if err := os.Remove(sealedTo); err != nil {
		t.Fatal(err)
	}

	again := w.mail(t, alice, sealed...)
	if got := result(t, again, resultSentBeforeBodyNotCompared, id); got["conversation_id"] != first["conversation_id"] {
		t.Fatalf("sent before in %v; want %v", got["conversation_id"], first["conversation_id"])
	}
	said := strings.TrimSpace(string(again.stderr))
	if strings.Count(said, "\n") != 0 || !strings.HasPrefix(said, "The body of encrypted message "+id+" was not compared with this one: this home cannot open its own copy of it (") {
		t.Fatalf("stderr %q; want one line that says the body was not compared, and why", said)
	}
	conversation, _ := first["conversation_id"].(string)
	holdsOnce(t, ctx, bob, conversation, id, 1)
}

// Sync sends into a thread as the thread is, which the service says. Where
// its encryption cannot be told, `mail reply` and `mail send --conversation-id`
// send plaintext with a notice; sync answers not_sent and sends nothing. The
// service here is one of before the conversation's `encrypted` field, over a
// thread longer than its page.
func TestMailSyncSendsNothingWhereReplyWouldSendPlaintextWithANotice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	proxy, thread, _, asFounder, _ := syncBehindIDProxy(t, ctx)
	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	send := func(id string) map[string]any {
		t.Helper()
		sync.write(`{"op":"send","id":"` + id + `","conversation_id":"` + thread + `","body":"From the founder"}`)
		lines := sync.until("answer of the send "+id, func(line map[string]any) bool { return line["id"] == id })
		return lines[len(lines)-1]
	}
	if line := send("told"); line["type"] != "sent" {
		t.Fatalf("a send into a plaintext thread was answered %v", line)
	}
	proxy.set(func(p *idProxy) { p.long = true })
	sends := len(proxy.sent())
	line := send("untold")
	proxy.set(func(p *idProxy) { p.long = false })
	if said, _ := line["message"].(string); line["type"] != "error" || line["code"] != syncNotSent || !strings.Contains(said, "whether the conversation is encrypted could not be verified") {
		t.Fatalf("a send into a thread that cannot be told was answered %v", line)
	}
	if got := len(proxy.sent()); got != sends {
		t.Fatalf("%d mails went to the service", got-sends)
	}
}
