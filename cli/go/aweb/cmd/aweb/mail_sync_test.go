package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// syncProxy stands before the service. It passes every request on as it is,
// gives each answer back as it comes, and remembers who asked what.
type syncProxy struct {
	mu    sync.Mutex
	asked []syncAsked
	// refused are the requests that the proxy refuses, as asked has them,
	// with the status of the refusal.
	refused map[string]int
	// standing is the member standing statement of the last request that had
	// one, and refusedStanding are those that the proxy refuses as the service
	// does.
	standing        string
	refusedStanding map[string]bool
}

type syncAsked struct{ signer, request string }

var syncIDInPath = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func (p *syncProxy) serve(t *testing.T, backend *string) string {
	t.Helper()
	return eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		signer := ""
		if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 3 && fields[0] == "DIDKey" {
			signer = fields[1]
		}
		asked := r.Method + " " + syncIDInPath.ReplaceAllString(r.URL.Path, "{id}")
		p.mu.Lock()
		p.asked = append(p.asked, syncAsked{signer, asked})
		refused := p.refused[asked]
		standing := standingOf(r)
		standingRefused := p.refusedStanding[standing]
		if standing != "" {
			p.standing = standing
		}
		p.mu.Unlock()
		if standingRefused {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"detail":{"code":"standing_invalid"}}`)
			return
		}
		if refused != 0 {
			http.Error(w, `{"detail":"refused by the test"}`, refused)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), r.Method, *backend+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(response.StatusCode)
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
	})
}

// standingOf is the member standing statement that a request carries, or "".
func standingOf(r *http.Request) string {
	raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
	if err != nil {
		return ""
	}
	var payload struct {
		Standing []json.RawMessage `json:"standing"`
	}
	if json.Unmarshal(raw, &payload) != nil || len(payload.Standing) == 0 {
		return ""
	}
	return string(payload.Standing[0])
}

// refuseStanding makes the proxy refuse, from now, the statement in use.
func (p *syncProxy) refuseStanding() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refusedStanding == nil {
		p.refusedStanding = map[string]bool{}
	}
	p.refusedStanding[p.standing] = true
}

func (p *syncProxy) mark() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

// since is what was asked after mark by anyone but the signer not: the
// requests of the process under test, and those that nobody signed. The
// notice follower's stream is left out: it opens beside the event stream,
// and again at each deadline (all has it).
func (p *syncProxy) since(mark int, not string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var requests []string
	for _, asked := range p.asked[mark:] {
		if (asked.signer != not || not == "") && asked.request != "GET /api/v1/messages/changes" {
			requests = append(requests, asked.request)
		}
	}
	return requests
}

// all is every request after mark.
func (p *syncProxy) all(mark int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var requests []string
	for _, asked := range p.asked[mark:] {
		requests = append(requests, asked.request)
	}
	return requests
}

func countOf(requests []string, request string) int {
	n := 0
	for _, r := range requests {
		if r == request {
			n++
		}
	}
	return n
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// syncRun is one `aweb mail sync` in this process, with a program's two ends.
type syncRun struct {
	t      *testing.T
	in     io.WriteCloser
	lines  chan map[string]any
	stderr *syncBuffer
	exit   chan error
	all    []string
	// limit is how long until waits, 45 s when it is not set.
	limit time.Duration
}

func startMailSync(t *testing.T, args ...string) *syncRun {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	run := &syncRun{t: t, in: inW, lines: make(chan map[string]any, 4096), stderr: &syncBuffer{}, exit: make(chan error, 1)}
	root := newRootCommand(outW, run.stderr)
	root.SetIn(inR)
	root.SetArgs(append([]string{"mail", "sync", "--json"}, args...))
	go func() {
		defer close(run.lines)
		scanner := bufio.NewScanner(outR)
		scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
		for scanner.Scan() {
			var line map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
				t.Errorf("a line out is not JSON: %q", scanner.Text())
				continue
			}
			run.lines <- line
		}
	}()
	go func() {
		err := root.Execute()
		_ = outW.Close()
		run.exit <- err
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		select {
		case <-run.exit:
		case <-time.After(30 * time.Second):
			t.Errorf("mail sync did not end after its stdin closed; its lines:\n%s\n%s", strings.Join(run.all, "\n"), run.stderr.String())
		}
	})
	return run
}

// until reads lines up to the first one that is the one waited for, and
// returns them all.
func (r *syncRun) until(what string, is func(map[string]any) bool) []map[string]any {
	r.t.Helper()
	var read []map[string]any
	limit := cmp.Or(r.limit, 45*time.Second)
	timeout := time.After(limit)
	for {
		select {
		case line, open := <-r.lines:
			if !open {
				r.t.Fatalf("mail sync ended before %s; its lines:\n%s\n%s", what, strings.Join(r.all, "\n"), r.stderr.String())
			}
			text, _ := json.Marshal(line)
			r.all = append(r.all, string(text))
			read = append(read, line)
			if is(line) {
				return read
			}
		case <-timeout:
			r.t.Fatalf("no %s in %s; the lines:\n%s\n%s", what, limit, strings.Join(r.all, "\n"), r.stderr.String())
		}
	}
}

func (r *syncRun) write(line string) {
	r.t.Helper()
	if _, err := io.WriteString(r.in, line+"\n"); err != nil {
		r.t.Fatalf("write a line in: %v", err)
	}
}

// ends closes stdin and waits for the process to end by itself. Then nothing
// that the process followed runs any more: a stream that still opens would
// open the person's custody, and write in its folder, after the end.
func (r *syncRun) ends() {
	r.t.Helper()
	_ = r.in.Close()
	select {
	case err := <-r.exit:
		following := syncFollowers()
		r.exit <- err
		if err != nil {
			r.t.Fatalf("mail sync ended with %v after its stdin closed", err)
		}
		if len(following) > 0 {
			r.t.Fatalf("mail sync ended, and %d of its streams still run:\n%s", len(following), strings.Join(following, "\n\n"))
		}
	case <-time.After(30 * time.Second):
		r.t.Fatalf("mail sync did not end after its stdin closed; its lines:\n%s\n%s", strings.Join(r.all, "\n"), r.stderr.String())
	}
}

// syncFollowers is the stack of each goroutine of a mail sync that follows
// the person's event stream or their notices.
func syncFollowers() []string {
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		if n < len(stacks) {
			stacks = stacks[:n]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	var following []string
	for _, stack := range strings.Split(string(stacks), "\n\n") {
		if strings.Contains(stack, "(*mailSync).run") && (strings.Contains(stack, ".followEvents(") || strings.Contains(stack, ".followNotices(")) {
			following = append(following, stack)
		}
	}
	return following
}

func lineIs(kind string) func(map[string]any) bool {
	return func(line map[string]any) bool { return line["type"] == kind }
}

// shape is the kinds of lines, each mail and thread with its ID.
func shape(lines []map[string]any) []string {
	var kinds []string
	for _, line := range lines {
		switch kind, _ := line["type"].(string); kind {
		case "mail":
			mail, _ := line["mail"].(map[string]any)
			kinds = append(kinds, fmt.Sprintf("mail %v", mail["message_id"]))
		case "thread":
			thread, _ := line["thread"].(map[string]any)
			kinds = append(kinds, fmt.Sprintf("thread %v", thread["conversation_id"]))
		case string(awid.AgentEventActionableMail):
			kinds = append(kinds, fmt.Sprintf("%s %v", kind, line["message_id"]))
		case "connected", "keepalive":
		default:
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// from is lines without what comes before the event of the mail messageID: a
// stream that opens says again which mails still wait.
func from(lines []map[string]any, messageID string) []map[string]any {
	for i, line := range lines {
		if line["type"] == string(awid.AgentEventActionableMail) && line["message_id"] == messageID {
			return lines[i:]
		}
	}
	return lines
}

func mailOf(t *testing.T, lines []map[string]any, messageID string) map[string]any {
	t.Helper()
	for _, line := range lines {
		if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" && mail["message_id"] == messageID {
			return mail
		}
	}
	t.Fatalf("no mail line of %s in %v", messageID, shape(lines))
	return nil
}

// A program keeps its copy of a person's mail with one process: a catch-up of
// every thread, then each mail as it comes, and the person's own sends on the
// same connection. A later start with the cursor reads only what is newer.
func TestMailSyncKeepsAProgramsCopyOfAPersonsMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	every, overlap, hold, firstWait := mailSyncEvery, mailSyncOverlap, mailSyncNoticeHold, mailSyncNoticeFirstWait
	mailSyncEvery = 200 * time.Millisecond
	// The counts below are of the event stream's reads: a hint of the notice
	// follower waits for the event stream longer than the test does, and the
	// first catch-up waits for the follower's first position, so that a slow
	// open asks for no second catch-up.
	mailSyncNoticeHold, mailSyncNoticeFirstWait = time.Minute, time.Minute
	t.Cleanup(func() {
		mailSyncEvery, mailSyncOverlap, mailSyncNoticeHold, mailSyncNoticeFirstWait = every, overlap, hold, firstWait
	})

	var backend string
	proxy := &syncProxy{}
	origin := proxy.serve(t, &backend)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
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
	bob := w.person.Person.DIDKey
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	sends := func(what string, args ...string) (messageID, conversationID string) {
		t.Helper()
		out := run(args...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("%s: exit %d, %s %s", what, out.exit, out.stdout, out.stderr)
		}
		messageID, _ = answer["message_id"].(string)
		conversationID, _ = answer["conversation_id"].(string)
		if messageID == "" || conversationID == "" {
			t.Fatalf("%s: %s", what, out.stdout)
		}
		return messageID, conversationID
	}
	bobStarts := func(subject, body string) (string, string) {
		t.Helper()
		return sends("Bob's "+subject, append([]string{"mail", "send", "--to", "founder", "--subject", subject, "--body", body}, asBob...)...)
	}

	a1, threadA := bobStarts("First matter", "From Bob")
	b1, threadB := bobStarts("Second matter", "Another")
	a2, _ := sends("the founder's reply", append([]string{"mail", "reply", a1, "--body", "From the founder"}, asFounder...)...)

	// ---- the first start: every thread whole, the newest activity first ----
	mark := proxy.mark()
	first := startMailSync(t, asFounder...)
	start := first.until("synced line", lineIs("synced"))
	first.until("open stream", lineIs("connected"))
	want := []string{"ready", "replay", "thread " + threadA, "mail " + a1, "mail " + a2, "thread " + threadB, "mail " + b1, "synced"}
	if got := shape(start); !slices.Equal(got, want) {
		t.Fatalf("the first start printed\n%v\nwant\n%v", got, want)
	}
	if ready := start[0]; ready["v"] != float64(mailSyncVersion) || ready["team"] != teamID {
		t.Fatalf("the ready line: %v", ready)
	}
	fromBob := mailOf(t, start, a1)
	if fromBob["body"] != "From Bob" || fromBob["conversation_id"] != threadA || fromBob["from_alias"] != "bob" {
		t.Fatalf("Bob's mail: %v", fromBob)
	}
	for _, withheld := range []string{"signed_payload", "signature", "encrypted_envelope"} {
		if _, has := fromBob[withheld]; has {
			t.Fatalf("a mail line has %s: %v", withheld, fromBob)
		}
	}
	cursor, _ := start[len(start)-1]["cursor"].(string)
	if cursor == "" || len(cursor) > mailSyncMaxCursor {
		t.Fatalf("the cursor: %q", cursor)
	}
	asked := proxy.since(mark, bob)
	t.Logf("a start with 2 threads asked the service %d times:\n%s", len(asked), counted(asked))
	if lists, reads, streams := countOf(asked, "GET /api/v1/conversations"), countOf(asked, "GET /api/v1/messages/conversations/{id}"), countOf(asked, "GET /api/v1/events/stream"); lists != 1 || reads != 2 || streams != 1 || len(asked) > 5 {
		t.Fatalf("a start with 2 threads listed %d times, read threads %d times, opened %d streams, of %d requests; it may ask 1, 2, 1 and 5", lists, reads, streams, len(asked))
	}

	// ---- a mail comes in: its event as today, then its thread and its line ----
	mark = proxy.mark()
	c1, threadC := bobStarts("Third matter", "A new thread")
	live := first.until("line of the new mail", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == c1
	})
	want = []string{string(awid.AgentEventActionableMail) + " " + c1, "thread " + threadC, "mail " + c1}
	if got := shape(from(live, c1)); !slices.Equal(got, want) {
		t.Fatalf("a mail in a new thread printed\n%v\nwant\n%v", got, want)
	}
	asked = proxy.since(mark, bob)
	t.Logf("a mail in a new thread asked the service %d times:\n%s", len(asked), counted(asked))
	if len(asked) > 2 {
		t.Fatalf("a mail in a new thread asked the service %d times; it may ask 2", len(asked))
	}

	mark = proxy.mark()
	a3, _ := sends("Bob's second mail in a thread", append([]string{"mail", "reply", a2, "--body", "Bob again"}, asBob...)...)
	live = first.until("line of the mail in a known thread", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == a3
	})
	want = []string{string(awid.AgentEventActionableMail) + " " + a3, "mail " + a3}
	if got := shape(from(live, a3)); !slices.Equal(got, want) {
		t.Fatalf("a mail in a known thread printed\n%v\nwant\n%v", got, want)
	}
	asked = proxy.since(mark, bob)
	t.Logf("a mail in a known thread asked the service %d times:\n%s", len(asked), counted(asked))
	if len(asked) != 1 {
		t.Fatalf("a mail in a known thread asked the service %d times; it may ask once", len(asked))
	}

	// ---- the person's own sends ----
	mark = proxy.mark()
	first.write(`{"op":"send","id":"c-1","conversation_id":"` + threadA + `","body":"Again, from the founder"}`)
	sent := first.until("line of the sent mail", lineIs("mail"))
	if got := shape(sent); len(got) != 2 || got[0] != "sent" {
		t.Fatalf("a send into a thread printed %v", got)
	}
	a4, _ := sent[0]["message_id"].(string)
	if sent[0]["id"] != "c-1" || a4 == "" || sent[0]["conversation_id"] != threadA || sent[0]["delivered_at"] == "" {
		t.Fatalf("the sent line: %v", sent[0])
	}
	if mine := mailOf(t, sent, a4); mine["body"] != "Again, from the founder" || mine["conversation_id"] != threadA {
		t.Fatalf("the line of the sent mail: %v", mine)
	}
	asked = proxy.since(mark, bob)
	t.Logf("a send into a listed thread asked the service %d times:\n%s", len(asked), counted(asked))
	if posts := countOf(asked, "POST /api/v1/messages"); posts != 1 || len(asked) != 4 {
		t.Fatalf("a send into a listed thread sent %d times, of %d requests; it may ask 4:\n%s", posts, len(asked), counted(asked))
	}
	inbox := run(append([]string{"mail", "inbox"}, asBob...)...).inbox(t)
	if got := message(t, inbox, a4); got.Body != "Again, from the founder" || got.VerificationStatus != awid.Verified || got.FromStableID != founder.ID {
		t.Fatalf("Bob received %+v, want the founder's verified mail", got)
	}

	mark = proxy.mark()
	first.write(`{"op":"send","id":"n-1","to":"bob","subject":"Fourth matter","body":"A thread of the founder's"}`)
	sent = first.until("line of the mail that starts a thread", lineIs("mail"))
	d1, _ := sent[0]["message_id"].(string)
	threadD, _ := sent[0]["conversation_id"].(string)
	want = []string{"sent", "thread " + threadD, "mail " + d1}
	if got := shape(sent); !slices.Equal(got, want) || sent[0]["id"] != "n-1" || threadD == "" {
		t.Fatalf("a send that starts a thread printed\n%v\nwant\n%v", shape(sent), want)
	}
	if mine := mailOf(t, sent, d1); mine["to_did"] != bob || mine["to_stable_id"] != w.person.Person.StableID || mine["verification_status"] != string(awid.Verified) {
		t.Fatalf("the line of the mail to Bob does not say whom it is to: %v", mine)
	}
	asked = proxy.since(mark, bob)
	t.Logf("a send that starts a thread asked the service %d times:\n%s", len(asked), counted(asked))
	if posts := countOf(asked, "POST /api/v1/messages"); posts != 1 || len(asked) > 4 {
		t.Fatalf("a send that starts a thread sent %d times, of %d requests; it may ask 4:\n%s", posts, len(asked), counted(asked))
	}

	// ---- lines in that it cannot act on ----
	for line, id := range map[string]string{
		`not json`: "",
		`{"op":"send","id":"x-1","body":"no target"}`:                                                      "x-1",
		`{"op":"send","id":"x-2","conversation_id":"` + threadA + `","subject":"A title","body":"b"}`:      "x-2",
		`{"op":"send","id":"x-3","to":"bob","body":"no subject"}`:                                          "x-3",
		`{"op":"send","id":"x-4","to":"bob","conversation_id":"` + threadA + `","subject":"s","body":"b"}`: "x-4",
		`{"op":"dance","id":"x-5"}`:                                                                        "x-5",
		`{"op":"sync","id":"x-6"}`:                                                                         "x-6",
		`{"op":"send","id":"x-7","conversation_id":"` + threadA + `","body":"b","mesage_id":"m"}`:          "x-7",
	} {
		first.write(line)
		refused := first.until("error line", lineIs("error"))
		last := refused[len(refused)-1]
		gotID, _ := last["id"].(string)
		if last["code"] != syncBadLine || gotID != id || last["message"] == "" {
			t.Fatalf("the line %s was answered %v", line, last)
		}
	}
	first.write(`{"op":"send","id":"long","conversation_id":"` + threadA + `","body":"` + strings.Repeat("x", mailSyncMaxLineIn) + `"}`)
	if long := first.until("error line of a long line", lineIs("error")); long[len(long)-1]["code"] != syncBadLine {
		t.Fatalf("a line that is too long was answered %v", long[len(long)-1])
	}

	// A recipient that is not in the team is refused before a mail goes.
	mark = proxy.mark()
	stranger := awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))
	first.write(`{"op":"send","id":"x-8","to":"` + stranger + `","subject":"Must refuse","body":"b"}`)
	unmatched := first.until("answer to a send to a stranger", lineIs("error"))
	if last := unmatched[len(unmatched)-1]; last["id"] != "x-8" || last["code"] != syncNotSent || !strings.Contains(fmt.Sprint(last["message"]), "not a current member") {
		t.Fatalf("a send to a stranger was answered %v", last)
	}
	if posts := countOf(proxy.since(mark, bob), "POST /api/v1/messages"); posts != 0 {
		t.Fatalf("lines that were refused sent %d mails", posts)
	}

	// ---- a catch-up on demand, and the end ----
	mark = proxy.mark()
	first.write(`{"op":"sync"}`)
	again := first.until("second synced line", lineIs("synced"))
	later, _ := again[len(again)-1]["cursor"].(string)
	if later == "" || later == cursor {
		t.Fatalf("the cursor after more mail is %q, and was %q", later, cursor)
	}
	asked = proxy.since(mark, bob)
	t.Logf("a catch-up on demand asked the service %d times:\n%s", len(asked), counted(asked))
	if lists := countOf(asked, "GET /api/v1/conversations"); lists != 1 {
		t.Fatalf("a catch-up on demand listed %d times", lists)
	}
	first.ends()

	// ---- a later start with the cursor: only what is newer ----
	mailSyncOverlap = 0
	mark = proxy.mark()
	second := startMailSync(t, append([]string{"--since", later}, asFounder...)...)
	start = second.until("synced line", lineIs("synced"))
	second.until("open stream", lineIs("connected"))
	for _, line := range start {
		if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" && mail["message_id"] != d1 {
			t.Fatalf("a start with the newest cursor printed an older mail: %v", shape(start))
		}
	}
	asked = proxy.since(mark, bob)
	t.Logf("a start with the newest cursor asked the service %d times:\n%s", len(asked), counted(asked))
	if lists, reads := countOf(asked, "GET /api/v1/conversations"), countOf(asked, "GET /api/v1/messages/conversations/{id}"); lists != 1 || reads > 1 || len(asked) > 4 {
		t.Fatalf("a start with the newest cursor listed %d times and read threads %d times, of %d requests; it may ask 1, 1 and 4", lists, reads, len(asked))
	}
	second.ends()

	e1, threadE := bobStarts("Fifth matter", "While nothing listened")
	third := startMailSync(t, append([]string{"--since", later}, asFounder...)...)
	start = third.until("synced line", lineIs("synced"))
	if missed := mailOf(t, start, e1); missed["conversation_id"] != threadE || missed["body"] != "While nothing listened" {
		t.Fatalf("the mail that came while nothing listened: %v", missed)
	}
	if newest, _ := start[len(start)-1]["cursor"].(string); newest == later || newest == "" {
		t.Fatalf("the cursor after the missed mail is %q, and was %q", newest, later)
	}
	third.ends()

	// ---- a cursor that it did not make: everything, and it says so ----
	fourth := startMailSync(t, append([]string{"--since", "s1.0000000000000000.zz"}, asFounder...)...)
	start = fourth.until("synced line", lineIs("synced"))
	mailOf(t, start, a1)
	mailOf(t, start, e1)
	if got := shape(start); !slices.Equal(got[:2], []string{"ready", "replay"}) || countIn(got, "replay") != 1 {
		t.Fatalf("a start with a cursor of another copy printed %v; want one replay line after the ready line", got)
	}
	if said := fourth.stderr.String(); !strings.Contains(said, "cursor") {
		t.Fatalf("a cursor of another copy was taken in silence: %q", said)
	}
	fourth.ends()

	// ---- with --keepalive, the server heard in silence is a line ----
	fifth := startMailSync(t, append([]string{"--since", later, "--keepalive"}, asFounder...)...)
	quiet := fifth.until("keepalive line", lineIs("keepalive"))
	if last := quiet[len(quiet)-1]; len(last) != 1 {
		t.Fatalf("the keepalive line: %v", last)
	}
	fifth.ends()
}

// A cursor is for one person in one team, and says the time of the newest
// activity that the program holds.
func TestMailSyncCursor(t *testing.T) {
	scope := syncCursorScope("did:aw:person", "acme.example", "main:acme.example", "https://aweb.example")
	at := time.Date(2026, 12, 13, 22, 59, 1, 47531000, time.UTC)
	cursor := syncCursor(scope, at)
	if got, ok := parseSyncCursor(cursor, scope); !ok || !got.Equal(at) {
		t.Fatalf("the cursor %q is read as %v, %v; want %v", cursor, got, ok, at)
	}
	if got, ok := parseSyncCursor(syncCursor(scope, time.Time{}), scope); !ok || !got.IsZero() {
		t.Fatalf("the cursor of an empty copy is read as %v, %v", got, ok)
	}
	// The cursor of a client that did not name the service in it.
	if got, ok := parseSyncCursor(strings.Replace(oldClientCursor, "s1.", "s3.", 1), syncCursorScope("did:aw:person", "example.com", "admin:example.com", "https://aweb.example")); !ok || !got.Equal(syncTime(syncTestTime(41))) {
		t.Fatalf("the cursor that names no service is read as %v, %v", got, ok)
	}
	for name, other := range map[string]string{
		"another person":  syncCursor(syncCursorScope("did:aw:other", "acme.example", "main:acme.example", "https://aweb.example"), at),
		"another team":    syncCursor(syncCursorScope("did:aw:person", "acme.example", "crew:acme.example", "https://aweb.example"), at),
		"another service": syncCursor(syncCursorScope("did:aw:person", "acme.example", "main:acme.example", "https://other.example"), at),
		"another form":    "s2." + scope.current + ".abc",
		"an older scope":  "s4." + scope.older + ".1",
		"no form":         "." + scope.current + ".1",
		"no scope":        "s2..1",
		"no time":         "s4." + scope.current + ".",
		"a negative":      "s4." + scope.current + ".-5",
		"too long":        "s4." + scope.current + "." + strings.Repeat("1", mailSyncMaxCursor),
		"nothing":         "",
	} {
		if got, ok := parseSyncCursor(other, scope); ok {
			t.Errorf("the cursor of %s was read as %v", name, got)
		}
	}
}

// A line in that is too long is read to its end and dropped; the next line is
// read as itself.
func TestMailSyncReadsLinesOfABoundedLength(t *testing.T) {
	long := strings.Repeat("x", mailSyncMaxLineIn+2)
	exact := strings.Repeat("y", mailSyncMaxLineIn)
	reader := bufio.NewReaderSize(strings.NewReader("one\r\n"+long+"\n"+exact+"\nlast"), 64*1024)
	type read struct {
		line    string
		tooLong bool
		end     bool
	}
	var got []read
	for {
		line, tooLong, err := readSyncLine(reader)
		got = append(got, read{string(line), tooLong, err != nil})
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("read: %v", err)
			}
			break
		}
	}
	want := []read{{"one", false, false}, {"", true, false}, {exact, false, false}, {"last", false, true}}
	if !slices.Equal(got, want) {
		t.Fatalf("read %d lines: %v", len(got), func() (lens []string) {
			for _, r := range got {
				lens = append(lens, fmt.Sprintf("%d bytes, too long %v, end %v", len(r.line), r.tooLong, r.end))
			}
			return lens
		}())
	}
}

// The sync is for a program, and says so.
func TestMailSyncRequiresProgramOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := newRootCommand(&stdout, &stderr)
	root.SetArgs([]string{"mail", "sync"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "add --json") {
		t.Fatalf("mail sync without --json = %v, want the refusal", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("the refusal printed lines: %q", stdout.String())
	}
}

// A line in that is no op, whole and exact, is answered bad_line, with the id
// that it gave, and does nothing. A field that the client does not know may be
// a misspelled one: a send whose message_id was dropped would make a second
// mail when it is tried again.
func TestMailSyncRefusesALineThatIsNoOp(t *testing.T) {
	const thread, message = "c1111111-2222-4333-8444-555555555555", "a1111111-2222-4333-8444-555555555555"
	send := func(rest string) string {
		return `{"op":"send","id":"s","conversation_id":"` + thread + `",` + rest + `}`
	}
	for line, id := range map[string]string{
		`not json`: "", `[]`: "", `null`: "", `"send"`: "", `{"op":"send"`: "",
		`{"op":"sync"} {"op":"sync"}`:                                      "",
		`{"op":"dance","id":"s"}`:                                          "s",
		`{"id":"s"}`:                                                       "s",
		`{"op":"sync","id":"s"}`:                                           "s",
		`{"op":"sync","body":"b"}`:                                         "",
		`{"op":"sync","since":"s4.0.0"}`:                                   "",
		`{"op":"sync","op":"sync"}`:                                        "",
		send(`"body":"b","mesage_id":"` + message + `"`):                   "s",
		send(`"body":"b","body":"c"`):                                      "s",
		send(`"body":"b","Body":"c"`):                                      "s",
		send(`"body":7`):                                                   "s",
		send(`"body":""`):                                                  "s",
		send(`"body":"b","subject":"A title"`):                             "s",
		send(`"body":"b","to":"bob"`):                                      "s",
		send(`"body":"b","message_id":"A1111111"`):                         "s",
		send(`"body":"b","team_id":"ops:acme.example"`):                    "s",
		`{"op":"send","id":"s","to":"bob","body":"b"}`:                     "s",
		`{"op":"send","id":"s","body":"b"}`:                                "s",
		`{"op":"send","id":" ","to":"b","subject":"s","body":"b"}`:         " ",
		`{"op":"send","to":"bob","subject":"s","body":"b"}`:                "",
		`{"op":"send","id":"s","conversation_id":"the thread","body":"b"}`: "s",
		`{"op":"send","id":"s","conversation_id":"` + strings.ToUpper(thread) + `","body":"b"}`:                 "s",
		`{"op":"send","id":"` + strings.Repeat("i", mailSyncMaxID+1) + `","to":"bob","subject":"s","body":"b"}`: "",
	} {
		s, out, _ := testSync()
		sends := make(chan syncOp, 1)
		s.readLine(t.Context(), []byte(line), sends)
		lines := syncLinesOf(t, out)
		if len(lines) != 1 || lines[0]["type"] != "error" || lines[0]["code"] != syncBadLine || lines[0]["message"] == "" {
			t.Errorf("the line %s was answered %v", line, lines)
			continue
		}
		if got, _ := lines[0]["id"].(string); got != id {
			t.Errorf("the line %s was answered with the id %q; want %q", line, got, id)
		}
		if len(sends) != 0 || len(s.asked) != 0 {
			t.Errorf("the line %s was refused, and did something", line)
		}
	}
	for _, line := range []string{
		`{"op":"sync"}`, ` {"op":"sync"} `, send(`"body":"b"`), send(`"body":"b","message_id":"` + message + `"`),
		`{"op":"send","id":"s","to":"bob","subject":"s","body":"b"}`,
	} {
		s, out, _ := testSync()
		sends := make(chan syncOp, 1)
		s.readLine(t.Context(), []byte(line), sends)
		if out.String() != "" || len(sends)+len(s.asked) != 1 {
			t.Errorf("the line %s was answered %q, with %d sends and %d catch-ups", line, out.String(), len(sends), len(s.asked))
		}
	}
}

// Only an answer of the service says that a mail was not sent.
func TestMailSyncNamesASendThatFailed(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"the service refused it":                        {fmt.Errorf("send: %w", &awid.APIError{StatusCode: 403, Body: "no"}), syncRefused},
		"the service failed":                            {fmt.Errorf("send: %w", &awid.APIError{StatusCode: 500}), syncUnknownOutcome},
		"a proxy answered for it":                       {&awid.APIError{StatusCode: 502, Body: "bad gateway"}, syncUnknownOutcome},
		"nobody has the address":                        {fmt.Errorf("send: %w", &awid.RecipientResolutionError{}), syncNotSent},
		"the registry was not reached":                  {fmt.Errorf("standing: %w", &awid.RegistryError{}), syncNotSent},
		"nothing answered":                              {&awid.OutcomeUnknownError{}, syncUnknownOutcome},
		"the connection broke":                          {io.ErrUnexpectedEOF, syncUnknownOutcome},
		"the service could not ask who has the address": {&awid.APIError{StatusCode: 503, Body: noRegistryAnswer}, syncNotSent},
		"a 503 that does not say so":                    {&awid.APIError{StatusCode: 503, Body: `{"detail":"later"}`}, syncUnknownOutcome},
	} {
		if got := syncSendFailure(c.err); got != c.code {
			t.Errorf("%s: %s, want %s", name, got, c.code)
		}
	}
}

// The process's event stream keeps no retained event cursor: that cursor is
// one file for the person, the team and the service, which `aweb events
// stream --human` keeps, and a second process on it would skip what the first
// one read. The catch-up is the process's cursor.
func TestMailSyncStreamKeepsNoEventCursor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	source := (&mailSync{}).events()
	if !source.noCursor {
		t.Fatal("the process's event stream takes the retained event cursor; want none")
	}
	if err := source.remember("cursor-1"); err != nil {
		t.Fatalf("remember: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "aweb-standing", "event-cursors")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stream with no cursor wrote the retained event cursor (stat: %v)", err)
	}
}
