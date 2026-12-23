package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
<<<<<<< HEAD
	"regexp"
	"runtime"
	"slices"
=======
	"slices"
	"strconv"
>>>>>>> origin/one-organisation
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
		p.mu.Lock()
		p.asked = append(p.asked, syncAsked{signer, r.Method + " " + syncIDInPath.ReplaceAllString(r.URL.Path, "{id}")})
		p.mu.Unlock()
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
	in     *io.PipeWriter
	lines  chan map[string]any
	stderr *syncBuffer
	exit   chan error
	all    []string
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
	timeout := time.After(45 * time.Second)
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
			r.t.Fatalf("no %s in 45 s; the lines:\n%s\n%s", what, strings.Join(r.all, "\n"), r.stderr.String())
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
<<<<<<< HEAD
	bob := w.person.Person.DIDKey
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	sends := func(what string, args ...string) (messageID, conversationID string) {
=======

	start := func(since string, flags ...string) (*io.PipeWriter, <-chan mailSyncLine, <-chan error) {
>>>>>>> origin/one-organisation
		t.Helper()
		out := run(args...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("%s: exit %d, %s %s", what, out.exit, out.stdout, out.stderr)
		}
<<<<<<< HEAD
		messageID, _ = answer["message_id"].(string)
		conversationID, _ = answer["conversation_id"].(string)
		if messageID == "" || conversationID == "" {
			t.Fatalf("%s: %s", what, out.stdout)
		}
		return messageID, conversationID
=======
		root.SetArgs(append(args, flags...))
		go func() {
			err := root.ExecuteContext(ctx)
			_ = publish.Close()
			done <- err
			close(done)
		}()
		go func() {
			defer close(lines)
			dec := json.NewDecoder(out)
			for {
				var line mailSyncLine
				if dec.Decode(&line) != nil {
					return
				}
				select {
				case lines <- line:
				case <-ctx.Done():
					return
				}
			}
		}()
		t.Cleanup(func() {
			_ = write.Close()
			_ = out.Close()
		})
		return write, lines, done
>>>>>>> origin/one-organisation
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
	want := []string{"ready", "thread " + threadA, "mail " + a1, "mail " + a2, "thread " + threadB, "mail " + b1, "synced"}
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
<<<<<<< HEAD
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
	if posts := countOf(asked, "POST /api/v1/messages"); posts != 1 || len(asked) != 2 {
		t.Fatalf("a send into a listed thread sent %d times, of %d requests; it may ask 2:\n%s", posts, len(asked), counted(asked))
	}
	inbox := run(append([]string{"mail", "inbox"}, asBob...)...).inbox(t)
	if got := message(t, inbox, a4); got.Body != "Again, from the founder" || got.VerificationStatus != awid.Verified || got.FromStableID != founder.ID {
		t.Fatalf("Bob received %+v, want the founder's verified mail", got)
=======
	first := await(lines, func(line mailSyncLine) bool { return line.ID == op.ID })
	if first.Type != "sent" || first.MessageID == "" || first.ConversationID == "" {
		t.Fatalf("want send receipt: %+v", first)
	}
	rowFor := func(lines <-chan mailSyncLine, id string) *awid.InboxMessage {
		t.Helper()
		return await(lines, func(line mailSyncLine) bool { return line.Mail != nil && line.Mail.MessageID == id }).Mail
	}
	// The new thread's line comes before its first mail: the service's row,
	// without what nobody checked, and with the title that the process holds
	// verified, the subject of that first mail.
	var thread *awid.ConversationItem
	firstLine := await(lines, func(line mailSyncLine) bool {
		if line.Type == "thread" && line.Thread != nil && line.Thread.ConversationID == first.ConversationID {
			thread = line.Thread
		}
		return line.Mail != nil && line.Mail.MessageID == first.MessageID
	})
	row := firstLine.Mail
	if thread == nil {
		t.Fatal("the mail of a new thread came with no thread line before it")
	}
	if thread.Title != op.Subject || thread.FirstMessageID != first.MessageID || thread.Status == "" || len(thread.ParticipantDetails) != 2 ||
		thread.Subject != "" || thread.LastMessagePreview != "" || thread.LastMessageFrom != "" || thread.LastMessageAt == "" {
		t.Fatalf("the new thread's line: %+v", thread)
	}
	if row.ToStableID != recipient.StableID || row.ToDID != recipient.DIDKey || row.VerificationStatus != awid.Verified ||
		row.Body != op.Body || row.Signature != "" || row.SignedPayload != "" || row.ConversationID != first.ConversationID {
		t.Fatalf("unexpected verified recipient binding or row: %+v", row)
	}
	op = mailSyncOp{Op: "send", ID: "continuation", ConversationID: first.ConversationID, Body: "Stored route"}
	if err := enc.Encode(op); err != nil {
		t.Fatal(err)
	}
	second := await(lines, func(line mailSyncLine) bool { return line.ID == op.ID })
	if second.Type != "sent" || second.MessageID == "" || second.ConversationID != first.ConversationID {
		t.Fatalf("the send did not continue the stored route: %+v", second)
	}
	rowFor(lines, second.MessageID)
	if got := countMailPosts(t, receipts); got != beforePosts+2 {
		t.Fatalf("expected exactly two submitted mails, got %d", got-beforePosts)
	}
	// A mail whose signed field is a line comes with it, beside the mail, as
	// its sender signed it: the person's rename. A plain mail comes with none.
	op = mailSyncOp{Op: "send", ID: "rename", ConversationID: first.ConversationID, Body: "title: Selected person sync, renamed"}
	if err := enc.Encode(op); err != nil {
		t.Fatal(err)
	}
	renamed := await(lines, func(line mailSyncLine) bool { return line.ID == op.ID })
	if renamed.Type != "sent" {
		t.Fatalf("the rename was not sent: %+v", renamed)
	}
	renameLine := await(lines, func(line mailSyncLine) bool { return line.Mail != nil && line.Mail.MessageID == renamed.MessageID })
	if got := renameLine.ThreadLine; got == nil || got.Key != awid.LineTitle || got.Value == nil || *got.Value != "Selected person sync, renamed" {
		t.Fatalf("the rename's sync line carries %+v; want its title line", got)
	}
	if raw, err := json.Marshal(renameLine); err != nil || !strings.Contains(string(raw), `"thread_line":{"key":"title","value":"Selected person sync, renamed"}`) {
		t.Fatalf("the rename's sync line in JSON: %s, %v", raw, err)
	}
	if firstLine.ThreadLine != nil {
		t.Fatalf("a plain mail's sync line carries %+v", firstLine.ThreadLine)
	}
	// Beside the field, the mail keeps its sender as a plain mail of the same
	// sender has it: a reader checks the sender itself before a line counts.
	if got := renameLine.Mail; got.VerificationStatus != awid.Verified || got.FromStableID == "" || got.FromDID == "" ||
		got.FromStableID != row.FromStableID || got.FromDID != row.FromDID || got.FromAddress != row.FromAddress ||
		got.FromAlias != row.FromAlias || got.FromAgentID != row.FromAgentID || got.ToStableID != row.ToStableID {
		t.Fatalf("the rename's sender on its sync line: %+v; want the plain mail's %+v", got, row)
	}

	// A send with a message_id never makes a second mail: given again under
	// it, its line says sent_before, in the thread of the first send; another
	// mail under it is a conflict; an ID in another form is refused unsent.
	chosen := newMessageID(t)
	// From here every line read is noted: the mails printed, and for each
	// whether a synced line followed it, which is the watch done with it.
	printedMail, settled, lastSynced := map[string]bool{}, map[string]bool{}, ""
	read := func() mailSyncLine {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("mail sync closed before the expected line")
			}
			switch {
			case line.Mail != nil:
				printedMail[line.Mail.MessageID] = true
			case line.Type == "synced":
				lastSynced = line.Cursor
				for id := range printedMail {
					settled[id] = true
				}
			}
			return line
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return mailSyncLine{}
	}
	settle := func(messageID string) {
		t.Helper()
		for !settled[messageID] {
			read()
		}
	}
	answer := func(op mailSyncOp) mailSyncLine {
		t.Helper()
		if err := enc.Encode(op); err != nil {
			t.Fatal(err)
		}
		for {
			if line := read(); line.ID == op.ID {
				return line
			}
		}
	}
	posts := countMailPosts(t, receipts)
	if line := answer(mailSyncOp{Op: "send", ID: "badid", ConversationID: first.ConversationID, Body: "No", MessageID: strings.ToUpper(chosen)}); line.Code != "bad_line" {
		t.Fatalf("a message_id in another form was not refused: %+v", line)
	}
	if got := countMailPosts(t, receipts); got != posts {
		t.Fatalf("a refused message_id submitted %d mail requests", got-posts)
	}
	opened := answer(mailSyncOp{Op: "send", ID: "chosen", To: recipient.StableID, Subject: "Chosen ID", Body: "Once", MessageID: chosen})
	if opened.Type != "sent" || opened.MessageID != chosen || opened.Result != resultSent || opened.ConversationID == "" {
		t.Fatalf("a send with a message_id: %+v", opened)
	}
	again := answer(mailSyncOp{Op: "send", ID: "again", To: recipient.StableID, Subject: "Chosen ID", Body: "Once", MessageID: chosen})
	if again.Type != "sent" || again.MessageID != chosen || again.Result != resultSentBefore || again.ConversationID != opened.ConversationID {
		t.Fatalf("the same send again: %+v, first %+v", again, opened)
	}
	other := answer(mailSyncOp{Op: "send", ID: "other", ConversationID: opened.ConversationID, Body: "Another mail", MessageID: chosen})
	if other.Type != "error" || other.Code != messageIDConflictCode || other.Result != resultConflict || other.MessageID != chosen {
		t.Fatalf("another mail under the message_id: %+v", other)
	}
	settle(chosen)

	// {"op":"sync"} asks for a catch-up now: a thread line for each thread
	// whose row changed since its line, and then the last synced line again.
	// A mail in a thread that is printed already prints no thread line, so
	// one more mail there changes that thread's row.
	more := answer(mailSyncOp{Op: "send", ID: "more", ConversationID: first.ConversationID, Body: "Changes the row"})
	if more.Type != "sent" {
		t.Fatalf("the send that changes the thread's row: %+v", more)
	}
	settle(more.MessageID)
	quiet := lastSynced
	// The watch may print a synced line of its own at any time, so a
	// catch-up is read up to the answer of a send given after it: the
	// process answers its lines in order.
	marks := 0
	catchUp := func() (printed []mailSyncLine) {
		t.Helper()
		if _, err := io.WriteString(write, `{"op":"sync"}`+"\n"); err != nil {
			t.Fatal(err)
		}
		marks++
		mark := mailSyncOp{Op: "send", ID: "mark" + strconv.Itoa(marks), To: notInTeam, Subject: "Mark", Body: "Not sent"}
		if err := enc.Encode(mark); err != nil {
			t.Fatal(err)
		}
		for {
			line := read()
			if line.ID == mark.ID {
				return printed
			}
			printed = append(printed, line)
		}
	}
	// What a catch-up printed, less the watch's own synced lines at the same
	// cursor: its thread lines, and last its synced line at that cursor.
	isSynced := func(line mailSyncLine) bool { return line == mailSyncLine{Type: "synced", Cursor: quiet} }
	threadsOf := func(printed []mailSyncLine) []mailSyncLine {
		t.Helper()
		if len(printed) == 0 || !isSynced(printed[len(printed)-1]) {
			t.Fatalf("a catch-up printed %+v, want a synced line at %q last", printed, quiet)
		}
		return slices.DeleteFunc(slices.Clone(printed), isSynced)
	}
	changed := threadsOf(catchUp())
	if len(changed) != 1 || changed[0].Type != "thread" || changed[0].Thread.ConversationID != first.ConversationID ||
		changed[0].Thread.Title != "Selected person sync" || changed[0].Thread.LastMessageAt == thread.LastMessageAt {
		t.Fatalf("a catch-up after one thread changed printed %+v, want that thread's line", changed)
	}
	if changed := threadsOf(catchUp()); len(changed) != 0 {
		t.Fatalf("a catch-up after nothing changed printed %+v", changed)
	}
	// A sync op has no other field.
	if line := answer(mailSyncOp{Op: "sync", ID: "extra"}); line.Type != "error" || line.Code != "bad_line" {
		t.Fatalf("a sync op with an id: %+v", line)
	}
	finish(write, done)

	historyReads := countMailSyncHistoryReads(t, receipts)
	write, lines, done = start(initial.Cursor)
	rowFor(lines, first.MessageID)
	rowFor(lines, second.MessageID)
	rowFor(lines, chosen)
	rowFor(lines, more.MessageID)
	recovered := await(lines, func(line mailSyncLine) bool { return line.Type == "synced" })
	scope := mailSyncCursorScope(founder.ID, founder.Domain, team, w.stack.ServerURL)
	if parsed := parseMailSyncCursor(recovered.Cursor, scope); parsed == "" {
		t.Fatalf("catch-up supplied no usable cursored watermark: %q", recovered.Cursor)
	}
	finish(write, done)
	// A resume reads the list of threads once, and no thread's history.
	if got := countMailSyncHistoryReads(t, receipts) - historyReads; got != 1 {
		t.Fatalf("resume with four changes made %d list and history requests, want the one list read", got)
	}

	write, lines, done = start(recovered.Cursor, "--keepalive")
	if ready := await(lines, func(line mailSyncLine) bool { return line.Type == "ready" }); ready.Type != "ready" {
		t.Fatalf("unexpected ready: %+v", ready)
	}
	// An idle resume prints the threads, with no title: this process holds
	// no first mail. Then it is synced where it was.
	listed := map[string]bool{}
	for idle := true; idle; {
		select {
		case line := <-lines:
			if line.Type == "thread" && line.Thread != nil && line.Thread.Title == "" && line.Thread.LastMessagePreview == "" {
				listed[line.Thread.ConversationID] = true
				continue
			}
			if line.Type != "synced" || line.Cursor != recovered.Cursor {
				t.Fatalf("idle resume replayed history or changed its cursor: %+v", line)
			}
			idle = false
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if !listed[first.ConversationID] || !listed[opened.ConversationID] || len(listed) != 2 {
		t.Fatalf("idle resume listed the threads %v", listed)
	}
	// With --keepalive, an idle sync that hears the server's heartbeat says
	// so, with a line that is only its type.
	silent := time.Now()
	select {
	case line := <-lines:
		if line != (mailSyncLine{Type: "keepalive"}) {
			t.Fatalf("an idle sync with --keepalive printed %+v", line)
		}
		if silence := time.Since(silent); silence < eventsKeepaliveEvery-5*time.Second {
			t.Fatalf("a keepalive line came after only %s of silence", silence)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
>>>>>>> origin/one-organisation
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
		`{"op":"dance","id":"x-5"}`: "x-5",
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
	if said := fourth.stderr.String(); !strings.Contains(said, "cursor") {
		t.Fatalf("a cursor of another copy was taken in silence: %q", said)
	}
	fourth.ends()
}

// A cursor is for one person in one team, and says the time of the newest
// activity that the program holds.
func TestMailSyncCursor(t *testing.T) {
	scope := syncCursorScope("did:aw:person", "acme.example", "main:acme.example")
	at := time.Date(2026, 12, 13, 22, 59, 1, 47531000, time.UTC)
	cursor := syncCursor(scope, at)
	if got, ok := parseSyncCursor(cursor, scope); !ok || !got.Equal(at) {
		t.Fatalf("the cursor %q is read as %v, %v; want %v", cursor, got, ok, at)
	}
	if got, ok := parseSyncCursor(syncCursor(scope, time.Time{}), scope); !ok || !got.IsZero() {
		t.Fatalf("the cursor of an empty copy is read as %v, %v", got, ok)
	}
	for name, other := range map[string]string{
		"another person": syncCursor(syncCursorScope("did:aw:other", "acme.example", "main:acme.example"), at),
		"another team":   syncCursor(syncCursorScope("did:aw:person", "acme.example", "crew:acme.example"), at),
		"another form":   "s2." + scope + ".abc",
		"no time":        "s1." + scope + ".",
		"a negative":     "s1." + scope + ".-5",
		"too long":       "s1." + scope + "." + strings.Repeat("1", mailSyncMaxCursor),
		"nothing":        "",
	} {
		if got, ok := parseSyncCursor(other, scope); ok {
			t.Errorf("the cursor of %s was read as %v", name, got)
		}
	}
}

<<<<<<< HEAD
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

// Only an answer of the service says that a mail was not sent.
func TestMailSyncNamesASendThatFailed(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"the service refused it":       {fmt.Errorf("send: %w", &awid.APIError{StatusCode: 403, Body: "no"}), syncRefused},
		"the registry was not reached": {fmt.Errorf("standing: %w", &awid.RegistryError{}), syncNotSent},
		"nothing answered":             {&awid.OutcomeUnknownError{}, syncUnknownOutcome},
		"the connection broke":         {io.ErrUnexpectedEOF, syncUnknownOutcome},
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
=======
// Sync sends into a conversation only when it reads as plaintext
// (docs/mail-and-chat.md, A program's copy of a person's mail). Where its
// encryption cannot be told, `mail reply` and `mail send --conversation-id`
// send plaintext with a notice (TestTheBridgesReplyInALongConversationIsSentInPlaintext);
// sync answers not_sent and sends nothing. The service here is a server of
// before the conversation's `encrypted` field, over a thread longer than its
// page.
func TestMailSyncSendsNothingWhereReplyWouldSendPlaintextWithANotice(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	proxy := &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, proxy.serve)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, _ := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	recipient := w.person.Person
	registry, err := registrysel.Client(resolver, recipient.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	address := recipient.Domain + "/recipient"
	if _, err := registry.RegisterAddressAt(ctx, recipient.RegistryURL, recipient.Domain, "recipient", recipient.StableID, recipient.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	admitted, err := addTeamMember(ctx, teamAddMemberRequest{
		Namespace: w.domain, Team: "admin", Name: "recipient", Address: address, DID: recipient.DIDKey,
		DIDAW: recipient.StableID, Global: true, Registry: w.pin,
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	recipientSelection := personTerminal(w.person)
	if _, err := executePersonInstallCert(ctx, recipientSelection, w.domain, "admin", admitted.CertificateID, w.pin, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, recipientSelection, w.stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}

	in, write := io.Pipe()
	out, publish := io.Pipe()
	root := newRootCommand(publish, io.Discard)
	root.SetIn(in)
	root.SetArgs([]string{"mail", "sync", "--json", "--team", team, "--human", founder.ID, "--human-domain", founder.Domain})
	done := make(chan error, 1)
	go func() {
		done <- root.ExecuteContext(ctx)
		_ = publish.Close()
	}()
	lines := make(chan mailSyncLine, 16)
	go func() {
		defer close(lines)
		dec := json.NewDecoder(out)
		for {
			var line mailSyncLine
			if dec.Decode(&line) != nil {
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() { _ = write.Close(); _ = out.Close() })
	await := func(predicate func(mailSyncLine) bool) mailSyncLine {
		t.Helper()
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatal("mail sync closed before the expected line")
				}
				if predicate(line) {
					return line
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	await(func(line mailSyncLine) bool { return line.Type == "synced" })
	enc := json.NewEncoder(write)
	if err := enc.Encode(mailSyncOp{Op: "send", ID: "first", To: recipient.StableID, Subject: "Long", Body: "The start"}); err != nil {
		t.Fatal(err)
	}
	first := await(func(line mailSyncLine) bool { return line.ID == "first" })
	if first.Type != "sent" || first.ConversationID == "" {
		t.Fatalf("want send receipt: %+v", first)
	}
	await(func(line mailSyncLine) bool { return line.Mail != nil && line.Mail.MessageID == first.MessageID })

	proxy.set(func(p *idProxy) { p.long = true })
	sends := len(proxy.sent())
	if err := enc.Encode(mailSyncOp{Op: "send", ID: "untold", ConversationID: first.ConversationID, Body: "Must not go"}); err != nil {
		t.Fatal(err)
	}
	if line := await(func(line mailSyncLine) bool { return line.ID == "untold" }); line.Type != "error" || line.Code != "not_sent" || !strings.Contains(line.Message, "plaintext mode could not be verified") {
		t.Fatalf("wanted not_sent: %+v", line)
	}
	if got := len(proxy.sent()); got != sends {
		t.Fatalf("%d mails went to the service", got-sends)
	}
	_ = write.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
>>>>>>> origin/one-organisation
	}
}
