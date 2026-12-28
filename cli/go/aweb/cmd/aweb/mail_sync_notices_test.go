package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// Conversation and message IDs of the notice tests.
const (
	noticeThread    = "c1111111-2222-4333-8444-555555555555"
	noticeParent    = "c2222222-2222-4333-8444-555555555555"
	noticeResolve   = "a1111111-2222-4333-8444-555555555555"
	noticeOrdinary  = "a2222222-2222-4333-8444-555555555555"
	noticePrinted   = "a3333333-2222-4333-8444-555555555555"
	noticeExpected  = "a4444444-2222-4333-8444-555555555555"
	noticeRecipient = "did:key:z6MkPerson"
)

// noticeMailOf is a signed mail of the agent to the person in conversation,
// with the act act when it is not empty.
func noticeMailOf(messageID, conversation, body, act string, status awid.VerificationStatus) awid.InboxMessage {
	envelope := &awid.MessageEnvelope{
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", ToDID: noticeRecipient, ToStableID: "did:aw:person",
		Type: "mail", MessageID: messageID, ConversationID: conversation, Body: body,
	}
	if act != "" {
		envelope.ThreadAct = &awid.ThreadAct{Act: act}
	}
	return awid.InboxMessage{
		MessageID: messageID, ConversationID: conversation,
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", FromAlias: "helper",
		Body: body, SignedPayload: awid.CanonicalJSON(envelope), Signature: "sig", VerificationStatus: status,
		CreatedAt: "2026-12-22T00:10:00Z",
	}
}

// A resolve or reopen notice is a verified mail whose sender signed the act,
// with the body that makes it a notice for the service. Nothing else is.
func TestMailSyncNoticeIsASignedResolveOrReopen(t *testing.T) {
	for name, tc := range map[string]struct {
		mail awid.InboxMessage
		want bool
	}{
		"a resolve":                     {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified), true},
		"a reopen":                      {noticeMailOf(noticeResolve, noticeThread, "Reopened.", awid.ThreadReopen, awid.Verified), true},
		"a custodial resolve":           {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerifiedCustodial), true},
		"an unverified resolve":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Unverified), false},
		"a resolve whose check failed":  {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Failed), false},
		"a resolve not checked for now": {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerificationStale), false},
		"a resolve with other words":    {noticeMailOf(noticeResolve, noticeThread, "Done, resolving.", awid.ThreadResolve, awid.Verified), false},
		"the words with no act":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", "", awid.Verified), false},
		"a withdraw":                    {noticeMailOf(noticeResolve, noticeThread, "Withdrawn: Blue?", awid.ThreadWithdraw, awid.Verified), false},
		"a resolve of another thread":   {noticeMailOf(noticeResolve, noticeParent, "Resolved.", awid.ThreadResolve, awid.Verified), false},
	} {
		if got := isThreadStateNotice(tc.mail, noticeThread); got != tc.want {
			t.Errorf("%s: a notice %v; want %v", name, got, tc.want)
		}
		// Before the check: the act and the words, whatever the check says.
		looks := tc.want || strings.HasPrefix(name, "an unverified") || strings.HasPrefix(name, "a resolve whose check") || strings.HasPrefix(name, "a resolve not checked")
		if got := looksLikeThreadStateNotice(tc.mail, noticeThread); got != looks {
			t.Errorf("%s: looks like a notice %v; want %v", name, got, looks)
		}
	}
}

// fakeNotices is a participant stream and the reads of the follower. Each
// open takes the next of streams, and the last one again.
type fakeNotices struct {
	mu       sync.Mutex
	streams  []fakeNoticeStream
	opened   []string
	messages map[string]awid.InboxMessage
	failOnce map[string]bool
	// failAlways and threadFails are reads that fail each time.
	failAlways  map[string]error
	threadFails map[string]error
	items       map[string]mailThreadItem
	reads       []string
	threads     []string
	// rows are the threads whose line the follower asked for.
	rows     []string
	openedCh chan string
}

// fakeNoticeStream is one open: its refusal, or its frames, and then the end
// of the stream (EOF), or with hold no end until the stream's context ends.
type fakeNoticeStream struct {
	err    error
	frames []string
	hold   bool
}

func noticeFrame(event string, data any) string {
	raw, _ := json.Marshal(data)
	return fmt.Sprintf("event: %s\ndata: %s\n\n", event, raw)
}

func noticeHint(messageID, conversation, cursor string, seq int) string {
	return noticeFrame("mail_change", map[string]any{
		"message_id": messageID, "conversation_id": conversation, "recipient_key": noticeRecipient, "seq": seq, "cursor": cursor,
	})
}

func (f *fakeNotices) changes(ctx context.Context, _ time.Time, after string) (*awid.SSEStream, error) {
	f.mu.Lock()
	n := len(f.opened)
	f.opened = append(f.opened, after)
	open := f.streams[min(n, len(f.streams)-1)]
	f.mu.Unlock()
	if f.openedCh != nil {
		f.openedCh <- after
	}
	if open.err != nil {
		return nil, open.err
	}
	read, write := io.Pipe()
	go func() {
		for _, frame := range open.frames {
			if _, err := io.WriteString(write, frame); err != nil {
				return
			}
		}
		if open.hold {
			<-ctx.Done()
			_ = write.CloseWithError(ctx.Err())
			return
		}
		_ = write.Close()
	}()
	go func() {
		<-ctx.Done()
		_ = read.CloseWithError(ctx.Err())
	}()
	return awid.NewSSEStream(read), nil
}

func (f *fakeNotices) message(_ context.Context, messageID string) (awid.InboxMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, messageID)
	if f.failOnce[messageID] {
		delete(f.failOnce, messageID)
		return awid.InboxMessage{}, errors.New("the read did not reach the service")
	}
	if err := f.failAlways[messageID]; err != nil {
		return awid.InboxMessage{}, err
	}
	mail, ok := f.messages[messageID]
	if !ok {
		return awid.InboxMessage{}, errSyncNoticeGone
	}
	return mail, nil
}

func (f *fakeNotices) thread(_ context.Context, conversationID string) (mailThreadItem, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.threads = append(f.threads, conversationID)
	if err := f.threadFails[conversationID]; err != nil {
		return mailThreadItem{}, false, err
	}
	item, ok := f.items[conversationID]
	return item, ok, nil
}

func (f *fakeNotices) row(_ context.Context, mail awid.InboxMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, mail.ConversationID)
	return nil
}

func (f *fakeNotices) asked() (opened, reads, threads []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opened), slices.Clone(f.reads), slices.Clone(f.threads)
}

// noticeSync is a process with no service: its lines go to out.
func noticeSync() (*mailSync, *syncBuffer, *syncBuffer) {
	out, errOut := &syncBuffer{}, &syncBuffer{}
	return &mailSync{
		lines: &eventOutput{out: out, enc: json.NewEncoder(out)}, errOut: errOut, cancel: func() {},
		threads: map[string]awid.ConversationItem{}, seen: map[string]struct{}{},
		expected: map[string]struct{}{},
		held:     map[string]syncArrival{}, heldMore: make(chan struct{}, 1), titles: map[string]syncTitle{},
		asked: make(chan struct{}, 1),
	}, out, errOut
}

func linesOf(t *testing.T, out *syncBuffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, text := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if text == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatalf("a line out is not JSON: %q", text)
		}
		lines = append(lines, line)
	}
	return lines
}

// follow runs the follower until stop, and says when it ended by itself.
func follow(s *mailSync, src syncNoticeSource) (stop func(), ended <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.followNotices(ctx, src)
	}()
	return func() { cancel(); <-done }, done
}

func shortNoticeWaits(t *testing.T, hold time.Duration) {
	t.Helper()
	before := []time.Duration{mailSyncNoticeHold, mailSyncRetryInitial, mailSyncRetryMax, mailSyncNoticeLifetime}
	mailSyncNoticeHold, mailSyncRetryInitial, mailSyncRetryMax = hold, 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() {
		mailSyncNoticeHold, mailSyncRetryInitial, mailSyncRetryMax, mailSyncNoticeLifetime = before[0], before[1], before[2], before[3]
	})
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("no %s in 10 s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A hint for a mail that the process printed, or that the event stream said
// waits, is dropped with no read. Any other mail is read after the hold, and
// prints its line, after its thread's when the process has not printed that
// one: the person's own from another program. After the mail line of a resolve
// or reopen notice comes its thread's line with the thread's state and its
// parent.
func TestMailSyncNoticeFollowerPrintsWhatNoEventSays(t *testing.T) {
	shortNoticeWaits(t, 20*time.Millisecond)
	s, out, _ := noticeSync()
	s.deliver(noticeMailOf(noticePrinted, noticeParent, "Printed by a catch-up", "", awid.Verified))
	out.mu.Lock()
	out.buf.Reset()
	out.mu.Unlock()
	s.expect(noticeExpected)

	child := mailThreadItem{
		ConversationItem: awid.ConversationItem{ConversationType: "mail", ConversationID: noticeThread, Subject: "Review of the fix", LastMessageAt: "2026-12-22T00:10:00Z",
			LastMessagePreview: "Resolved.", LastMessageFrom: "helper", Title: "Review of the fix"},
		Thread: threadState{
			Resolved: true, ResolvedBy: noticeResolve, Questions: []threadQuestion{},
			ParentConversationID: noticeParent, threadParentCheck: threadParentCheck{ParentSourceID: "a5555555-2222-4333-8444-555555555555"},
		},
	}
	src := &fakeNotices{
		streams: []fakeNoticeStream{
			{frames: []string{
				noticeFrame("ready", map[string]any{}),
				noticeFrame("reset", map[string]any{"cursor": "c-0"}),
				noticeHint(noticePrinted, noticeParent, "c-1", 1),
				noticeHint(noticeExpected, noticeParent, "c-2", 2),
				noticeHint(noticeOrdinary, noticeParent, "c-3", 3),
				noticeHint(noticeResolve, noticeThread, "c-4", 4),
			}},
			{frames: []string{noticeFrame("ready", map[string]any{})}, hold: true},
		},
		messages: map[string]awid.InboxMessage{
			noticeOrdinary: noticeMailOf(noticeOrdinary, noticeParent, "From my other program", "", awid.Verified),
			noticeResolve:  noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified),
		},
		items: map[string]mailThreadItem{noticeThread: child},
	}
	stop, _ := follow(s, src)
	waitFor(t, "second stream", func() bool { opened, _, _ := src.asked(); return len(opened) >= 2 })
	stop()

	opened, reads, threads := src.asked()
	if !slices.Equal(opened[:2], []string{"", "c-4"}) {
		t.Fatalf("the streams opened after %q; want \"\" and then c-4", opened)
	}
	if !slices.Equal(reads, []string{noticeOrdinary, noticeResolve}) {
		t.Fatalf("the follower read %v; want only the mails that it did not know", reads)
	}
	if !slices.Equal(threads, []string{noticeThread}) {
		t.Fatalf("the follower read the state of %v; want only the notice's thread", threads)
	}
	if !slices.Equal(src.rows, []string{noticeParent}) {
		t.Fatalf("the follower asked for the lines of the threads %v; want the one of the ordinary mail", src.rows)
	}
	lines := linesOf(t, out)
	if got := shape(lines); !slices.Equal(got, []string{"mail " + noticeOrdinary, "mail " + noticeResolve, "thread " + noticeThread}) {
		t.Fatalf("the follower printed %v; want the ordinary mail's line, the notice's and then its thread's", got)
	}
	if own := mailOf(t, lines, noticeOrdinary); own["body"] != "From my other program" || own["verification_status"] != string(awid.Verified) {
		t.Fatalf("the line of the ordinary mail: %v", own)
	}
	mail := mailOf(t, lines, noticeResolve)
	if mail["body"] != "Resolved." || mail["conversation_id"] != noticeThread || mail["signed_payload"] != nil || mail["signature"] != nil {
		t.Fatalf("the notice's mail line: %v", mail)
	}
	thread, _ := lines[2]["thread"].(map[string]any)
	state, _ := thread["thread"].(map[string]any)
	// As every thread line: nothing that nobody checked (lineRow), and no
	// title, which this source did not check.
	for _, unchecked := range []string{"subject", "last_message_preview", "last_message_from", "title"} {
		if _, has := thread[unchecked]; has {
			t.Fatalf("the thread line has %s, which nobody checked: %v", unchecked, lines[2])
		}
	}
	if state["resolved"] != true || state["resolved_by"] != noticeResolve ||
		state["parent_conversation_id"] != noticeParent || state["parent_source_id"] != "a5555555-2222-4333-8444-555555555555" {
		t.Fatalf("the thread line: %v", lines[2])
	}
	if !s.printed(noticeResolve) {
		t.Fatal("the process does not remember the notice that it printed")
	}
	if row, listed := s.thread(noticeThread); !listed || row.Subject != "Review of the fix" {
		t.Fatalf("the process does not remember the thread's row: %v %v", row, listed)
	}
}

// A hint for a mail that the event stream says during the hold is dropped
// then, with no read and no wait for the rest of the hold.
func TestMailSyncNoticeHoldEndsWhenTheEventStreamSaysTheMail(t *testing.T) {
	shortNoticeWaits(t, 5*time.Second)
	s, out, _ := noticeSync()
	src := &fakeNotices{
		streams: []fakeNoticeStream{{frames: []string{
			noticeFrame("ready", map[string]any{}),
			noticeHint(noticeOrdinary, noticeParent, "c-1", 1),
			noticeFrame("cursor", map[string]any{"cursor": "c-2"}),
		}}, {frames: []string{noticeFrame("ready", map[string]any{})}, hold: true}},
		messages: map[string]awid.InboxMessage{noticeOrdinary: noticeMailOf(noticeOrdinary, noticeParent, "An ordinary mail", "", awid.Verified)},
	}
	start := time.Now()
	stop, _ := follow(s, src)
	time.Sleep(50 * time.Millisecond)
	s.expect(noticeOrdinary)
	waitFor(t, "second stream", func() bool { opened, _, _ := src.asked(); return len(opened) >= 2 })
	took := time.Since(start)
	stop()
	opened, reads, _ := src.asked()
	if len(reads) != 0 || opened[1] != "c-2" || out.String() != "" {
		t.Fatalf("a mail that the event stream said: read %v, streams after %q, lines %q", reads, opened, out.String())
	}
	if took > 2*time.Second {
		t.Fatalf("the hold lasted %s after the event stream said the mail", took)
	}
}

// A refusal that holds stops the follower alone, with one error line that
// has no id; the process goes on.
func TestMailSyncNoticeFollowerStopsAloneOnARefusal(t *testing.T) {
	for name, stream := range map[string]fakeNoticeStream{
		"forbidden":      {err: &awid.APIError{StatusCode: http.StatusForbidden, Body: "not this person"}},
		"no such stream": {err: &awid.APIError{StatusCode: http.StatusNotFound, Body: "Not Found"}},
		"closed for the person's authority": {frames: []string{
			noticeFrame("ready", map[string]any{}), noticeFrame("grant_revoked", map[string]any{}),
		}},
	} {
		t.Run(name, func(t *testing.T) {
			shortNoticeWaits(t, 20*time.Millisecond)
			s, out, _ := noticeSync()
			src := &fakeNotices{streams: []fakeNoticeStream{stream}}
			stop, ended := follow(s, src)
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the follower did not stop")
			}
			stop()
			lines := linesOf(t, out)
			if len(lines) != 1 || lines[0]["type"] != "error" || lines[0]["code"] != syncNoticesStopped || lines[0]["id"] != nil ||
				strings.Contains(fmt.Sprint(lines[0]["code"]), "cursor") || lines[0]["message"] == "" {
				t.Fatalf("a follower that stopped printed %v", lines)
			}
			if opened, _, _ := src.asked(); len(opened) != 1 {
				t.Fatalf("a refusal that holds was asked %d times", len(opened))
			}
		})
	}
}

// A stream that fails, a read that fails, and a team whose read budget is
// spent: the follower opens again, later each time, from the last frame that
// it handled, so the hint whose read failed comes again. A stream that ends
// at its deadline is renewed at once. None of it prints an error line.
func TestMailSyncNoticeFollowerOpensAgain(t *testing.T) {
	shortNoticeWaits(t, 10*time.Millisecond)
	mailSyncNoticeLifetime = 300 * time.Millisecond
	s, out, errOut := noticeSync()
	hinted := []string{
		noticeFrame("ready", map[string]any{}),
		noticeFrame("reset", map[string]any{"cursor": "c-0"}),
		noticeHint(noticeResolve, noticeThread, "c-1", 1),
	}
	src := &fakeNotices{
		openedCh: make(chan string, 16),
		streams: []fakeNoticeStream{
			{err: &awid.APIError{StatusCode: http.StatusServiceUnavailable, Body: "busy"}},
			{frames: []string{noticeFrame("verification_unavailable", map[string]any{})}},
			{frames: hinted},
			{frames: []string{noticeFrame("ready", map[string]any{}), noticeHint(noticeResolve, noticeThread, "c-1", 1)}, hold: true},
			{frames: []string{noticeFrame("ready", map[string]any{})}, hold: true},
		},
		messages: map[string]awid.InboxMessage{noticeResolve: noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified)},
		failOnce: map[string]bool{noticeResolve: true},
		items: map[string]mailThreadItem{noticeThread: {
			ConversationItem: awid.ConversationItem{ConversationType: "mail", ConversationID: noticeThread},
			Thread:           threadState{Resolved: true, ResolvedBy: noticeResolve, Questions: []threadQuestion{}},
		}},
	}
	stop, _ := follow(s, src)
	var after []string
	for len(after) < 5 {
		select {
		case a := <-src.openedCh:
			after = append(after, a)
		case <-time.After(10 * time.Second):
			t.Fatalf("the follower opened %d streams, after %q", len(after), after)
		}
	}
	stop()
	// Refused for now, closed for the read budget, a read that failed at c-0,
	// then the hint again from c-0, and at the deadline a new stream from c-1.
	if want := []string{"", "", "", "c-0", "c-1"}; !slices.Equal(after, want) {
		t.Fatalf("the streams opened after %q; want %q", after, want)
	}
	if got := shape(linesOf(t, out)); !slices.Equal(got, []string{"mail " + noticeResolve, "thread " + noticeThread}) {
		t.Fatalf("the follower printed %v; want the notice once", got)
	}
	if said := errOut.String(); !strings.Contains(said, "opens again") {
		t.Fatalf("a stream that failed said nothing on stderr: %q", said)
	}
}

// syncAgentWorld is a founded world whose service is behind a syncProxy, with
// an agent of the founder in the team. asFounder are the flags of the
// founder's commands, run runs one, and agent runs a mail command of the agent,
// whose home is seat.
type syncAgentWorld struct {
	proxy                    *syncProxy
	founderID, seatKey, seat string
	asFounder                []string
	run, agent               func(args ...string) commandRun
	world                    foundedWorld
}

func newSyncAgentWorld(t *testing.T, ctx context.Context, env ...string) syncAgentWorld {
	t.Helper()
	var backend string
	proxy := &syncProxy{}
	origin := proxy.serve(t, &backend)
	w := newFoundedWorld(t, ctx, append([]string{"AW_COMMAND_SERVER_PUBLIC_ORIGIN=" + strings.Replace(origin, "127.0.0.1", "localhost", 1)}, env...)...)
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, run := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}

	// The founder's retained custody issues a machine and a local seat: the
	// agent "helper" of the team.
	stack := w.stack
	stack.RegistryURL = w.pin
	record, err := awconfig.LoadHumanRecord(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	person := personWorld{Stack: stack, Domain: founder.Domain, Resolver: resolver, Person: record}
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	seat := person.seatUnderMachine(t, ctx, machine, machineID)
	seatKey := didKeyOfHome(t, seat)
	agentCert, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: "admin", Namespace: w.domain, DID: seatKey, Name: "helper", Local: true, Registry: w.pin,
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, w.domain, "admin", agentCert.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, w.stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}
	agent := func(args ...string) commandRun {
		return run(append([]string{"--identity-home", seat.Root, "mail"}, args...)...)
	}
	return syncAgentWorld{proxy: proxy, founderID: founder.ID, seatKey: seatKey, seat: seat.Root, asFounder: asFounder, run: run, agent: agent, world: w}
}

// On the real service: an agent's resolve and reopen of a child thread reach
// the person's sync at once, as the notice's mail line and then the thread's
// line with the state that `aweb mail threads --state --json` prints, its
// parent too. The agent's ordinary mail comes once, by the event stream, and
// the follower reads none of it. What the person sends with another program
// comes at once too.
func TestMailSyncPrintsAnAgentsResolveAndReopenAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSyncAgentWorld(t, ctx)
	proxy, seatKey, asFounder, run, agent := w.proxy, w.seatKey, w.asFounder, w.run, w.agent

	parent := agent("send", "--to-did", w.founderID, "--subject", "Fix the count", "--body", "I start on the count.").thread(t).ConversationID
	child := agent("send", "--to-did", w.founderID, "--subject", "Review of the fix", "--body", "The review starts.", "--parent", parent).thread(t).ConversationID

	mark := proxy.mark()
	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	sync.until("open stream", lineIs("connected"))
	waitFor(t, "the participant stream", func() bool { return countOf(proxy.all(mark), "GET /api/v1/messages/changes") > 0 })
	// The stream takes where the person's changes stand when it opens.
	time.Sleep(time.Second)

	// ---- the agent's ordinary mail: once, by the event stream ----
	const ordinary = 5
	mark = proxy.mark()
	for i := 1; i <= ordinary; i++ {
		sent := agent("send", "--conversation-id", parent, "--body", fmt.Sprintf("Step %d is done.", i)).thread(t)
		sync.until("line of step "+fmt.Sprint(i), func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			return line["type"] == "mail" && mail["message_id"] == sent.MessageID
		})
	}
	// Every hint has come, and had its hold. The service checks the
	// person's membership again for each hint, at most once a second in a
	// team (TEAM_PACE_SECONDS, server/src/aweb/messaging/mail_changes.py), so
	// the hints of a burst come one a second, and the resolve below is
	// measured with none of them before it.
	time.Sleep(time.Duration(ordinary+1)*time.Second + mailSyncNoticeHold)
	asked := proxy.since(mark, seatKey)
	// The event stream's arrival reads each mail once, to print its body
	// (printMail), as before the follower. Every read past those is the
	// follower's.
	reads := countOf(asked, "GET /api/v1/messages/{id}")
	t.Logf("%d ordinary mails of the agent: the event stream read each once to print it, and the follower read %d more; all that the person asked:\n%s",
		ordinary, reads-ordinary, counted(asked))
	if reads != ordinary {
		t.Fatalf("%d ordinary mails were read %d times; want once each, by the event stream, and no read of the follower", ordinary, reads)
	}
	if states := countOf(asked, "GET /api/v1/messages/conversations/{id}"); states != 0 {
		t.Fatalf("%d ordinary mails read whole threads %d times; want none", ordinary, states)
	}

	// The thread as the person's own client folds it.
	threadOf := func() map[string]any {
		t.Helper()
		out := run(append([]string{"mail", "threads", "--state"}, asFounder...)...)
		var page struct {
			Conversations []map[string]any `json:"conversations"`
		}
		if out.exit != 0 || json.Unmarshal(out.stdout, &page) != nil {
			t.Fatalf("threads --state: exit %d: %s %s", out.exit, out.stdout, out.stderr)
		}
		for _, item := range page.Conversations {
			if item["conversation_id"] == child {
				state, _ := item["thread"].(map[string]any)
				return state
			}
		}
		t.Fatalf("no thread %s in threads --state", child)
		return nil
	}

	for _, act := range []struct{ verb, body string }{{"resolve", "Resolved."}, {"reopen", "Reopened."}} {
		mark = proxy.mark()
		started := time.Now()
		agent(act.verb, child).thread(t)
		acted := time.Now()
		lines := sync.until("thread line after the "+act.verb, func(line map[string]any) bool {
			thread, _ := line["thread"].(map[string]any)
			return line["type"] == "thread" && thread["conversation_id"] == child
		})
		printed := time.Now()
		if len(lines) < 2 {
			t.Fatalf("the %s printed %v", act.verb, shape(lines))
		}
		notice, _ := lines[len(lines)-2]["mail"].(map[string]any)
		if lines[len(lines)-2]["type"] != "mail" || notice["body"] != act.body || notice["conversation_id"] != child {
			t.Fatalf("the %s printed %v; want its mail line before its thread line", act.verb, shape(lines))
		}
		if created, err := time.Parse(time.RFC3339Nano, fmt.Sprint(notice["created_at"])); err == nil {
			t.Logf("the %s: its thread line came %s after the notice was stored, %s after the command ended, %s after it started",
				act.verb, printed.Sub(created).Round(time.Millisecond), printed.Sub(acted).Round(time.Millisecond), printed.Sub(started).Round(time.Millisecond))
		}
		if took := printed.Sub(acted); took > 5*time.Second {
			t.Fatalf("the %s came %s after the command ended", act.verb, took)
		}
		thread, _ := lines[len(lines)-1]["thread"].(map[string]any)
		state, _ := thread["thread"].(map[string]any)
		if state["resolved"] != (act.verb == "resolve") || state["parent_conversation_id"] != parent {
			t.Fatalf("the thread line after the %s: %v", act.verb, thread)
		}
		// As every thread line: the title that the client checked, and
		// nothing that nobody checked.
		if thread["title"] != "Review of the fix" || thread["subject"] != nil || thread["last_message_preview"] != nil || thread["last_message_from"] != nil {
			t.Fatalf("the thread line after the %s has unchecked words, or no checked title: %v", act.verb, thread)
		}
		asked = proxy.since(mark, seatKey)
		t.Logf("the %s asked the service %d times for the person:\n%s", act.verb, len(asked), counted(asked))
		if reads := countOf(asked, "GET /api/v1/messages/{id}"); reads != 1 {
			t.Fatalf("the %s's mail was read %d times; want once", act.verb, reads)
		}
		if folded := threadOf(); !reflect.DeepEqual(state, folded) {
			t.Fatalf("the thread line after the %s has the state\n%v\nand threads --state folds\n%v", act.verb, state, folded)
		}
	}

	// ---- the person's own mail from another program, which no event says ----
	own := run(append([]string{"mail", "send", "--conversation-id", parent, "--body", "From my other program"}, asFounder...)...).thread(t)
	lines := sync.until("line of the person's own mail", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == own.MessageID
	})
	if mine := mailOf(t, lines, own.MessageID); mine["body"] != "From my other program" || mine["conversation_id"] != parent || mine["verification_status"] != string(awid.Verified) {
		t.Fatalf("the line of the person's own mail: %v", mine)
	}
	sync.ends()
}

// The second notice of the failure tests: a resolve of the parent thread.
const noticeParentResolve = "a6666666-2222-4333-8444-555555555555"

// resolvedItem is the row and state of conversation after the resolve by.
func resolvedItem(conversation, by string) mailThreadItem {
	return mailThreadItem{
		ConversationItem: awid.ConversationItem{ConversationType: "mail", ConversationID: conversation},
		Thread:           threadState{Resolved: true, ResolvedBy: by, Questions: []threadQuestion{}},
	}
}

// replayed is the frames of one stream: ready, a reset when first, and then
// the hints; a stream that comes again from its cursor gives them again.
func replayed(first bool, hints ...string) fakeNoticeStream {
	frames := []string{noticeFrame("ready", map[string]any{})}
	if first {
		frames = append(frames, noticeFrame("reset", map[string]any{"cursor": "c-0"}))
	}
	return fakeNoticeStream{frames: append(frames, hints...)}
}

func held() fakeNoticeStream {
	return fakeNoticeStream{frames: []string{noticeFrame("ready", map[string]any{})}, hold: true}
}

func countIn(values []string, value string) int {
	return len(slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v != value }))
}

// A hint whose read keeps failing is read mailSyncNoticeTries times, from a
// new stream each time; then the follower goes past it, asks for a catch-up,
// and the resolve after it prints.
func TestMailSyncNoticeFollowerGoesPastAReadThatKeepsFailing(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, errOut := noticeSync()
	hints := []string{noticeHint(noticeOrdinary, noticeParent, "c-1", 1), noticeHint(noticeResolve, noticeThread, "c-2", 2)}
	src := &fakeNotices{
		streams:    []fakeNoticeStream{replayed(true, hints...), replayed(false, hints...), replayed(false, hints...), held()},
		messages:   map[string]awid.InboxMessage{noticeResolve: noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified)},
		failAlways: map[string]error{noticeOrdinary: &awid.APIError{StatusCode: http.StatusInternalServerError, Body: "the read failed"}},
		items:      map[string]mailThreadItem{noticeThread: resolvedItem(noticeThread, noticeResolve)},
	}
	stop, _ := follow(s, src)
	waitFor(t, "the resolve's lines", func() bool { return len(shape(linesOf(t, out))) >= 2 })
	stop()
	_, reads, _ := src.asked()
	if countIn(reads, noticeOrdinary) != mailSyncNoticeTries || countIn(reads, noticeResolve) != 1 {
		t.Fatalf("the follower read %v; want the failing mail %d times, and then the resolve once", reads, mailSyncNoticeTries)
	}
	if got := shape(linesOf(t, out)); !slices.Equal(got, []string{"mail " + noticeResolve, "thread " + noticeThread}) {
		t.Fatalf("the follower printed %v; want the resolve after the failing hint", got)
	}
	if len(s.asked) != 1 {
		t.Fatal("a mail that the follower went past asked for no catch-up")
	}
	if said := errOut.String(); !strings.Contains(said, noticeOrdinary+" was not read 3 times; a catch-up reads it") {
		t.Fatalf("stderr: %q", said)
	}
}

// A notice whose thread's state is not read, also after mailSyncNoticeTries
// tries, prints its mail line alone (a program reads the state of a thread
// act's thread itself), and the next resolve prints.
func TestMailSyncNoticeWithAStateNotReadPrintsItsMailLineAlone(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, _ := noticeSync()
	hints := []string{noticeHint(noticeResolve, noticeThread, "c-1", 1), noticeHint(noticeParentResolve, noticeParent, "c-2", 2)}
	src := &fakeNotices{
		streams: []fakeNoticeStream{replayed(true, hints...), replayed(false, hints...), replayed(false, hints...), held()},
		messages: map[string]awid.InboxMessage{
			noticeResolve:       noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified),
			noticeParentResolve: noticeMailOf(noticeParentResolve, noticeParent, "Resolved.", awid.ThreadResolve, awid.Verified),
		},
		threadFails: map[string]error{noticeThread: errors.New("the conversation's signed mail does not establish its participant pair")},
		items:       map[string]mailThreadItem{noticeParent: resolvedItem(noticeParent, noticeParentResolve)},
	}
	stop, _ := follow(s, src)
	waitFor(t, "three lines", func() bool { return len(shape(linesOf(t, out))) >= 3 })
	stop()
	want := []string{"mail " + noticeResolve, "mail " + noticeParentResolve, "thread " + noticeParent}
	if got := shape(linesOf(t, out)); !slices.Equal(got, want) {
		t.Fatalf("the follower printed %v; want %v", got, want)
	}
	if _, _, threads := src.asked(); countIn(threads, noticeThread) != mailSyncNoticeTries {
		t.Fatalf("the state of the thread was read %v; want %d times", threads, mailSyncNoticeTries)
	}
	if len(s.asked) != 0 {
		t.Fatal("a notice whose mail line printed asked for a catch-up")
	}
}

// A mail that this client cannot decrypt prints with a catch-up, which knows
// its time: the follower asks for one and goes past it at once.
func TestMailSyncNoticeFollowerGoesPastAMailItCannotDecrypt(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, _ := noticeSync()
	src := &fakeNotices{
		streams:    []fakeNoticeStream{{frames: replayed(true, noticeHint(noticeOrdinary, noticeParent, "c-1", 1), noticeHint(noticeResolve, noticeThread, "c-2", 2)).frames, hold: true}},
		messages:   map[string]awid.InboxMessage{noticeResolve: noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified)},
		failAlways: map[string]error{noticeOrdinary: &awid.DecryptionError{Code: "encryption_key_missing"}},
		items:      map[string]mailThreadItem{noticeThread: resolvedItem(noticeThread, noticeResolve)},
	}
	stop, _ := follow(s, src)
	waitFor(t, "the resolve's lines", func() bool { return len(shape(linesOf(t, out))) >= 2 })
	stop()
	opened, reads, _ := src.asked()
	if len(opened) != 1 || !slices.Equal(reads, []string{noticeOrdinary, noticeResolve}) || len(s.asked) != 1 {
		t.Fatalf("streams %q, reads %v, catch-ups asked %d; want one stream, one read of each, one catch-up", opened, reads, len(s.asked))
	}
}

// A notice whose evidence cannot be read for now is held as every such mail,
// and the resolve after it prints. When its line is printed, its thread's
// line with the state follows.
func TestMailSyncNoticeWhoseEvidenceIsStaleIsHeld(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, _ := noticeSync()
	src := &fakeNotices{
		streams: []fakeNoticeStream{{frames: replayed(true, noticeHint(noticeResolve, noticeThread, "c-1", 1), noticeHint(noticeParentResolve, noticeParent, "c-2", 2)).frames, hold: true}},
		messages: map[string]awid.InboxMessage{
			noticeResolve:       noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerificationStale),
			noticeParentResolve: noticeMailOf(noticeParentResolve, noticeParent, "Resolved.", awid.ThreadResolve, awid.Verified),
		},
		items: map[string]mailThreadItem{
			noticeThread: resolvedItem(noticeThread, noticeResolve), noticeParent: resolvedItem(noticeParent, noticeParentResolve),
		},
	}
	stop, _ := follow(s, src)
	waitFor(t, "the second resolve's lines", func() bool { return len(shape(linesOf(t, out))) >= 2 })
	stop()
	if got := shape(linesOf(t, out)); !slices.Equal(got, []string{"mail " + noticeParentResolve, "thread " + noticeParent}) {
		t.Fatalf("the follower printed %v; want only the resolve whose evidence it read", got)
	}
	if !s.isHeld(noticeResolve) || s.heldNotices[noticeResolve] != noticeThread {
		t.Fatalf("the stale notice is not held: held %v, notices %v", s.held, s.heldNotices)
	}
	// Its evidence is read now (retryHeld prints its mail line), and then
	// the thread's state follows, once.
	s.deliver(noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified))
	s.heldNoticeStates(context.Background(), src)
	s.heldNoticeStates(context.Background(), src)
	want := []string{"mail " + noticeParentResolve, "thread " + noticeParent, "mail " + noticeResolve, "thread " + noticeThread}
	if got := shape(linesOf(t, out)); !slices.Equal(got, want) {
		t.Fatalf("after the evidence: %v; want %v", got, want)
	}
	if len(s.heldNotices) != 0 {
		t.Fatalf("a printed notice is still remembered: %v", s.heldNotices)
	}
}

// A reset after a cursor says that the stream skipped changes: it asks for a
// catch-up. The first reset, with no cursor, is where the stream starts: it
// asks for one only when the first catch-up began before it, as after a
// first open that failed.
func TestMailSyncNoticeResetAfterACursorAsksForACatchUp(t *testing.T) {
	for name, tc := range map[string]struct {
		streams      []fakeNoticeStream
		catchUpBegan bool
		asked        int
	}{
		"the first reset": {[]fakeNoticeStream{{frames: replayed(true, noticeFrame("cursor", map[string]any{"cursor": "c-1"})).frames, hold: true}}, false, 0},
		"a reset after a cursor": {[]fakeNoticeStream{
			replayed(true, noticeFrame("cursor", map[string]any{"cursor": "c-1"})),
			{frames: []string{noticeFrame("ready", map[string]any{}), noticeFrame("reset", map[string]any{"cursor": "c-9"})}, hold: true},
		}, false, 1},
		"the first reset after the catch-up began, the first open failed": {[]fakeNoticeStream{
			{err: &awid.APIError{StatusCode: http.StatusServiceUnavailable, Body: "busy"}},
			{frames: replayed(true).frames, hold: true},
		}, true, 1},
		"the first reset after the catch-up began, a slow open": {[]fakeNoticeStream{{frames: replayed(true).frames, hold: true}}, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			shortNoticeWaits(t, 5*time.Millisecond)
			s, _, _ := noticeSync()
			s.catchUpBegan = tc.catchUpBegan
			src := &fakeNotices{streams: tc.streams, openedCh: make(chan string, 4)}
			stop, _ := follow(s, src)
			for range tc.streams {
				<-src.openedCh
			}
			time.Sleep(50 * time.Millisecond)
			stop()
			if len(s.asked) != tc.asked {
				t.Fatalf("catch-ups asked: %d; want %d", len(s.asked), tc.asked)
			}
		})
	}
}

// The first stream opens before the first catch-up, and its hints wait for
// that catch-up: a mail that it printed is then known.
func TestMailSyncNoticeHintsWaitForTheFirstCatchUp(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	s, out, _ := noticeSync()
	caughtUp := make(chan struct{})
	s.firstCatchUp = caughtUp
	src := &fakeNotices{
		openedCh: make(chan string, 1),
		streams:  []fakeNoticeStream{{frames: replayed(true, noticeHint(noticePrinted, noticeParent, "c-1", 1), noticeHint(noticeResolve, noticeThread, "c-2", 2)).frames, hold: true}},
		messages: map[string]awid.InboxMessage{noticeResolve: noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified)},
		items:    map[string]mailThreadItem{noticeThread: resolvedItem(noticeThread, noticeResolve)},
	}
	stop, _ := follow(s, src)
	<-src.openedCh
	time.Sleep(50 * time.Millisecond)
	if _, reads, _ := src.asked(); len(reads) != 0 || out.String() != "" {
		t.Fatalf("before the first catch-up: reads %v, lines %q", reads, out.String())
	}
	// The catch-up printed one of the two.
	s.deliver(noticeMailOf(noticePrinted, noticeParent, "Printed by the catch-up", "", awid.Verified))
	out.mu.Lock()
	out.buf.Reset()
	out.mu.Unlock()
	close(caughtUp)
	waitFor(t, "the resolve's lines", func() bool { return len(shape(linesOf(t, out))) >= 2 })
	stop()
	if _, reads, _ := src.asked(); !slices.Equal(reads, []string{noticeResolve}) {
		t.Fatalf("the follower read %v; want only the mail that the catch-up did not print", reads)
	}
}

// A stream that ends right after it opened is opened again only
// mailSyncRetryInitial after it began: no loop of requests.
func TestMailSyncNoticeStreamThatEndsAtOnceIsNoLoop(t *testing.T) {
	shortNoticeWaits(t, 5*time.Millisecond)
	mailSyncRetryInitial = 50 * time.Millisecond
	s, _, _ := noticeSync()
	src := &fakeNotices{streams: []fakeNoticeStream{{frames: []string{noticeFrame("ready", map[string]any{})}}}}
	stop, _ := follow(s, src)
	time.Sleep(300 * time.Millisecond)
	stop()
	if opened, _, _ := src.asked(); len(opened) < 2 || len(opened) > 10 {
		t.Fatalf("in 300 ms a stream that ends at once was opened %d times; want about 6", len(opened))
	}
}

// The first catch-up waits for the follower's first position, up to
// mailSyncNoticeFirstWait: a position before it asks for no catch-up, and
// one after it asks for one.
func TestMailSyncFirstCatchUpWaitsForTheFirstPosition(t *testing.T) {
	before := mailSyncNoticeFirstWait
	mailSyncNoticeFirstWait = 200 * time.Millisecond
	t.Cleanup(func() { mailSyncNoticeFirstWait = before })

	s, _, _ := noticeSync()
	s.positioned = make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		s.firstPosition()
	}()
	start := time.Now()
	s.beginFirstCatchUp(context.Background())
	if took := time.Since(start); took > 150*time.Millisecond || len(s.asked) != 0 {
		t.Fatalf("a position in time: the catch-up waited %s, catch-ups asked %d", took, len(s.asked))
	}

	s, _, _ = noticeSync()
	s.positioned = make(chan struct{})
	start = time.Now()
	s.beginFirstCatchUp(context.Background())
	if took := time.Since(start); took < 200*time.Millisecond {
		t.Fatalf("with no position the catch-up waited only %s", took)
	}
	s.firstPosition()
	if len(s.asked) != 1 {
		t.Fatalf("a position after the catch-up began asked %d catch-ups; want 1", len(s.asked))
	}
}

// The refusal of the change stream says its facts for a program: the HTTP
// status, or the word with which the service closed the stream.
func TestMailSyncNoticesStoppedSaysWhy(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		status any
		reason any
	}{
		{"refused", &awid.APIError{StatusCode: 403, Body: "not this person"}, 403.0, nil},
		{"closed", &awid.AgentEventStreamClosedError{Event: "team_membership_not_current", Detail: "x"}, nil, "team_membership_not_current"},
	} {
		shortNoticeWaits(t, 5*time.Millisecond)
		s, out, _ := noticeSync()
		_, ended := follow(s, &fakeNotices{streams: []fakeNoticeStream{{err: c.err}}})
		<-ended
		lines := syncLinesOf(t, out)
		if len(lines) != 1 || lines[0]["code"] != syncNoticesStopped || lines[0]["status"] != c.status || lines[0]["reason"] != c.reason {
			t.Errorf("%s: printed %v; want status %v and reason %v", c.name, lines, c.status, c.reason)
		}
		if message, _ := lines[0]["message"].(string); !strings.HasPrefix(message, "an agent's resolve, reopen and quiet lines") {
			t.Errorf("%s: the message is %q", c.name, message)
		}
	}
	if line := noticesStoppedLine(errors.New("no answer")); line.Status != 0 || line.Reason != "" {
		t.Errorf("an error with no facts gives %+v", line)
	}
}
