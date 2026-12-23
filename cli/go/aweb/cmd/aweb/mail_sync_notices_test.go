package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// A withheld notice says that it is one only when its check found no
// contradiction: never when its signature fails or its signer is not the
// sender it names, which is what a forgery looks like, and never when it
// cannot be decrypted.
func TestMailSyncWithheldNoticeOnlyWhereNothingContradictsIt(t *testing.T) {
	resolve := noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Unverified)
	ordinary := noticeMailOf(noticeOrdinary, noticeThread, "Resolved.", "", awid.Unverified)
	for code, want := range map[string]bool{
		string(awid.Unverified):       true,
		string(awid.VerifiedLegacy):   true,
		string(awid.Failed):           false,
		string(awid.IdentityMismatch): false,
		"encryption_key_missing":      false,
		"decrypt_failed":              false,
	} {
		if got := mailSyncWithheldNotice(resolve, code); got != want {
			t.Errorf("a resolve withheld for %s: notice %v; want %v", code, got, want)
		}
		if mailSyncWithheldNotice(ordinary, code) {
			t.Errorf("the words of a resolve with no act, withheld for %s, say that they are a notice", code)
		}
	}
}

// An agent's resolve and reopen reach the person's copy at once: the
// notice's mail line, and then its thread's line with the thread's state, as
// `aweb mail threads --state --json` folds it. A notice that fails its check
// is a withheld line, and no state line follows it.
//
// It holds with the service's member standing on, and with it off, as before
// the cutover, where the service admits a team person to the stream by their
// certificate (mail_changes_before_cutover_test.go).
func TestMailSyncPrintsAnAgentsResolveAndReopenAtOnce(t *testing.T) {
	for _, standing := range []string{"true", "false"} {
		t.Run("member standing "+standing, func(t *testing.T) {
			mailSyncPrintsAnAgentsResolveAndReopenAtOnce(t, "AWEB_MEMBER_STANDING="+standing)
		})
	}
}

func mailSyncPrintsAnAgentsResolveAndReopenAtOnce(t *testing.T, standing string) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	proxy := &mailSyncFaults{}
	origin := proxy.serve(t)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1), standing)
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, run := w.mailing(t, ctx)
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	agent := helperAgent(t, ctx, w, founder, team, run)

	parent := agent("send", "--to-did", founder.ID, "--subject", "Fix the count", "--body", "I start on the count.").thread(t).ConversationID
	child := agent("send", "--to-did", founder.ID, "--subject", "Review of the fix", "--body", "The review starts.", "--parent", parent).thread(t).ConversationID

	in, write := io.Pipe()
	out, publish := io.Pipe()
	errLines := make(chan string, 256)
	root := newRootCommand(publish, mailSyncErrLines(errLines))
	root.SetIn(in)
	root.SetArgs(append([]string{"mail", "sync", "--json"}, asFounder...))
	done := make(chan error, 1)
	go func() {
		done <- root.ExecuteContext(ctx)
		_ = publish.Close()
	}()
	lines := make(chan map[string]any, 64)
	go func() {
		defer close(lines)
		dec := json.NewDecoder(out)
		for {
			var line map[string]any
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
	// until reads lines up to the first that want takes, and gives them all.
	until := func(what string, want func(map[string]any) bool) []map[string]any {
		t.Helper()
		var read []map[string]any
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("mail sync ended before the %s; its lines: %v", what, read)
				}
				read = append(read, line)
				if want(line) {
					return read
				}
			case <-ctx.Done():
				t.Fatalf("no %s: %v; lines: %v", what, ctx.Err(), read)
			}
		}
	}
	isThreadOf := func(conversation string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			thread, _ := line["thread"].(map[string]any)
			return line["type"] == "thread" && thread["conversation_id"] == conversation
		}
	}
	until("synced line", func(line map[string]any) bool { return line["type"] == "synced" })

	// The thread as the person's own client folds it.
	folded := func(conversation string) map[string]any {
		t.Helper()
		out := run(append([]string{"mail", "threads", "--state"}, asFounder...)...)
		var page struct {
			Conversations []map[string]any `json:"conversations"`
		}
		if out.exit != 0 || json.Unmarshal(out.stdout, &page) != nil {
			t.Fatalf("threads --state: exit %d: %s %s", out.exit, out.stdout, out.stderr)
		}
		for _, item := range page.Conversations {
			if item["conversation_id"] == conversation {
				state, _ := item["thread"].(map[string]any)
				return state
			}
		}
		t.Fatalf("no thread %s in threads --state", conversation)
		return nil
	}

	for _, act := range []struct{ verb, body string }{{"resolve", "Resolved."}, {"reopen", "Reopened."}} {
		agent(act.verb, child).thread(t)
		acted := time.Now()
		read := until("thread line after the "+act.verb, isThreadOf(child))
		if took := time.Since(acted); took > 5*time.Second {
			t.Fatalf("the %s came %s after the command ended", act.verb, took)
		}
		if len(read) < 2 {
			t.Fatalf("the %s printed %v", act.verb, read)
		}
		notice, _ := read[len(read)-2]["mail"].(map[string]any)
		if read[len(read)-2]["type"] != "mail" || notice["body"] != act.body || notice["conversation_id"] != child {
			t.Fatalf("the %s printed %v; want its mail line just before its thread line", act.verb, read)
		}
		if notice["signed_payload"] != nil || notice["signature"] != nil {
			t.Fatalf("the notice's mail line has its evidence: %v", notice)
		}
		thread, _ := read[len(read)-1]["thread"].(map[string]any)
		state, _ := thread["thread"].(map[string]any)
		if state["resolved"] != (act.verb == "resolve") || state["parent_conversation_id"] != parent {
			t.Fatalf("the thread line after the %s: %v", act.verb, thread)
		}
		// As every thread line: the title that the client checked, and
		// nothing that nobody checked.
		if thread["title"] != "Review of the fix" || thread["subject"] != nil || thread["last_message_preview"] != nil || thread["last_message_from"] != nil {
			t.Fatalf("the thread line after the %s has unchecked words, or no checked title: %v", act.verb, thread)
		}
		if want := folded(child); !reflect.DeepEqual(state, want) {
			t.Fatalf("the thread line after the %s has the state\n%v\nand threads --state folds\n%v", act.verb, state, want)
		}
	}

	// A resolve that does not check is a withheld line, and the next synced
	// line comes with no state line for it. Its withheld line says that it
	// is a notice only when its check found no contradiction: a signature
	// that fails is what a forgery looks like, and it is drawn as every
	// withheld row; a signature that is missing leaves the evidence
	// unconfirmed, and a program draws nothing for the notice.
	for _, tc := range []struct {
		name   string
		fault  *atomic.Bool
		code   awid.VerificationStatus
		notice any
	}{
		{"a resolve whose signature changed in transit", &proxy.tamper, awid.Failed, nil},
		{"a resolve whose signature was taken off in transit", &proxy.unsign, awid.Unverified, true},
	} {
		// A thread of its own: the agent's resolve reads its thread through
		// the proxy too, and finds no resolve there to change.
		own := agent("send", "--to-did", founder.ID, "--subject", "Check "+string(tc.code), "--body", "One more check.").thread(t)
		until("mail line of the thread for "+tc.name, func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			return line["type"] == "mail" && mail["message_id"] == own.MessageID
		})
		tc.fault.Store(true)
		resolved := agent("resolve", own.ConversationID).thread(t)
		read := until("withheld line of "+tc.name, func(line map[string]any) bool {
			return line["type"] == "withheld" && line["message_id"] == resolved.MessageID
		})
		if withheld := read[len(read)-1]; withheld["notice"] != tc.notice || withheld["code"] != string(tc.code) {
			t.Fatalf("the withheld line of %s: %v; want code %s and notice %v", tc.name, withheld, tc.code, tc.notice)
		}
		read = append(read, until("synced line after it", func(line map[string]any) bool { return line["type"] == "synced" })...)
		for _, line := range read {
			if isThreadOf(own.ConversationID)(line) {
				if thread, _ := line["thread"].(map[string]any); thread["thread"] != nil {
					t.Fatalf("%s printed its thread's state: %v", tc.name, read)
				}
			}
			if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" && mail["message_id"] == resolved.MessageID {
				t.Fatalf("%s printed its mail line: %v", tc.name, read)
			}
		}
		tc.fault.Store(false)
	}

	// A verified resolve whose thread's state cannot be read is owed: the
	// next catch-up prints its state line before its synced line, and the
	// one after it owes nothing.
	owed := agent("send", "--to-did", founder.ID, "--subject", "State owed", "--body", "One more state.").thread(t)
	until("mail line of the thread whose state is owed", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == owed.MessageID
	})
	proxy.unlist.Store(true)
	resolvedOwed := agent("resolve", owed.ConversationID).thread(t)
	read := until("mail line of the resolve whose state is not read", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == resolvedOwed.MessageID
	})
	for said := false; !said; {
		select {
		case line := <-errLines:
			said = strings.Contains(line, owed.ConversationID) && strings.Contains(line, "owed")
		case <-ctx.Done():
			t.Fatalf("the sync did not say that the state is owed: %v", ctx.Err())
		}
	}
	proxy.unlist.Store(false)
	isStateOf := func(conversation string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			thread, _ := line["thread"].(map[string]any)
			return isThreadOf(conversation)(line) && thread["thread"] != nil
		}
	}
	for _, line := range read {
		if isStateOf(owed.ConversationID)(line) {
			t.Fatalf("a state that was not read printed a state line: %v", read)
		}
	}
	// A catch-up, and then a send whose sent line marks its end: the process
	// acts on its input in order.
	catchUp := func(marker string) []map[string]any {
		t.Helper()
		ops := "{\"op\":\"sync\"}\n{\"op\":\"send\",\"id\":\"" + marker + "\",\"conversation_id\":\"" + parent + "\",\"body\":\"After the catch-up.\"}\n"
		if _, err := write.Write([]byte(ops)); err != nil {
			t.Fatal(err)
		}
		return until("sent line after the catch-up "+marker, func(line map[string]any) bool { return line["id"] == marker })
	}
	read = append(read, catchUp("after-owed")...)
	var stateLine map[string]any
	for _, line := range read {
		if isStateOf(owed.ConversationID)(line) {
			stateLine = line
		}
	}
	if stateLine == nil {
		t.Fatalf("the catch-up did not print the owed state: %v", read)
	}
	thread, _ := stateLine["thread"].(map[string]any)
	if state, _ := thread["thread"].(map[string]any); state["resolved"] != true || !reflect.DeepEqual(state, folded(owed.ConversationID)) {
		t.Fatalf("the owed state line: %v; want the state that threads --state folds", thread)
	}
	for _, line := range catchUp("after-paid") {
		if isStateOf(owed.ConversationID)(line) {
			t.Fatalf("the next catch-up printed the owed state again: %v", line)
		}
	}

	_ = write.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// changeResolveSignature changes the signature of each resolve notice in
// value, a JSON answer, or takes it off when off is set, and says whether
// there was one.
func changeResolveSignature(value any, off bool) bool {
	flipped := false
	switch node := value.(type) {
	case map[string]any:
		if signature, ok := node["signature"].(string); ok && node["body"] == "Resolved." && signature != "" {
			// The first character: the last of an unpadded signature
			// carries bits that decoding drops.
			first := "A"
			if strings.HasPrefix(signature, "A") {
				first = "B"
			}
			node["signature"] = first + signature[1:]
			if off {
				node["signature"] = ""
			}
			flipped = true
		}
		for _, child := range node {
			flipped = changeResolveSignature(child, off) || flipped
		}
	case []any:
		for _, child := range node {
			flipped = changeResolveSignature(child, off) || flipped
		}
	}
	return flipped
}

// mailSyncFaults is a proxy in front of the real server that can change what
// passes. While tamper is set, it changes the signature of a resolve in
// transit, so that it does not check: its act and words stay. While unsign is
// set, it takes the signature of a resolve off, so that its evidence is
// unconfirmed: its signed act and words stay. While refuse is
// set, it refuses the person's stream of mail changes with 403, as a service
// that does not admit the person to it. While unlist is set, it answers 503
// to the sync's read of the newest threads for a notice's state (the only
// list of mailSyncLookupPage threads).
type mailSyncFaults struct {
	backend string
	tamper  atomic.Bool
	unsign  atomic.Bool
	refuse  atomic.Bool
	unlist  atomic.Bool
	// down answers 503 to the person's stream of mail changes, while it is
	// set; cut sets it and ends every open stream. opened counts the streams
	// that the proxy let through.
	down    atomic.Bool
	opened  atomic.Int64
	streams sync.Map
	// stall holds every read of one thread's mail (a conversation ID) until
	// release is closed, and closes stalled at the first.
	stall   atomic.Value
	stalled chan struct{}
	release chan struct{}
	once    sync.Once
}

// stallThread holds the reads of one thread's mail from now until the
// returned release is called; the returned channel is closed when the first
// read is held.
func (p *mailSyncFaults) stallThread(conversationID string) (<-chan struct{}, func()) {
	p.stalled, p.release = make(chan struct{}), make(chan struct{})
	p.stall.Store(conversationID)
	return p.stalled, func() { p.stall.Store(""); close(p.release) }
}

// cut ends every open stream of mail changes and answers 503 to the next,
// until down is cleared: the sync's stream drops.
func (p *mailSyncFaults) cut() {
	p.down.Store(true)
	p.streams.Range(func(_, cancel any) bool {
		cancel.(context.CancelFunc)()
		return true
	})
}

func (p *mailSyncFaults) serve(t *testing.T) string {
	t.Helper()
	return eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		if p.refuse.Load() && strings.HasSuffix(r.URL.Path, "/v1/messages/changes") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"A current standing team person is required"}`))
			return
		}
		if id, _ := p.stall.Load().(string); id != "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v1/messages/conversations/"+id) {
			p.once.Do(func() { close(p.stalled) })
			select {
			case <-p.release:
			case <-r.Context().Done():
				return
			}
		}
		if strings.HasSuffix(r.URL.Path, "/v1/messages/changes") {
			if p.down.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			p.opened.Add(1)
			ctx, cancel := context.WithCancel(r.Context())
			key := new(int)
			p.streams.Store(key, cancel)
			defer p.streams.Delete(key)
			defer cancel()
			r = r.WithContext(ctx)
		}
		if p.unlist.Load() && strings.HasSuffix(r.URL.Path, "/v1/conversations") && strings.HasPrefix(r.URL.RawQuery, "limit="+strconv.Itoa(mailSyncLookupPage)+"&") {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), r.Method, p.backend+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		request.Header.Del("Accept-Encoding")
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
		if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			w.WriteHeader(response.StatusCode)
			flusher, _ := w.(http.Flusher)
			buffer := make([]byte, 4096)
			for {
				n, err := response.Body.Read(buffer)
				if n > 0 {
					_, _ = w.Write(buffer[:n])
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var value any
		if (p.tamper.Load() || p.unsign.Load()) && json.Unmarshal(body, &value) == nil && changeResolveSignature(value, p.unsign.Load()) {
			body, _ = json.Marshal(value)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
	})
}

// Without its stream of mail changes the process would be blind to mail. A
// service that refuses that stream for good ends it with one last error line,
// changes_refused with the HTTP status, and exit 77, which a program tells
// from a crash and does not start again as it is.
func TestMailSyncEndsWithChangesRefusedWhenItsStreamIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	proxy := &mailSyncFaults{}
	origin := proxy.serve(t)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, _ := w.mailing(t, ctx)
	proxy.refuse.Store(true)

	in, write := io.Pipe()
	t.Cleanup(func() { _ = write.Close() })
	// The writer holds the last line until a bad line waits behind it, which
	// the stdin reader would print after it.
	out := &mailSyncHeldWriter{held: make(chan struct{}), release: make(chan struct{})}
	root := newRootCommand(out, io.Discard)
	root.SetIn(in)
	root.SetArgs([]string{"mail", "sync", "--json", "--team", team, "--human", founder.ID, "--human-domain", founder.Domain})
	ended := make(chan int, 1)
	go func() {
		err := root.ExecuteContext(ctx)
		ended <- reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, true)
	}()
	select {
	case <-out.held:
	case <-ctx.Done():
		t.Fatalf("mail sync wrote no changes_refused line: %v; lines:\n%s", ctx.Err(), out.String())
	}
	queued := make(chan error, 1)
	go func() {
		// The pipe returns once the reader has the line.
		_, err := write.Write([]byte("not a line\n"))
		queued <- err
	}()
	select {
	case err := <-queued:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("the reader did not take the bad line: %v", ctx.Err())
	}
	close(out.release)
	var exit int
	select {
	case exit = <-ended:
	case <-ctx.Done():
		t.Fatalf("mail sync did not end when its stream was refused: %v; lines:\n%s", ctx.Err(), out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var last map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatalf("the last line %q: %v", lines[len(lines)-1], err)
	}
	if exit != 77 {
		t.Fatalf("mail sync exited %d; want 77; lines:\n%s", exit, out.String())
	}
	if last["type"] != "error" || last["code"] != "changes_refused" || last["status"] != float64(http.StatusForbidden) || last["id"] != nil {
		t.Fatalf("the last line: %v; want an error line changes_refused with status 403 and no id", last)
	}
	if !strings.Contains(lines[0], `"type":"ready"`) {
		t.Fatalf("the first line: %s", lines[0])
	}
}

// mailSyncErrLines is a sync's stderr that gives each line it writes on
// lines, and drops a line that finds lines full rather than hold the sync.
type mailSyncErrLines chan string

func (lines mailSyncErrLines) Write(p []byte) (int, error) {
	select {
	case lines <- string(p):
	default:
	}
	return len(p), nil
}

// mailSyncHeldWriter is a sync's stdout that holds its changes_refused line
// until release is closed, and says on held that it holds it.
type mailSyncHeldWriter struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	held     chan struct{}
	release  chan struct{}
	heldOnce sync.Once
}

func (w *mailSyncHeldWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"changes_refused"`)) {
		w.heldOnce.Do(func() { close(w.held) })
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *mailSyncHeldWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// mailSyncRun is one `aweb mail sync --json` process of a test: its stdin,
// its stdout lines, its stderr lines, and its end.
type mailSyncRun struct {
	// seen is every stdout line that until and end gave.
	seen   []map[string]any
	write  *io.PipeWriter
	lines  chan map[string]any
	errs   chan string
	done   chan error
	ctx    context.Context
	t      *testing.T
	closed bool
}

func startMailSyncRun(t *testing.T, ctx context.Context, args ...string) *mailSyncRun {
	t.Helper()
	in, write := io.Pipe()
	out, publish := io.Pipe()
	r := &mailSyncRun{write: write, lines: make(chan map[string]any, 256), errs: make(chan string, 256), done: make(chan error, 1), ctx: ctx, t: t}
	root := newRootCommand(publish, mailSyncErrLines(r.errs))
	root.SetIn(in)
	root.SetArgs(append([]string{"mail", "sync", "--json"}, args...))
	go func() {
		r.done <- root.ExecuteContext(ctx)
		_ = publish.Close()
	}()
	go func() {
		defer close(r.lines)
		dec := json.NewDecoder(out)
		for {
			var line map[string]any
			if dec.Decode(&line) != nil {
				return
			}
			select {
			case r.lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() { _ = write.Close(); _ = out.Close() })
	return r
}

// until reads lines up to the first that want takes, and gives them all.
func (r *mailSyncRun) until(what string, want func(map[string]any) bool) []map[string]any {
	r.t.Helper()
	var read []map[string]any
	for {
		select {
		case line, ok := <-r.lines:
			if !ok {
				r.t.Fatalf("mail sync ended before the %s; its lines: %v", what, read)
			}
			read = append(read, line)
			r.seen = append(r.seen, line)
			if want(line) {
				return read
			}
		case <-r.ctx.Done():
			r.t.Fatalf("no %s: %v; lines: %v", what, r.ctx.Err(), read)
		}
	}
}

// said waits for a stderr line with every one of words.
func (r *mailSyncRun) said(words ...string) {
	r.t.Helper()
	for {
		select {
		case line := <-r.errs:
			all := true
			for _, word := range words {
				all = all && strings.Contains(line, word)
			}
			if all {
				return
			}
		case <-r.ctx.Done():
			r.t.Fatalf("the sync did not say %q: %v", words, r.ctx.Err())
		}
	}
}

// end closes stdin and gives every line that the process still printed.
func (r *mailSyncRun) end() []map[string]any {
	r.t.Helper()
	_ = r.write.Close()
	var rest []map[string]any
	for line := range r.lines {
		rest = append(rest, line)
	}
	r.seen = append(r.seen, rest...)
	select {
	case err := <-r.done:
		if err != nil {
			r.t.Fatal(err)
		}
	case <-r.ctx.Done():
		r.t.Fatal(r.ctx.Err())
	}
	return rest
}

// While the state of a resolve or reopen is owed, the process prints no
// synced line: a program that starts again from its last cursor gets the
// notice again, and its state with it. A state that cannot be read for
// mailSyncOwedFor is given up, and the cursor goes on.
func TestMailSyncHoldsItsCursorWhileAStateIsOwed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	proxy := &mailSyncFaults{}
	origin := proxy.serve(t)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, run := w.mailing(t, ctx)
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	agent := helperAgent(t, ctx, w, founder, team, run)
	isMail := func(messageID string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			return line["type"] == "mail" && mail["message_id"] == messageID
		}
	}
	isState := func(conversation string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			thread, _ := line["thread"].(map[string]any)
			return line["type"] == "thread" && thread["conversation_id"] == conversation && thread["thread"] != nil
		}
	}
	isSynced := func(line map[string]any) bool { return line["type"] == "synced" }
	lastCursor := func(lines []map[string]any, cursor string) string {
		for _, line := range lines {
			if next, _ := line["cursor"].(string); isSynced(line) && next != "" {
				cursor = next
			}
		}
		return cursor
	}

	first := startMailSyncRun(t, ctx, asFounder...)
	cursor := lastCursor(first.until("first synced line", isSynced), "")
	held := agent("send", "--to-did", founder.ID, "--subject", "Held state", "--body", "A state to hold.").thread(t)
	cursor = lastCursor(first.until("mail line of the thread", isMail(held.MessageID)), cursor)
	cursor = lastCursor(first.until("synced line after it", isSynced), cursor)

	proxy.unlist.Store(true)
	resolved := agent("resolve", held.ConversationID).thread(t)
	printed := first.until("mail line of the resolve", isMail(resolved.MessageID))
	first.said(held.ConversationID, "owed")
	// Mail after it comes, and still no synced line.
	later := agent("send", "--to-did", founder.ID, "--subject", "After the held state", "--body", "Mail goes on.").thread(t)
	printed = append(printed, first.until("mail line after the resolve", isMail(later.MessageID))...)
	cursor = lastCursor(printed[:slices.IndexFunc(printed, isMail(resolved.MessageID))], cursor)
	var ops string
	// A catch-up while the state is owed ends as every catch-up, with a
	// synced line, and that line has no cursor; a send after it marks its
	// end.
	ops = "{\"op\":\"sync\"}\n{\"op\":\"send\",\"id\":\"after-catch-up\",\"conversation_id\":\"" + later.ConversationID + "\",\"body\":\"After the catch-up.\"}\n"
	if _, err := first.write.Write([]byte(ops)); err != nil {
		t.Fatal(err)
	}
	caughtUp := first.until("sent line after the catch-up", func(line map[string]any) bool { return line["id"] == "after-catch-up" })
	if at := slices.IndexFunc(caughtUp, isSynced); at < 0 || caughtUp[at]["cursor"] != nil {
		t.Fatalf("the catch-up while the state was owed printed %v; want a synced line with no cursor", caughtUp)
	}
	printed = append(printed, caughtUp...)
	printed = append(printed, first.end()...)
	// The mail after the notice is caught up at once: a synced line with no
	// cursor follows it, and no synced line while the state is owed has one.
	resolvedAt := slices.IndexFunc(printed, isMail(resolved.MessageID))
	laterAt := slices.IndexFunc(printed, isMail(later.MessageID))
	if at := slices.IndexFunc(printed[laterAt:], isSynced); at < 0 {
		t.Fatalf("no synced line after the mail that came while the state was owed: %v", printed[laterAt:])
	}
	for _, line := range printed[resolvedAt:] {
		if isSynced(line) && line["cursor"] != nil {
			t.Fatalf("a synced line with a cursor came while the state was owed: %v", printed[resolvedAt:])
		}
	}

	// Started again from its last cursor, with the state still unreadable:
	// the resolve again, the mail after it, and synced lines with no cursor
	// at once. When the state can be read, a catch-up prints it and the
	// newest cursor.
	second := startMailSyncRun(t, ctx, append(asFounder, "--since", cursor)...)
	read := second.until("mail line after the resolve, again", isMail(later.MessageID))
	read = append(read, second.until("synced line after it", isSynced)...)
	if slices.IndexFunc(read, isMail(resolved.MessageID)) < 0 || slices.IndexFunc(read, isState(held.ConversationID)) >= 0 {
		t.Fatalf("the start again with the state unreadable printed %v; want the resolve again and no state", read)
	}
	for _, line := range read {
		if isSynced(line) && line["cursor"] != nil {
			t.Fatalf("a start with a state owed printed a synced line with a cursor: %v", read)
		}
	}
	proxy.unlist.Store(false)
	ops = "{\"op\":\"sync\"}\n{\"op\":\"send\",\"id\":\"after-paid\",\"conversation_id\":\"" + later.ConversationID + "\",\"body\":\"After the state.\"}\n"
	if _, err := second.write.Write([]byte(ops)); err != nil {
		t.Fatal(err)
	}
	read = second.until("sent line after the catch-up that reads the state", func(line map[string]any) bool { return line["id"] == "after-paid" })
	stateAt := slices.IndexFunc(read, isState(held.ConversationID))
	if stateAt < 0 {
		t.Fatalf("the catch-up after the state could be read printed %v; want its state", read)
	}
	if thread, _ := read[stateAt]["thread"].(map[string]any); thread["thread"].(map[string]any)["resolved"] != true {
		t.Fatalf("the state line after the start again: %v", thread)
	}
	syncedAt := slices.IndexFunc(read, isSynced)
	if syncedAt < stateAt || read[syncedAt]["cursor"] == nil {
		t.Fatalf("the catch-up that read the state printed %v; want its state and then a synced line with a cursor", read)
	}
	cursor = lastCursor(read, cursor)
	second.end()

	// A state that cannot be read for mailSyncOwedFor is given up: the
	// process says so, and its synced line goes on.
	owedFor := mailSyncOwedFor
	mailSyncOwedFor = 0
	third := startMailSyncRun(t, ctx, append(asFounder, "--since", cursor)...)
	third.until("synced line of the third start", isSynced)
	proxy.unlist.Store(true)
	reopened := agent("reopen", held.ConversationID).thread(t)
	third.until("mail line of the reopen", isMail(reopened.MessageID))
	third.said(held.ConversationID, "goes on without it")
	third.until("synced line after the state was given up", isSynced)
	proxy.unlist.Store(false)
	third.end()
	mailSyncOwedFor = owedFor

	// No process printed a cursor behind one that it printed before.
	for _, r := range []*mailSyncRun{first, second, third} {
		var last int64 = -1
		for _, line := range r.seen {
			cursor, _ := line["cursor"].(string)
			if !isSynced(line) || cursor == "" {
				continue
			}
			position := mailSyncCursorPosition(t, cursor)
			if position < last {
				t.Fatalf("a synced cursor went back from position %d to %d: %v", last, position, r.seen)
			}
			last = position
		}
	}
}

// mailSyncCursorPosition is the position in the person's change stream that
// a sync cursor names: the sum of its stream's positions.
func mailSyncCursorPosition(t *testing.T, cursor string) int64 {
	t.Helper()
	parts := strings.Split(cursor, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[len(parts)-1])
	var positions map[string]int64
	if err != nil || json.Unmarshal(raw, &positions) != nil {
		t.Fatalf("a sync cursor that names no positions: %q", cursor)
	}
	var sum int64
	for _, position := range positions {
		sum += position
	}
	return sum
}
