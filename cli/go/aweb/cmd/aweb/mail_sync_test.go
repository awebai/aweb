package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

func TestMailSyncRequiresProgramOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := newRootCommand(&stdout, &stderr)
	root.SetArgs([]string{"mail", "sync"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "add --json") {
		t.Fatalf("mail sync without JSON = %v, want the program-output refusal", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("refusal printed stream records: %q", stdout.String())
	}
}

func TestMailSyncWatchesAndSendsWithTheRetainedPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "traffic.jsonl")
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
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

	start := func(since string, flags ...string) (*io.PipeWriter, <-chan mailSyncLine, <-chan error) {
		t.Helper()
		in, write := io.Pipe()
		out, publish := io.Pipe()
		lines := make(chan mailSyncLine, 16)
		done := make(chan error, 1)
		root := newRootCommand(publish, io.Discard)
		root.SetIn(in)
		args := []string{"mail", "sync", "--json", "--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
		if since != "" {
			args = append(args, "--since", since)
		}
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
	}
	await := func(lines <-chan mailSyncLine, predicate func(mailSyncLine) bool) mailSyncLine {
		t.Helper()
		timer := time.NewTimer(25 * time.Second)
		defer timer.Stop()
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatal("mail sync closed before the expected line")
				}
				if predicate(line) {
					return line
				}
				if line.Type == "error" {
					t.Fatalf("unexpected stream error: %+v", line)
				}
			case <-timer.C:
				t.Fatal("mail sync did not produce the expected line")
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	finish := func(write *io.PipeWriter, done <-chan error) {
		t.Helper()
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
	var crossedOut bytes.Buffer
	crossed := newRootCommand(&crossedOut, io.Discard)
	crossed.SetArgs([]string{"mail", "sync", "--json", "--team", team, "--human", recipient.StableID, "--human-domain", recipient.Domain})
	crossed.SetIn(strings.NewReader(""))
	if err := crossed.ExecuteContext(ctx); err == nil || crossedOut.Len() != 0 {
		t.Fatalf("a different retained person was accepted: %v %s", err, crossedOut.String())
	}

	write, lines, done := start("")
	if ready := await(lines, func(line mailSyncLine) bool { return line.Type == "ready" }); ready.Team != team || ready.V != 1 {
		t.Fatalf("unexpected ready: %+v", ready)
	}
	initial := await(lines, func(line mailSyncLine) bool { return line.Type == "synced" })
	if got := countMailSyncHistoryReads(t, receipts); got == 0 {
		t.Fatal("initial reset did not record an authorized history read")
	}
	beforePosts := countMailPosts(t, receipts)
	enc := json.NewEncoder(write)
	invalid := mailSyncOp{Op: "send", ID: "invalid", To: recipient.StableID, Subject: "", Body: "must refuse"}
	if err := enc.Encode(invalid); err != nil {
		t.Fatal(err)
	}
	if line := await(lines, func(line mailSyncLine) bool { return line.ID == invalid.ID }); line.Code != "bad_line" {
		t.Fatalf("wanted a local input refusal: %+v", line)
	}
	notInTeam := awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))
	unmatched := mailSyncOp{Op: "send", ID: "unmatched", To: notInTeam, Subject: "Must refuse", Body: "No membership"}
	if err := enc.Encode(unmatched); err != nil {
		t.Fatal(err)
	}
	if line := await(lines, func(line mailSyncLine) bool { return line.ID == unmatched.ID }); line.Code != "not_sent" || !strings.Contains(line.Message, "not a current member") {
		t.Fatalf("wanted B's exact team-membership refusal: %+v", line)
	}
	if got := countMailPosts(t, receipts); got != beforePosts {
		t.Fatalf("refused input submitted %d extra mail requests", got-beforePosts)
	}

	op := mailSyncOp{Op: "send", ID: "first", To: recipient.StableID, Subject: "Selected person sync", Body: "Verified recipient"}
	if err := enc.Encode(op); err != nil {
		t.Fatal(err)
	}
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
	}
	finish(write, done)
}

func countMailSyncHistoryReads(t *testing.T, receipts string) int {
	t.Helper()
	raw, err := os.ReadFile(receipts)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		var request struct{ Service, Method, Path string }
		if err := json.Unmarshal(line, &request); err != nil {
			t.Fatal(err)
		}
		if request.Service == "server" && request.Method == "GET" &&
			(strings.HasSuffix(request.Path, "/v1/conversations") || strings.Contains(request.Path, "/v1/messages/conversations/")) {
			count++
		}
	}
	return count
}

func TestMailSyncCursorIsScopedToItsPersonTeamAndService(t *testing.T) {
	after := "opaque-server-cursor"
	scope := mailSyncCursorScope("person", "issuer", "a:team", "https://example.test/api")
	cursor := mailSyncCursor(scope, after)
	if got := parseMailSyncCursor(cursor, scope); got != after {
		t.Fatalf("cursor read-back = %v, want %v", got, after)
	}
	for _, foreign := range []string{
		mailSyncCursorScope("other-person", "issuer", "a:team", "https://example.test/api"),
		mailSyncCursorScope("person", "other-issuer", "a:team", "https://example.test/api"),
		mailSyncCursorScope("person", "issuer", "b:team", "https://example.test/api"),
		mailSyncCursorScope("person", "issuer", "a:team", "https://other.test/api"),
	} {
		if got := parseMailSyncCursor(cursor, foreign); got != "" {
			t.Fatalf("crossed cursor supplied a cutoff: %v", got)
		}
	}
}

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
	}
}
