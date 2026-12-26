package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// longThinking is a thinking line that is too long for the typed field, so it
// goes as an older client sends each line: signed, with its body alone. Only a
// reader takes it out of a count.
var longThinking = "thinking: " + strings.Repeat("one step more, ", 12)

// listReads is what one command asked the service for its list of threads:
// pages of the inbox, and reads of each thread's mail by its ID and of one
// mail alone.
type listReads struct {
	inbox, mails int
	threads      map[string]int
}

func listReadsOf(t *testing.T, receipts string, before int) listReads {
	t.Helper()
	reads := listReads{threads: map[string]int{}}
	for _, request := range readStandingReceipts(t, receipts)[before:] {
		if request.Service != "server" || request.Method != "GET" {
			continue
		}
		_, path, _ := strings.Cut(request.Path, "/v1/messages/")
		if thread, ok := strings.CutPrefix(path, "conversations/"); ok {
			reads.threads[thread]++
		} else if path == "inbox" {
			reads.inbox++
		} else if path != "" {
			reads.mails++
		}
	}
	return reads
}

// On the real service, from each side: plain `mail threads` gives each thread
// with unread mail, or whose last line looks like a parent line, the unread
// count and the last line that `mail threads --state` gives, which reads each
// thread whole with each mail's check, and leaves every other row as the
// service gives it. The threads hold lines with the typed field and without
// it, the reader's own line after unread mail, a mail whose stored body the
// service changed into a line, which no reader may take for one, more than one
// page of unread mails, a question, an encrypted mail, and lines between two
// agents.
//
// The requests are counted at the service. Only a thread with a mail that may
// be a line is read, once; a thread whose unread mails are messages is not,
// however many they are (threadsWithoutLines).
func TestThreadListReadsOnlyThreadsThatMayHoldALine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	h := newHelperWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	agent, person := h.agent, h.person
	to := h.w.person.Person.StableID
	titles := map[string]string{}
	open := func(from func(...string) commandRun, subject string, parent ...string) threadRun {
		t.Helper()
		args := []string{"send", "--to-did", to, "--subject", subject, "--body", subject + " starts."}
		if len(parent) > 0 {
			args = append(args, "--parent", parent[0])
		}
		sent := from(args...).thread(t)
		titles[sent.ConversationID] = subject
		return sent
	}
	more := func(from func(...string) commandRun, thread string, bodies ...string) (last string) {
		t.Helper()
		for _, body := range bodies {
			last = from("send", "--conversation-id", thread, "--body", body).thread(t).MessageID
		}
		return last
	}

	// compare lists the threads of one side three ways, and gives what the
	// plain list asked the service.
	compare := func(who string, run func(...string) commandRun, threads int) ([]awid.ConversationItem, listReads) {
		t.Helper()
		var rows, plain awid.ConversationsResponse
		if r := run("threads", "--limit", "100", "--rows-only"); r.exit != 0 || json.Unmarshal(r.stdout, &rows) != nil {
			t.Fatalf("the %s's threads --rows-only: exit %d: %s %s", who, r.exit, r.stdout, r.stderr)
		}
		adjusted := map[string]bool{}
		for _, row := range rows.Conversations {
			if _, parent := parentLine(row.LastMessagePreview); parent || row.UnreadCount > 0 {
				adjusted[row.ConversationID] = true
			}
		}
		before := len(readStandingReceipts(t, receipts))
		if r := run("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &plain) != nil {
			t.Fatalf("the %s's threads: exit %d: %s %s", who, r.exit, r.stdout, r.stderr)
		}
		reads := listReadsOf(t, receipts, before)
		var whole mailThreadsAnswer
		if r := run("threads", "--limit", "100", "--state"); r.exit != 0 || json.Unmarshal(r.stdout, &whole) != nil {
			t.Fatalf("the %s's threads --state: exit %d: %s %s", who, r.exit, r.stdout, r.stderr)
		}
		if len(rows.Conversations) != threads || len(plain.Conversations) != threads || len(whole.Conversations) != threads {
			t.Fatalf("the %s lists %d threads, %d with --rows-only and %d with --state; want %d", who,
				len(plain.Conversations), len(rows.Conversations), len(whole.Conversations), threads)
		}
		if len(adjusted) == 0 {
			t.Fatalf("the %s's threads: no row is adjusted; the data should make some", who)
		}
		for i, got := range plain.Conversations {
			want := rows.Conversations[i]
			if adjusted[want.ConversationID] {
				want = whole.Conversations[i].ConversationItem
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the %s's thread %s (adjusted: %v):\n%+v\nwant\n%+v", who, titles[got.ConversationID], adjusted[want.ConversationID], got, want)
			}
		}
		return plain.Conversations, reads
	}

	// Two threads whose first mails are on the second page of the inbox: the
	// oldest mails of Many are messages, and Long has a line there.
	manySeat, many := h.newSeat("many")
	resolver := h.w.op.stack.TXTResolver()
	pair := [2]string{open(many, "Many").ConversationID, open(many, "Long").ConversationID}
	more(many, pair[1], longThinking)
	client := func() *aweb.Client {
		defer withTeamServiceResolver(resolver)()
		client, _, err := newTeamClient(ctx, manySeat, "")
		if err != nil {
			t.Fatal(err)
		}
		return client
	}()
	for i := 0; i < 180; i++ {
		if _, err := client.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: pair[i%2], Body: fmt.Sprintf("Step %d.", i)}); err != nil {
			t.Fatalf("mail %d of 180: %v", i, err)
		}
	}

	top := open(agent, "Top")
	// Read by the person before the rest: its mail is read.
	person("show", "--message-id", top.MessageID).thread(t)
	child := open(agent, "Child", top.ConversationID)
	more(agent, child.ConversationID, "Step one.")
	moved := open(agent, "Moved")
	agent("send", "--conversation-id", moved.ConversationID, "--parent", top.ConversationID).thread(t)
	replied := open(agent, "Replied")
	person("reply", replied.MessageID, "--body", "parent: is what I mean").thread(t)
	cleared := open(agent, "Cleared", top.ConversationID)
	person("reply", cleared.MessageID, "--body", "Thanks.").thread(t)
	agent("send", "--conversation-id", cleared.ConversationID, "--parent", "none").thread(t)
	plain := open(agent, "Plain")
	for i := 0; i < 5; i++ {
		more(agent, plain.ConversationID, fmt.Sprintf("Step %d.", i))
	}
	thinking := open(agent, "Thinking")
	restore := asOlderClient()
	defer restore()
	more(agent, thinking.ConversationID, "thinking: Let me look.", "Here it is.", "state: waiting for the review\non: task:fix-the-count")
	restore()
	renamed := open(agent, "Renamed")
	person("reply", renamed.MessageID, "--body", "title: A better title").thread(t)
	asked := agent("ask", "--subject", "Asked", "--body", "Which one?", "--choice", "Red", "--choice", "Blue").thread(t).ConversationID
	titles[asked] = "Asked"
	more(agent, asked, longThinking)
	within := open(agent, "Within").ConversationID
	more(agent, within, longThinking, "Here it is.")
	last := open(agent, "Last").ConversationID
	more(agent, last, "Here it is.", longThinking, longThinking)
	// The agent, and then the person, has unread mail, and its own line comes
	// after it: the walk of its unread mails does not meet that line. The
	// title is too long for the typed field, as longThinking is.
	answered := open(agent, "Answered")
	person("reply", answered.MessageID, "--body", "Thanks.").thread(t)
	more(agent, answered.ConversationID, longThinking)
	retitled := open(agent, "Retitled").ConversationID
	more(agent, retitled, "Here it is.")
	more(person, retitled, "title: "+strings.Repeat("a longer title ", 12))
	// The service changes the stored body of a mail into a line: its row says
	// a line, and its signature does not. It is the last mail of one thread,
	// and not of the other.
	changed, altered := open(agent, "Changed").ConversationID, open(agent, "Altered").ConversationID
	for _, thread := range []string{changed, altered} {
		rewriteStoredBody(t, ctx, h.w.op.stack.Database, more(agent, thread, "The words that the store changes."), "state: working")
	}
	more(agent, altered, "Here it is.")

	// Between two agents: an encrypted thread, and one whose lines are
	// messages.
	peerSeat, peer := h.newSeat("peer")
	for _, seat := range []string{manySeat.Root, peerSeat.Root} {
		if r := runCommandLine(t, resolver, seat, "id", "encryption-key", "setup"); r.exit != 0 {
			t.Fatalf("an encryption key: exit %d: %s %s", r.exit, r.stdout, r.stderr)
		}
	}
	sealed := many("send", "--to", "peer", "--subject", "Sealed", "--body", "A secret.", "--e2ee").thread(t).ConversationID
	between := agent("send", "--to", "peer", "--subject", "Between", "--body", "The first message.").thread(t).ConversationID
	titles[sealed], titles[between] = "Sealed", "Between"
	restore = asOlderClient()
	defer restore()
	more(agent, between, "thinking: Let me look.", "parent: "+top.ConversationID)
	restore()

	list, reads := compare("person", person, 17)
	for _, row := range list {
		want, ok := map[string]struct {
			unread int
			last   string
		}{
			"Many":     {91, "Step 178."},
			"Long":     {91, "Step 179."},
			"Within":   {2, "Here it is."},
			"Last":     {2, "Here it is."},
			"Retitled": {2, "Here it is."},
			"Changed":  {2, "state: working"},
			"Altered":  {3, "Here it is."},
			"Plain":    {6, "Step 4."},
		}[titles[row.ConversationID]]
		if ok && (row.UnreadCount != want.unread || row.LastMessagePreview != want.last) {
			t.Errorf("the person's thread %s: unread %d, last %q; want %d, %q", titles[row.ConversationID], row.UnreadCount, row.LastMessagePreview, want.unread, want.last)
		}
	}
	threads := map[string]int{}
	for thread, n := range reads.threads {
		threads[titles[thread]] = n
	}
	if want := map[string]int{"Long": 1, "Replied": 1, "Asked": 1, "Within": 1, "Last": 1, "Answered": 1, "Retitled": 1, "Changed": 1, "Altered": 1}; !reflect.DeepEqual(threads, want) || reads.mails != 0 || reads.inbox != 2 {
		t.Errorf("the person's list read %d pages of the inbox, %d mails alone and these threads: %v; want 2, 0 and %v", reads.inbox, reads.mails, threads, want)
	}

	_, reads = compare("peer", peer, 2)
	if reads.threads[sealed] == 0 || reads.threads[between] == 0 {
		t.Errorf("the peer's list read %v; want the encrypted thread and the lines between two agents read whole", reads.threads)
	}
	list, _ = compare("agent", agent, 16)
	for _, row := range list {
		if titles[row.ConversationID] == "Answered" && (row.UnreadCount != 1 || row.LastMessagePreview != "Thanks.") {
			t.Errorf("the agent's thread Answered: unread %d, last %q; want 1, Thanks.", row.UnreadCount, row.LastMessagePreview)
		}
	}
}
