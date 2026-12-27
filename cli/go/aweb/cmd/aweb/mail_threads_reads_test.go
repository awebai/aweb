package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// listReads is what one command asked the service for: pages of the list of
// threads and of the inbox, and reads of each thread's mail by its ID and of
// one mail alone.
type listReads struct {
	lists, inbox, mails int
	threads             map[string]int
}

func listReadsOf(t *testing.T, receipts string, before int) listReads {
	t.Helper()
	reads := listReads{threads: map[string]int{}}
	for _, request := range readStandingReceipts(t, receipts)[before:] {
		if request.Service != "server" || request.Method != "GET" {
			continue
		}
		if strings.HasSuffix(request.Path, "/v1/conversations") {
			reads.lists++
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

// On the real service: plain `mail threads` is one request, whatever the
// threads hold. Its unread counts and last lines are the service's: an agent's
// line with the typed field is in neither, and one without it, as an older
// client sends it, is a mail there.
func TestThePlainListOfThreadsIsOneRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	h := newHelperWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	thread := func(bodies ...string) string {
		t.Helper()
		id := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Thread", "--body", "It starts.").thread(t).ConversationID
		for _, body := range bodies {
			h.agent("send", "--conversation-id", id, "--body", body).thread(t)
		}
		return id
	}
	plain := thread("Step one.")
	typed := thread("Step one.", "thinking: Let me look.")
	// Too long for the field, so it goes as an older client sends each line.
	long := "thinking: " + strings.Repeat("one step more, ", 12)
	untyped := thread("Step one.", long)

	before := len(readStandingReceipts(t, receipts))
	var list awid.ConversationsResponse
	if r := h.person("threads"); r.exit != 0 || json.Unmarshal(r.stdout, &list) != nil {
		t.Fatalf("threads: exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	if reads := listReadsOf(t, receipts, before); reads.lists != 1 || reads.inbox != 0 || reads.mails != 0 || len(reads.threads) != 0 {
		t.Errorf("the list asked for %+v; want one page of the list and nothing else", reads)
	}
	// --rows-only, which released clients have, is the same list with its mark.
	marked, unmarked := h.person("threads", "--rows-only").ok(t), h.person("threads").ok(t)
	if !strings.Contains(marked, `"rows_only":true`) || strings.Contains(unmarked, "rows_only") ||
		strings.Replace(marked, `,"rows_only":true`, "", 1) != unmarked {
		t.Errorf("--rows-only gives\n%s\nwant the plain list and its mark\n%s", marked, unmarked)
	}
	if r := h.person("threads", "--rows-only", "--state"); r.exit != 2 {
		t.Errorf("--rows-only with --state: exit %d; want a refusal", r.exit)
	}
	type row struct {
		unread int
		last   string
	}
	got := map[string]row{}
	for _, item := range list.Conversations {
		got[item.ConversationID] = row{item.UnreadCount, item.LastMessagePreview}
	}
	for id, want := range map[string]row{plain: {2, "Step one."}, typed: {2, "Step one."}, untyped: {3, long[:100]}} {
		if got[id] != want {
			t.Errorf("thread %s is listed as %+v; want %+v", id, got[id], want)
		}
	}
}
