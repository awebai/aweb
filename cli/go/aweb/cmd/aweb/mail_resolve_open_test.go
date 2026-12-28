package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The wire of a dropped line: after the key, the rest of the first line,
// trimmed and cut at 120 code points; later lines are dropped, and CRLF counts
// as LF. A line with no reason is no line.
func TestDroppedLineWire(t *testing.T) {
	for body, want := range map[string]string{
		"dropped: The person chose another fix.":       "The person chose another fix.",
		" \r\n\tdropped:   Spaces at both ends.  ":     "Spaces at both ends.",
		"dropped: The first line.\r\nA second line.":   "The first line.",
		"dropped: The first line.\nA second line.":     "The first line.",
		"dropped: " + strings.Repeat("é", 130):         strings.Repeat("é", 120),
		"dropped: " + strings.Repeat("x", 119) + " yz": strings.Repeat("x", 119),
		"dropped: ": "",
		"dropped:    \nA reason on the second line.": "",
		"dropped:no space":                           "",
		"Dropped: a capital":                         "",
		"A message.\ndropped: on its second line":    "",
		"points: One to go\n<items boxes></items>":   "",
		"I dropped: it, but this is a message.":      "",
	} {
		got, ok := droppedLineOf(body)
		if got != want || ok != (want != "") {
			t.Errorf("droppedLineOf(%q) = %q, %v; want %q", body, got, ok, want)
		}
	}
}

// The reason that --dropped sends: one line of text, trimmed, at most 120
// code points.
func TestDroppedReasonLimits(t *testing.T) {
	for raw, want := range map[string]string{
		"The person chose another fix.": "The person chose another fix.",
		"  padded  ":                    "padded",
		strings.Repeat("é", 120):        strings.Repeat("é", 120),
	} {
		if got, err := droppedReason(raw); err != nil || got != want {
			t.Errorf("droppedReason(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "   ", strings.Repeat("x", 121), strings.Repeat("é", 121),
		"one\ntwo", "one\rtwo", "one\ttwo", "one\u0085two", "one\u2028two", "one\u2029two", "bad \xff text"} {
		_, err := droppedReason(raw)
		var r *refusal
		if !errors.As(err, &r) || r.code != codeDroppedReasonInvalid || r.exit != 2 {
			t.Errorf("droppedReason(%q) = %v; want %s", raw, err, codeDroppedReasonInvalid)
		}
	}
}

// A bad reason is refused before any home is read; reopen has no --dropped.
func TestMailResolveDroppedRefusesBeforeAnyRead(t *testing.T) {
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	for _, reason := range []string{"", "  ", strings.Repeat("x", 121), "one\ntwo"} {
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"mail", "resolve", stateTestThread, "--dropped", reason, "--json"}, &stdout, &stderr)
		if exit != 2 || !strings.Contains(stdout.String(), `"code":"`+codeDroppedReasonInvalid+`"`) {
			t.Errorf("mail resolve --dropped %q: exit %d, %s %s; want exit 2 and %s", reason, exit, stdout.String(), stderr.String(), codeDroppedReasonInvalid)
		}
	}
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"mail", "reopen", stateTestThread, "--dropped", "why", "--json"}, &stdout, &stderr); exit == 0 {
		t.Fatalf("mail reopen took --dropped: %s", stdout.String())
	}
}

// resolveRows is a thread between the person and the agent, with an open list
// of the agent, as the agent reads it.
// Each mail is a second newer than the one before it.
func resolveRows(person, agent threadIdentity, rows ...awid.InboxMessage) []awid.InboxMessage {
	all := append([]awid.InboxMessage{
		plainMailOf("m0", person, agent, "Can you fix the count?"),
		plainMailOf("m1", agent, person, "points: Two to go\n<items boxes>\n<item>One</item>\n<item done>Two</item>\n<item>Three</item>\n</items>"),
	}, rows...)
	for i := range all {
		all[i].CreatedAt = fmt.Sprintf("2026-12-19T10:00:%02d.000Z", i)
	}
	return all
}

func matterOfRows(rows []awid.InboxMessage) threadMatter {
	person, agent, _, binding := stateWorld()
	return matterOf("thread", rows, person.stableID, binding, agent)
}

// The newest list of the thread's agent holds, from a points update or from a
// message; only the agent's verified mail counts.
func TestMatterOfReadsTheAgentsNewestList(t *testing.T) {
	person, agent, other, _ := stateWorld()
	open := []string{"One", "Three"}
	unverified := plainMailOf("m2", agent, person, "<items boxes><item>Unverified</item></items>")
	unverified.VerificationStatus = awid.Unverified
	forged := plainMailOf("m2", agent, person, "<items boxes><item>Signed</item></items>")
	forged.Body = "<items boxes><item>Forged</item></items>"
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want []string
	}{
		{"a points update", resolveRows(person, agent), open},
		{"a newer message with a list", resolveRows(person, agent, plainMailOf("m2", agent, person, "<p>Now:</p><items boxes><item done>One</item><item>Four</item></items>")), []string{"Four"}},
		{"a newer update with a list", resolveRows(person, agent, plainMailOf("m2", agent, person, "points: done\n<items boxes><item done>One</item></items>")), nil},
		{"a note with no list", resolveRows(person, agent, plainMailOf("m2", agent, person, "points: The pin is on the link")), open},
		{"a message with no boxes", resolveRows(person, agent, plainMailOf("m2", agent, person, "<items><item>Plain</item></items>")), open},
		{"the person's list", resolveRows(person, agent, plainMailOf("m2", person, agent, "<items boxes><item>Mine</item></items>")), open},
		{"the person's points line", resolveRows(person, agent, plainMailOf("m2", person, agent, "points: x\n<items boxes><item>Mine</item></items>")), open},
		{"a third identity's list", resolveRows(person, agent, plainMailOf("m2", other, person, "<items boxes><item>Theirs</item></items>")), open},
		{"an unverified list", resolveRows(person, agent, unverified), open},
		{"a body that is not the signed one", resolveRows(person, agent, forged), open},
		{"another conversation's list", resolveRows(person, agent, parentMailIn("elsewhere", "m2", agent, person, "<items boxes><item>Elsewhere</item></items>")), open},
		{"no list", []awid.InboxMessage{plainMailOf("m0", person, agent, "Can you fix the count?")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matterOfRows(tc.rows).openPoints(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("open points %q; want %q", got, tc.want)
			}
		})
	}
}

// The newest task line of the agent: a slug means a Task, `none` and no
// line mean none.
func TestMatterOfReadsTheTask(t *testing.T) {
	person, agent, _, _ := stateWorld()
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want bool
	}{
		{"no task line", resolveRows(person, agent), false},
		{"a slug", resolveRows(person, agent, plainMailOf("m2", agent, person, "task: task-d13-21")), true},
		{"none", resolveRows(person, agent, plainMailOf("m2", agent, person, "task: none")), false},
		{"a slug, then none", resolveRows(person, agent, plainMailOf("m2", agent, person, "task: task-d13-21"), plainMailOf("m3", agent, person, "task: none")), false},
		{"none, then a slug", resolveRows(person, agent, plainMailOf("m2", agent, person, "task: none"), plainMailOf("m3", agent, person, "task: task-d13-21")), true},
		{"a value that is no slug", resolveRows(person, agent, plainMailOf("m2", agent, person, "task: Fix The Count")), false},
		{"the person's task line", resolveRows(person, agent, plainMailOf("m2", person, agent, "task: task-d13-21")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matterOfRows(tc.rows).hasTask(); got != tc.want {
				t.Fatalf("hasTask = %v; want %v", got, tc.want)
			}
		})
	}
}

// The escape: the agent's newest dropped line, or moved line to another
// thread, newer than the person's newest message.
func TestMatterOfEscape(t *testing.T) {
	person, agent, other, _ := stateWorld()
	dropped := plainMailOf("m2", agent, person, "dropped: The person chose another fix.")
	moved := plainMailOf("m2", agent, person, "moved: "+testParentUUID1)
	later := plainMailOf("m3", person, agent, "Wait, I still want it.")
	checked := func(status awid.VerificationStatus, decryptError string) awid.InboxMessage {
		row := later
		row.VerificationStatus, row.DecryptError = status, decryptError
		return row
	}
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want bool
	}{
		{"no line", resolveRows(person, agent), false},
		{"dropped", resolveRows(person, agent, dropped), true},
		{"moved", resolveRows(person, agent, moved), true},
		{"dropped, then the person's message", resolveRows(person, agent, dropped, later), false},
		{"moved, then the person's message", resolveRows(person, agent, moved, later), false},
		{"the person's message, then dropped", resolveRows(person, agent, later, plainMailOf("m4", agent, person, "dropped: Dropped again.")), true},
		{"dropped, then a mail that failed its check", resolveRows(person, agent, dropped, checked(awid.Failed, "")), true},
		{"dropped, then a mail with an identity mismatch", resolveRows(person, agent, dropped, checked(awid.IdentityMismatch, "")), true},
		{"dropped, then a mail with no signature", resolveRows(person, agent, dropped, checked(awid.Unverified, "")), true},
		{"dropped, then a message not checked yet", resolveRows(person, agent, dropped, checked(awid.VerificationStale, "")), false},
		{"dropped, then a message not decrypted", resolveRows(person, agent, dropped, checked(awid.Failed, "encryption_key_missing")), false},
		{"dropped, then the person's act", resolveRows(person, agent, dropped, threadMailOf("m3", person, agent, awid.ThreadAct{Act: awid.ThreadReopen})), true},
		{"dropped, then the person's rename", resolveRows(person, agent, dropped, plainMailOf("m3", person, agent, "title: A better title")), true},
		{"dropped, then the agent's message", resolveRows(person, agent, dropped, plainMailOf("m3", agent, person, "One more word.")), true},
		{"a dropped line with no reason", resolveRows(person, agent, plainMailOf("m2", agent, person, "dropped: ")), false},
		{"moved to this thread", resolveRows(person, agent, plainMailOf("m2", agent, person, "moved: thread")), false},
		{"moved to no conversation", resolveRows(person, agent, plainMailOf("m2", agent, person, "moved: elsewhere")), false},
		{"the person's dropped line", resolveRows(person, agent, plainMailOf("m2", person, agent, "dropped: Never mind.")), false},
		{"a third identity's dropped line", resolveRows(person, agent, plainMailOf("m2", other, person, "dropped: Never mind.")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matterOfRows(tc.rows).escaped; got != tc.want {
				t.Fatalf("escaped = %v; want %v", got, tc.want)
			}
		})
	}
}

// The refusal's order: an escape refuses nothing and reads no child and no
// agent; then children; then the agents that work for the thread; then, with
// no Task, the open points.
func TestMatterRefusal(t *testing.T) {
	child := []openChild{{ConversationID: testParentUUID1, Title: "The sidebar count"}}
	agent := []tiedAgent{{Name: "weasley-fix", LiveState: "working"}}
	listOpen := []threadPoint{{"One", false}, {"Two", true}}
	for _, tc := range []struct {
		name       string
		matter     threadMatter
		children   []openChild
		agents     []tiedAgent
		want       string
		readAgents bool
	}{
		{"nothing open", threadMatter{points: []threadPoint{{"One", true}}}, nil, nil, "", true},
		{"no list", threadMatter{}, nil, nil, "", true},
		{"open points", threadMatter{points: listOpen}, nil, nil, codeOpenPoints, true},
		{"children before points", threadMatter{points: listOpen}, child, nil, codeOpenChildren, false},
		{"children before agents", threadMatter{}, child, agent, codeOpenChildren, false},
		{"agents", threadMatter{}, nil, agent, codeOpenAgents, true},
		{"agents before points", threadMatter{points: listOpen}, nil, agent, codeOpenAgents, true},
		{"a Task skips the points", threadMatter{points: listOpen, task: "task-d13-21"}, nil, nil, "", true},
		{"a Task does not skip children", threadMatter{points: listOpen, task: "task-d13-21"}, child, nil, codeOpenChildren, false},
		{"a Task does not skip agents", threadMatter{points: listOpen, task: "task-d13-21"}, nil, agent, codeOpenAgents, true},
		{"task none checks the points", threadMatter{points: listOpen, task: "none"}, nil, nil, codeOpenPoints, true},
		{"an escape", threadMatter{points: listOpen, escaped: true}, child, agent, "", false},
		{"an escape over agents", threadMatter{escaped: true}, nil, agent, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, readAgents := false, false
			err := matterRefusal(tc.matter,
				func() ([]openChild, error) { read = true; return tc.children, nil },
				func() ([]tiedAgent, error) { readAgents = true; return tc.agents, nil })
			code := ""
			var r *refusal
			if errors.As(err, &r) {
				code = r.code
			} else if err != nil {
				t.Fatalf("err %v; want a refusal", err)
			}
			if code != tc.want {
				t.Fatalf("refusal %q (%v); want %q", code, err, tc.want)
			}
			if read == tc.matter.escaped {
				t.Fatalf("children read: %v, with escaped %v", read, tc.matter.escaped)
			}
			if readAgents != tc.readAgents {
				t.Fatalf("agents read: %v; want %v", readAgents, tc.readAgents)
			}
		})
	}
	failed := errors.New("the list failed")
	none := func() ([]tiedAgent, error) { return nil, nil }
	if err := matterRefusal(threadMatter{points: listOpen}, func() ([]openChild, error) { return nil, failed }, none); !errors.Is(err, failed) {
		t.Fatalf("a failed read of the children: %v; want it", err)
	}
	if err := matterRefusal(threadMatter{points: listOpen}, func() ([]openChild, error) { return nil, nil }, func() ([]tiedAgent, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Fatalf("a failed read of the agents: %v; want it", err)
	}
}

// Each refusal says what is open, and --json lists it beside the error.
func TestResolveRefusalsListWhatIsOpen(t *testing.T) {
	children := []openChild{{ConversationID: testParentUUID1, Title: "The sidebar count"}, {ConversationID: testParentUUID2, Title: "Review of the fix"}}
	for _, tc := range []struct {
		err      error
		message  string
		envelope string
	}{
		{openChildrenRefusal(children),
			"2 open threads under this one: The sidebar count (" + testParentUUID1 + "), Review of the fix (" + testParentUUID2 + "). Resolve them first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"children":[{"conversation_id":"` + testParentUUID1 + `","title":"The sidebar count"},{"conversation_id":"` + testParentUUID2 + `","title":"Review of the fix"}],"error":{"code":"open_children","message":%s}}`},
		{openChildrenRefusal(children[:1]),
			"1 open thread under this one: The sidebar count (" + testParentUUID1 + "). Resolve it first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"children":[{"conversation_id":"` + testParentUUID1 + `","title":"The sidebar count"}],"error":{"code":"open_children","message":%s}}`},
		{openPointsRefusal([]string{"One", "Three"}),
			"2 open points: One, Three. Tick them done first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"error":{"code":"open_points","message":%s},"points":["One","Three"]}`},
		{openPointsRefusal([]string{"One"}),
			"1 open point: One. Tick it done first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"error":{"code":"open_points","message":%s},"points":["One"]}`},
		{openAgentsRefusal([]tiedAgent{{"moody-fix", "idle"}, {"weasley-fix", "working"}}),
			"2 agents still work for this thread: moody-fix (idle), weasley-fix (working). Resolve it when they are done, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"agents":[{"name":"moody-fix","liveState":"idle"},{"name":"weasley-fix","liveState":"working"}],"error":{"code":"open_agents","message":%s}}`},
		{openAgentsRefusal([]tiedAgent{{"weasley-fix", "working"}}),
			"1 agent still works for this thread: weasley-fix (working). Resolve it when it is done, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
			`{"agents":[{"name":"weasley-fix","liveState":"working"}],"error":{"code":"open_agents","message":%s}}`},
	} {
		var r *refusal
		if !errors.As(tc.err, &r) || r.exit != 2 || r.message != tc.message {
			t.Errorf("refusal %+v; want exit 2 and %q", tc.err, tc.message)
			continue
		}
		var out bytes.Buffer
		if err := writeRefusal(&out, r); err != nil {
			t.Fatal(err)
		}
		quoted, _ := json.Marshal(tc.message)
		if got, want := strings.TrimSpace(out.String()), fmt.Sprintf(tc.envelope, quoted); got != want {
			t.Errorf("--json:\n%s\nwant\n%s", got, want)
		}
	}
}

// The walk keeps the open children, reads only threads newer than the
// parent's first mail, and follows the pages.
func TestWalkChildren(t *testing.T) {
	since := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	at := func(minutes int) string { return since.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339) }
	id := func(n int) string { return fmt.Sprintf("%08x-2222-4333-8444-555555555555", n) }
	const parent = "00000000-2222-4333-8444-555555555555"
	threads := map[string]threadState{
		id(1): {ParentConversationID: parent},
		id(2): {ParentConversationID: parent, Resolved: true},
		id(3): {ParentConversationID: testParentUUID1},
		id(4): {},
		id(5): {ParentConversationID: parent},
		id(6): {ParentConversationID: parent},
	}
	pages := [][]awid.ConversationItem{
		{{ConversationID: id(1), Title: "One", LastMessageAt: at(50)}, {ConversationID: parent, LastMessageAt: at(45)}, {ConversationID: id(2), LastMessageAt: at(40)}},
		{{ConversationID: id(3), LastMessageAt: at(30)}, {ConversationID: id(4), LastMessageAt: at(20)}, {ConversationID: id(5), Title: "Five", LastMessageAt: at(10)}},
		{{ConversationID: id(6), Title: "Older", LastMessageAt: at(-5)}},
	}
	var cursors []string
	var reads []string
	list := func(cursor string) (*awid.ConversationsResponse, error) {
		cursors = append(cursors, cursor)
		n := 0
		fmt.Sscan(cursor, &n)
		resp := &awid.ConversationsResponse{Conversations: pages[n]}
		if n+1 < len(pages) {
			resp.NextCursor = fmt.Sprint(n + 1)
		}
		return resp, nil
	}
	read := func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		var answer mailThreadsAnswer
		for _, item := range page.Conversations {
			reads = append(reads, item.ConversationID)
			answer.Conversations = append(answer.Conversations, mailThreadItem{ConversationItem: item, Thread: threads[item.ConversationID]})
		}
		return answer, nil
	}
	got, err := walkChildren(parent, since, false, list, read)
	if err != nil {
		t.Fatal(err)
	}
	if want := []openChild{{id(1), "One"}, {id(5), "Five"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("children %+v; want %+v", got, want)
	}
	if want := []string{"", "1", "2"}; !reflect.DeepEqual(cursors, want) {
		t.Fatalf("pages %q; want %q", cursors, want)
	}
	if want := []string{id(1), id(2), id(3), id(4), id(5)}; !reflect.DeepEqual(reads, want) {
		t.Fatalf("read %q; want %q (never the parent, never a thread older than it)", reads, want)
	}

	// With no time to bound it, the walk reads every page, and at most 20.
	cursors, reads = nil, nil
	if got, err := walkChildren(parent, time.Time{}, false, list, read); err != nil || len(got) != 3 || len(cursors) != 3 {
		t.Fatalf("no bound: %+v %v, pages %q", got, err, cursors)
	}
	endless := func(cursor string) (*awid.ConversationsResponse, error) {
		cursors = append(cursors, cursor)
		return &awid.ConversationsResponse{Conversations: pages[0], NextCursor: "more"}, nil
	}
	cursors = nil
	if _, err := walkChildren(parent, time.Time{}, false, endless, read); err != nil || len(cursors) != childPages {
		t.Fatalf("an endless list: %v, %d pages; want %d", err, len(cursors), childPages)
	}
	failed := errors.New("the read failed")
	if _, err := walkChildren(parent, since, false, list, func(*awid.ConversationsResponse) (mailThreadsAnswer, error) { return mailThreadsAnswer{}, failed }); !errors.Is(err, failed) {
		t.Fatalf("a failed read: %v", err)
	}
}

// A reason is the agent's: it is refused for a person, also for one that no
// flag names, who is known only from the client that acts for them.
func TestCheckDroppedSender(t *testing.T) {
	if err := checkDroppedSender(messaging{}); err != nil {
		t.Fatalf("an agent's reason: %v", err)
	}
	var r *refusal
	if err := checkDroppedSender(messaging{person: &humanSigningSession{}}); !errors.As(err, &r) || r.code != "error" || r.exit != 2 || r.message != droppedByPerson().message {
		t.Fatalf("a person's reason: %v", err)
	}
}

// --dropped sends the line first, and a line that was not sent stops the
// resolve; with no reason, the matter is checked and no line is sent.
func TestBeforeResolve(t *testing.T) {
	var sent []string
	checked := 0
	send := func(body string) error { sent = append(sent, body); return nil }
	check := func() error { checked++; return refuse(codeOpenPoints, "open") }
	if err := beforeResolve("The person chose another fix.", send, check); err != nil || checked != 0 ||
		!reflect.DeepEqual(sent, []string{"dropped: The person chose another fix."}) {
		t.Fatalf("with a reason: %v, checked %d, sent %q", err, checked, sent)
	}
	sent = nil
	if err := beforeResolve("", send, check); !strings.Contains(fmt.Sprint(err), "open") || checked != 1 || sent != nil {
		t.Fatalf("with no reason: %v, checked %d, sent %q", err, checked, sent)
	}
	failed := errors.New("the service is down")
	err := beforeResolve("why", func(string) error { return failed }, check)
	if !errors.Is(err, failed) || !strings.Contains(err.Error(), "not resolved") {
		t.Fatalf("a failed line: %v; want it, and that nothing was resolved", err)
	}
}

// The text of --dropped on a thread that is resolved already says that the
// line was sent and that the thread stays resolved.
func TestFormatDroppedOnResolved(t *testing.T) {
	got := formatDroppedOnResolved(threadActAnswer{MessageID: "m3", ConversationID: "thread", Thread: threadState{
		Resolved: true, Dropped: &threadDropped{Reason: "The person chose another fix.", MessageID: "m3"},
	}})
	want := "Sent dropped line in conversation thread (message_id=m3); the thread stays resolved.\n" +
		"Dropped: The person chose another fix. (message m3)\nThis thread is resolved.\n"
	if got != want {
		t.Fatalf("the text: %q; want %q", got, want)
	}
}

// A thread that the person is not in, the person's own resolve, and a thread
// whose person cannot be told are not checked: nothing is read for them.
func TestCheckResolveMatterLeavesOtherThreadsAlone(t *testing.T) {
	person, agent, other, binding := stateWorld()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, `{"detail":"refused"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	reader := func(as threadIdentity, personID string) messaging {
		c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: personID}}
		c.Client.SetStableID(as.stableID)
		return c
	}
	open := resolveRows(person, agent)
	between := []awid.InboxMessage{
		plainMailOf("m0", other, agent, "Can you fix the count?"),
		plainMailOf("m1", agent, other, "points: Two to go\n<items boxes><item>One</item></items>"),
	}
	state := threadState{parties: binding}
	ctx := t.Context()
	for name, run := range map[string]func() error{
		"between two agents": func() error {
			return checkResolveMatter(ctx, reader(agent, person.stableID), "thread", between, state, person.stableID)
		},
		"the person's own resolve": func() error {
			return checkResolveMatter(ctx, reader(person, person.stableID), "thread", open, state, person.stableID)
		},
		"no person known": func() error { return checkResolveMatter(ctx, reader(agent, ""), "thread", open, state, "") },
		"dropped after the person": func() error {
			return checkResolveMatter(ctx, reader(agent, person.stableID), "thread", resolveRows(person, agent, plainMailOf("m2", agent, person, "dropped: Another fix.")), state, person.stableID)
		},
	} {
		if err := run(); err != nil || requests.Load() != 0 {
			t.Errorf("%s: %v, %d requests; want no check", name, err, requests.Load())
		}
	}
	// The same open thread with the person is checked: its children are read.
	if err := checkResolveMatter(ctx, reader(agent, person.stableID), "thread", open, state, person.stableID); err == nil ||
		!strings.Contains(err.Error(), "threads under this one") || requests.Load() == 0 {
		t.Fatalf("an open thread with the person: %v, %d requests; want the read of its children", err, requests.Load())
	}
}

// The thread state's dropped field: the agent's newest dropped line, or null.
func TestThreadStateDropped(t *testing.T) {
	person, agent, other, binding := stateWorld()
	field := func(rows []awid.InboxMessage, reader threadIdentity) string {
		state := threadStateOfForPerson("thread", rows, binding, person.stableID)
		foldThreadDropped("thread", rows, person.stableID, reader, &state)
		raw, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return string(fields["dropped"])
	}
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want string
	}{
		{"none", []awid.InboxMessage{first}, "null"},
		{"one", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped: Another fix.")}, `{"reason":"Another fix.","message_id":"m1"}`},
		{"the newest", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped: Another fix."), plainMailOf("m2", agent, person, "dropped: No longer needed.")}, `{"reason":"No longer needed.","message_id":"m2"}`},
		{"the person's line", []awid.InboxMessage{first, plainMailOf("m1", person, agent, "dropped: Never mind.")}, "null"},
		{"a third identity's line", []awid.InboxMessage{first, plainMailOf("m1", other, person, "dropped: Never mind.")}, "null"},
		{"a line with no reason", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped:  ")}, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, reader := range []threadIdentity{agent, person} {
				if got := field(tc.rows, reader); got != tc.want {
					t.Fatalf("reader %s: dropped %s; want %s", reader.stableID, got, tc.want)
				}
			}
		})
	}
	state := threadState{Dropped: &threadDropped{Reason: "Another fix.", MessageID: "m1"}}
	if got := formatThreadState(state); !strings.Contains(got, "Dropped: Another fix. (message m1)\n") {
		t.Fatalf("the text: %q", got)
	}
}

// On the real service: a resolve over open children, then over open points,
// is refused and sends nothing; --dropped sends its line and then resolves,
// and on a thread that is resolved already it sends its line alone, and once
// for one reason; a message of the person makes that line stale, and a moved
// line lets the resolve pass;
// a thread with a Task is checked for children only; the person's own resolve
// is not checked by the client (the app checks it).
func TestResolveWhileItsMatterIsOpenOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	to := w.person.Person.StableID
	list := "points: Two to go\n<items boxes>\n<item>One</item>\n<item done>Two</item>\n</items>"
	messageCount := func(conversation string) int {
		return len(agent("show", "--conversation-id", conversation).thread(t).Messages)
	}

	parent := agent("send", "--to-did", to, "--subject", "Fix the count", "--body", "I start on the count.").thread(t).ConversationID
	agent("send", "--conversation-id", parent, "--body", list).thread(t)
	child := agent("send", "--to-did", to, "--subject", "Review of the fix", "--body", "The review starts.", "--parent", parent).thread(t).ConversationID

	// The children first, listed beside the error; nothing is sent.
	before := messageCount(parent)
	run := agent("resolve", parent)
	run.refused(t, codeOpenChildren)
	var children struct {
		Children []openChild `json:"children"`
	}
	if err := json.Unmarshal(run.stdout, &children); err != nil || !reflect.DeepEqual(children.Children, []openChild{{child, "Review of the fix"}}) {
		t.Fatalf("the open children: %v %s", err, run.stdout)
	}
	if got := agent("resolve", child).thread(t); !got.Thread.Resolved {
		t.Fatalf("the child with nothing open: %+v", got)
	}

	// Then the open points.
	run = agent("resolve", parent)
	run.refused(t, codeOpenPoints)
	var points struct {
		Points []string `json:"points"`
	}
	if err := json.Unmarshal(run.stdout, &points); err != nil || !reflect.DeepEqual(points.Points, []string{"One"}) {
		t.Fatalf("the open points: %v %s", err, run.stdout)
	}
	agent("resolve", parent, "--dropped", " ").refused(t, codeDroppedReasonInvalid)
	if got := messageCount(parent); got != before {
		t.Fatalf("a refused resolve sent mail: %d messages, before %d", got, before)
	}

	// --dropped: the line, then the resolve.
	dropped := agent("resolve", parent, "--dropped", "The person chose another fix.").thread(t)
	if !dropped.Thread.Resolved || dropped.Thread.Dropped == nil || dropped.Thread.Dropped.Reason != "The person chose another fix." {
		t.Fatalf("resolved with --dropped: %+v", dropped)
	}
	shown := agent("show", "--conversation-id", parent).thread(t).Messages
	line, act := -1, -1
	for i, message := range shown {
		switch message.MessageID {
		case dropped.Thread.Dropped.MessageID:
			line = i
		case dropped.MessageID:
			act = i
		}
	}
	if line < 0 || act < 0 || line > act || shown[line].Body != "dropped: The person chose another fix." {
		t.Fatalf("the line at %d and the resolve at %d: %+v", line, act, shown)
	}
	if got := person("show", "--conversation-id", parent).thread(t).Thread.Dropped; got == nil || *got != *dropped.Thread.Dropped {
		t.Fatalf("the person reads dropped %+v; want %+v", got, dropped.Thread.Dropped)
	}

	// On the resolved thread: a bare resolve sends nothing; --dropped sends its
	// line and no second resolve; the same --dropped again sends nothing, and
	// gives the line that is there.
	agent("resolve", parent).thread(t)
	if got := messageCount(parent); got != len(shown) {
		t.Fatalf("a resolve of a resolved thread sent mail: %d messages, before %d", got, len(shown))
	}
	again := agent("resolve", parent, "--dropped", "No longer needed.").thread(t)
	if repeat := agent("resolve", parent, "--dropped", " No longer needed. ").thread(t); repeat.MessageID != "" ||
		repeat.Thread.Dropped == nil || repeat.Thread.Dropped.MessageID != again.MessageID {
		t.Fatalf("the same --dropped again: %+v; want nothing sent, and the line %s", repeat, again.MessageID)
	}
	after := agent("show", "--conversation-id", parent).thread(t)
	if len(after.Messages) != len(shown)+1 {
		t.Fatalf("--dropped on a resolved thread: %d messages, before %d; want one more", len(after.Messages), len(shown))
	}
	if last := after.Messages[len(after.Messages)-1]; last.MessageID != again.MessageID || last.Body != "dropped: No longer needed." {
		t.Fatalf("the newest mail: %+v; want the dropped line, message %s", last, again.MessageID)
	}
	for who, state := range map[string]threadState{
		"the answer": again.Thread, "the agent": after.Thread, "the person": person("show", "--conversation-id", parent).thread(t).Thread,
	} {
		if want := (threadDropped{"No longer needed.", again.MessageID}); !state.Resolved || state.ResolvedBy != dropped.Thread.ResolvedBy || state.Dropped == nil || *state.Dropped != want {
			t.Fatalf("%s reads %+v; want it resolved as before, and dropped %+v", who, state, want)
		}
	}

	// A message of the person makes the line stale; a newer moved line lets
	// the resolve pass.
	person("reopen", parent).thread(t)
	person("send", "--conversation-id", parent, "--body", "I still want the count fixed.").thread(t)
	agent("resolve", parent).refused(t, codeOpenPoints)
	agent("send", "--conversation-id", parent, "--body", "moved: "+child).thread(t)
	if got := agent("resolve", parent).thread(t); !got.Thread.Resolved {
		t.Fatalf("resolved after a moved line: %+v", got)
	}

	// A thread with a Task: children are checked, points are not.
	task := agent("send", "--to-did", to, "--subject", "The sidebar", "--body", "I start on the sidebar.").thread(t).ConversationID
	agent("send", "--conversation-id", task, "--body", list).thread(t)
	agent("send", "--conversation-id", task, "--task", "task-d13-21").thread(t)
	under := agent("send", "--to-did", to, "--subject", "Sidebar review", "--body", "The review starts.", "--parent", task).thread(t).ConversationID
	agent("resolve", task).refused(t, codeOpenChildren)
	agent("resolve", under).thread(t)
	if got := agent("resolve", task).thread(t); !got.Thread.Resolved {
		t.Fatalf("a thread with a Task and open points: %+v", got)
	}

	// The person resolves over open points, and has no --dropped, also when the
	// thread is resolved already.
	header := agent("send", "--to-did", to, "--subject", "The header", "--body", "<p>One to go.</p><items boxes><item>One</item></items>").thread(t).ConversationID
	agent("resolve", header).refused(t, codeOpenPoints)
	person("resolve", header, "--dropped", "Not needed.").refused(t, "error")
	if got := person("resolve", header).thread(t); !got.Thread.Resolved {
		t.Fatalf("the person's resolve: %+v", got)
	}
	before = messageCount(header)
	person("resolve", header, "--dropped", "Not needed.").refused(t, "error")
	if got := messageCount(header); got != before {
		t.Fatalf("a refused --dropped of the person sent mail: %d messages, before %d", got, before)
	}

	// A thread between two agents is not checked: the person has no mail in
	// it, so an agent resolves it over open points, as a released client does.
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	peerSeat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, peerSeat, "peer")
	between := agent("send", "--to", "peer", "--subject", "The footer", "--body", "<p>One to go.</p><items boxes><item>One</item></items>").thread(t).ConversationID
	if got := agent("resolve", between).thread(t); !got.Thread.Resolved {
		t.Fatalf("a thread between two agents with an open point: %+v", got)
	}
}
