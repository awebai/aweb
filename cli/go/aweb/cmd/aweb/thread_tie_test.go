package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
<<<<<<< HEAD
	"time"
=======
>>>>>>> origin/one-organisation

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// agentSeat is an agent's seat home in a fresh instance home, with record as
// the agent's instance.json beside it (none when record is nil). The record's
// home is the instance home unless record names one.
func agentSeat(t *testing.T, record map[string]any) standinghome.Home {
	t.Helper()
	dir := canonicalDir(t)
	seat := filepath.Join(dir, agentSeatDir)
	if err := os.MkdirAll(seat, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAgentRecord(t, seat, record)
	return standinghome.Home{Root: seat}
}

// writeAgentRecord writes record as the instance.json beside seat.
func writeAgentRecord(t *testing.T, seat string, record map[string]any) {
	t.Helper()
	if record == nil {
		return
	}
	if _, ok := record["home"]; !ok {
		record["home"] = filepath.Dir(seat)
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(seat), agentRecordFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// leadRecord is the record of a lead: its soul says topLevel false, and its
// team's coordinator holds the top-level threads.
func leadRecord() map[string]any {
	return map[string]any{
		"instance":            "luna-threads",
		"workspace":           map[string]any{"deployment": "/org"},
		"topLevelThreads":     false,
		"teamTopLevelThreads": []string{"kingsley"},
	}
}

func tieRefusalCode(t *testing.T, err error) string {
	t.Helper()
	var r *refusal
	if errors.As(err, &r) {
		return r.code
	}
	if err != nil {
		t.Fatalf("err %v; want a refusal or nothing", err)
	}
	return ""
}

// The client reads the agent's own record, the instance.json of the home
// that its seat is in, and only that.
func TestAgentRecordOf(t *testing.T) {
	record, err := agentRecordOf(agentSeat(t, leadRecord()))
	if err != nil || record == nil {
		t.Fatalf("a lead's record: %+v, %v", record, err)
	}
	if record.Instance != "luna-threads" || record.Workspace.Deployment != "/org" || record.TopLevelThreads == nil || *record.TopLevelThreads ||
		!reflect.DeepEqual(record.TeamTopLevelThreads, []string{"kingsley"}) {
		t.Fatalf("a lead's record read as %+v", record)
	}
	if record, err := agentRecordOf(agentSeat(t, nil)); err != nil || record != nil {
		t.Fatalf("a seat with no record: %+v, %v; want none", record, err)
	}
	other := leadRecord()
	other["home"] = "/somewhere/else"
	if record, err := agentRecordOf(agentSeat(t, other)); err != nil || record != nil {
		t.Fatalf("a record of another home: %+v, %v; want none", record, err)
	}
	// An identity home that is no agent's seat has no record, also with an
	// instance.json beside it.
	dir := canonicalDir(t)
	plain := filepath.Join(dir, "home")
	writeAgentRecord(t, plain, leadRecord())
	if record, err := agentRecordOf(standinghome.Home{Root: plain}); err != nil || record != nil {
		t.Fatalf("a home that is no seat: %+v, %v; want none", record, err)
	}
	broken := agentSeat(t, nil)
	if err := os.WriteFile(filepath.Join(filepath.Dir(broken.Root), agentRecordFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if record, err := agentRecordOf(broken); err == nil || record != nil {
		t.Fatalf("a record that cannot be read: %+v, %v; want an error", record, err)
	}
}

// Only a soul that says topLevel false, in a team with a soul that says
// true, needs a parent; the souls are its coordinators, in order.
func TestAgentRecordCoordinators(t *testing.T) {
	no, yes := false, true
	for _, tc := range []struct {
		name   string
		record *agentRecord
		want   []string
	}{
		{"no record", nil, nil},
		{"no key", &agentRecord{TeamTopLevelThreads: []string{"kingsley"}}, nil},
		{"true", &agentRecord{TopLevelThreads: &yes, TeamTopLevelThreads: []string{"kingsley"}}, nil},
		{"false, a team with none", &agentRecord{TopLevelThreads: &no, TeamTopLevelThreads: []string{}}, nil},
		{"false, nothing recorded of the team", &agentRecord{TopLevelThreads: &no}, nil},
		{"false, blank souls", &agentRecord{TopLevelThreads: &no, TeamTopLevelThreads: []string{" "}}, nil},
		{"false", &agentRecord{TopLevelThreads: &no, TeamTopLevelThreads: []string{"kingsley", "dumbledore"}}, []string{"dumbledore", "kingsley"}},
	} {
		if got := tc.record.coordinators(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v; want %v", tc.name, got, tc.want)
		}
	}
}

// A new thread with the person, with no parent, is refused when the agent's
// record says that it needs one; and only then is the recipient asked about.
func TestCheckNewThreadParent(t *testing.T) {
	withKey := func(value any) map[string]any {
		record := leadRecord()
		record["topLevelThreads"] = value
		return record
	}
	noTeam := leadRecord()
	noTeam["teamTopLevelThreads"] = []string{}
	noKey := leadRecord()
	delete(noKey, "topLevelThreads")
	failed := errors.New("the team could not be read")
	for _, tc := range []struct {
		name     string
		record   map[string]any
		person   bool // a person's own session
		parent   string
		isPerson bool
		isErr    error
		want     string
		asked    bool
	}{
		{"a lead to the person", leadRecord(), false, "", true, nil, codeThreadNeedsParent, true},
		{"--parent none", leadRecord(), false, "none", true, nil, codeThreadNeedsParent, true},
		{"with a parent", leadRecord(), false, testParentUUID1, true, nil, "", false},
		{"a lead to an agent", leadRecord(), false, "", false, nil, "", true},
		{"the check of the recipient failed", leadRecord(), false, "", false, failed, "error", true},
		{"the person's own session", leadRecord(), true, "", true, nil, "", false},
		{"a soul that says true", withKey(true), false, "", true, nil, "", false},
		{"a soul with no key", noKey, false, "", true, nil, "", false},
		{"a team with no soul of true", noTeam, false, "", true, nil, "", false},
		{"an agent with no record", nil, false, "", true, nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := messaging{Home: agentSeat(t, tc.record)}
			if tc.person {
				c.person = &humanSigningSession{}
			}
			asked := false
			err := checkNewThreadParent(c, tc.parent, func() (bool, error) { asked = true; return tc.isPerson, tc.isErr })
			if tc.want == "error" {
				if !errors.Is(err, failed) {
					t.Fatalf("err %v; want the failed check", err)
				}
			} else if code := tieRefusalCode(t, err); code != tc.want {
				t.Fatalf("refusal %q (%v); want %q", code, err, tc.want)
			}
			if asked != tc.asked {
				t.Fatalf("recipient asked: %v; want %v", asked, tc.asked)
			}
		})
	}
	err := checkNewThreadParent(messaging{Home: agentSeat(t, leadRecord())}, "", func() (bool, error) { return true, nil })
	var r *refusal
	if !errors.As(err, &r) || r.exit != 2 || r.message != "Your thread with the person needs its parent: --parent <conversation_id>. Ask your coordinator (kingsley) for it; nothing was sent" {
		t.Fatalf("the refusal: %+v", err)
	}
}

// The recipient of a new thread is the person by their stable ID, by a DID
// that is their ID or their key, or by the name of a member of the team that
// is them.
func TestRecipientIsPerson(t *testing.T) {
	const person, personKeyDID = "did:aw:person", "did:key:person"
	raw, err := awid.New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, Service: standinghome.Service{Team: "crew:reyero.io"}}
	members := map[string]string{"joan": person, "helper": "did:aw:helper"}
	for _, tc := range []struct {
		name    string
		req     awid.SendMessageRequest
		key     string
		want    bool
		member  bool
		keyRead bool
	}{
		{"by stable ID", awid.SendMessageRequest{ToStableID: person}, personKeyDID, true, false, false},
		{"another stable ID", awid.SendMessageRequest{ToStableID: "did:aw:helper", ToDID: personKeyDID}, personKeyDID, false, false, false},
		{"a confirmed alias", awid.SendMessageRequest{ToAlias: "joan", ConfirmedRecipient: &awid.ConfirmedRecipient{StableID: person}}, personKeyDID, true, false, false},
		{"a DID that is the person's ID", awid.SendMessageRequest{ToDID: person}, personKeyDID, true, false, false},
		{"the person's key", awid.SendMessageRequest{ToDID: personKeyDID}, personKeyDID, true, false, true},
		{"another key", awid.SendMessageRequest{ToDID: "did:key:helper"}, personKeyDID, false, false, true},
		{"a team with no key of the person", awid.SendMessageRequest{ToDID: "did:key:helper"}, "", false, false, true},
		{"the person's name", awid.SendMessageRequest{ToAlias: "joan"}, personKeyDID, true, true, false},
		{"another name", awid.SendMessageRequest{ToAlias: "helper"}, personKeyDID, false, true, false},
		{"an address of the team", awid.SendMessageRequest{ToAddress: "Reyero.io/joan"}, personKeyDID, true, true, false},
		{"an address of another domain", awid.SendMessageRequest{ToAddress: "other.example/joan"}, personKeyDID, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyRead, memberRead := false, false
			req := tc.req
			got, err := recipientIsPerson(context.Background(), c, &req, person,
				func() (string, error) { keyRead = true; return tc.key, nil },
				func(_ context.Context, name string) (string, error) { memberRead = true; return members[name], nil })
			if err != nil || got != tc.want {
				t.Fatalf("%v, %v; want %v", got, err, tc.want)
			}
			if keyRead != tc.keyRead || memberRead != tc.member {
				t.Fatalf("key read %v, member read %v; want %v, %v", keyRead, memberRead, tc.keyRead, tc.member)
			}
		})
	}
	if got, err := recipientIsPerson(context.Background(), c, &awid.SendMessageRequest{ToAlias: "joan"}, "", nil, nil); err != nil || got {
		t.Fatalf("no person: %v, %v; want no", got, err)
	}
	failed := errors.New("the team could not be read")
	if _, err := recipientIsPerson(context.Background(), c, &awid.SendMessageRequest{ToAlias: "joan"}, person, nil,
		func(context.Context, string) (string, error) { return "", failed }); !errors.Is(err, failed) {
		t.Fatalf("a failed read of the team: %v; want it", err)
	}
}

// The person whom the agent answers to: a read that cannot tell refuses, and
// says that the new thread could not be checked.
func TestSelfPerson(t *testing.T) {
	raw, err := awid.New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}}
	c.Client.SetStableID("did:aw:agent")
	human, self := "did:aw:person", "did:aw:agent"
	who := func(outcome string, humanID *string) whoAnswer {
		answer := whoAnswer{ID: "did:aw:agent"}
		answer.Outcome, answer.HumanID = outcome, humanID
		return answer
	}
	if got, err := selfPerson(c, who("nearest_human", &human), nil); err != nil || got != human {
		t.Fatalf("a person: %q, %v; want %q", got, err, human)
	}
	if got, err := selfPerson(c, who("no_human", nil), nil); err != nil || got != "" {
		t.Fatalf("no person: %q, %v; want none", got, err)
	}
	if got, err := selfPerson(c, who("nearest_human", &self), nil); err != nil || got != "" {
		t.Fatalf("its own person: %q, %v; want none", got, err)
	}
	for name, tc := range map[string]struct {
		who whoAnswer
		err error
		why string
	}{
		"the read failed": {whoAnswer{}, errors.New("the registry\ncould not be read"), "(the registry could not be read)"},
		"unavailable":     {who("unavailable", nil), nil, "(unavailable"},
	} {
		got, err := selfPerson(c, tc.who, tc.err)
		var r *refusal
		if !errors.As(err, &r) || r.code != codePersonCheckUnavailable || r.exit != exitParentCheckUnavailable || got != "" ||
			!strings.Contains(r.message, tc.why) || !strings.Contains(r.message, "whether this new thread is with them cannot be checked; nothing was sent") {
			t.Errorf("%s: %q, %+v; want %s with exit %d", name, got, err, codePersonCheckUnavailable, exitParentCheckUnavailable)
		}
	}
}

// The agents that work for a thread now: tied to it, working or idle, and
// not the one that resolves.
func TestTiedAgentsIn(t *testing.T) {
	tie := func(id string) *struct {
		ConversationID string `json:"conversationId"`
	} {
		return &struct {
			ConversationID string `json:"conversationId"`
		}{id}
	}
	rows := []statusRow{
		{Instance: "weasley-fix", LiveState: "working", ForThread: tie(testParentUUID1)},
		{Instance: "moody-fix", LiveState: "idle", ForThread: tie(testParentUUID1)},
		{Instance: "weasley-old", LiveState: "stopped", ForThread: tie(testParentUUID1)},
		{Instance: "weasley-broken", LiveState: "failed", ForThread: tie(testParentUUID1)},
		{Instance: "weasley-other", LiveState: "working", ForThread: tie(testParentUUID2)},
		{Instance: "weasley-none", LiveState: "working"},
		{Instance: "luna-threads", LiveState: "working", ForThread: tie(testParentUUID1)},
	}
	want := []tiedAgent{{"moody-fix", "idle"}, {"weasley-fix", "working"}}
	if got := tiedAgentsIn(rows, testParentUUID1, "luna-threads"); !reflect.DeepEqual(got, want) {
		t.Fatalf("tied agents %+v; want %+v", got, want)
	}
	if got := tiedAgentsIn(rows, testParentUUID2, "weasley-other"); len(got) != 0 {
		t.Fatalf("the resolving agent counts itself: %+v", got)
	}
}

<<<<<<< HEAD
// The agents are read from the agent's own organisation folder; an identity
// with no record reads nothing; a read that fails refuses with exit 75.
func TestTiedAgentsOf(t *testing.T) {
	previous := readStatusRows
	t.Cleanup(func() { readStatusRows = previous })
	var read []string
	rows, readErr := []statusRow(nil), error(nil)
	readStatusRows = func(_ context.Context, deployment string) ([]statusRow, error) {
		read = append(read, deployment)
		return rows, readErr
	}
	if got, err := tiedAgentsOf(context.Background(), agentSeat(t, nil), testParentUUID1); err != nil || got != nil || len(read) != 0 {
		t.Fatalf("no record: %+v, %v, read %v; want nothing read", got, err, read)
	}
	noFolder := leadRecord()
	delete(noFolder, "workspace")
	if got, err := tiedAgentsOf(context.Background(), agentSeat(t, noFolder), testParentUUID1); err != nil || got != nil || len(read) != 0 {
		t.Fatalf("no organisation folder: %+v, %v, read %v; want nothing read", got, err, read)
	}
	rows = []statusRow{{Instance: "weasley-fix", LiveState: "idle", ForThread: &struct {
		ConversationID string `json:"conversationId"`
	}{testParentUUID1}}}
	got, err := tiedAgentsOf(context.Background(), agentSeat(t, leadRecord()), testParentUUID1)
	if err != nil || !reflect.DeepEqual(got, []tiedAgent{{"weasley-fix", "idle"}}) || !reflect.DeepEqual(read, []string{"/org"}) {
		t.Fatalf("a lead's thread: %+v, %v, read %v", got, err, read)
	}
	readErr = errors.New("the framework\nfailed")
	_, err = tiedAgentsOf(context.Background(), agentSeat(t, leadRecord()), testParentUUID1)
	var r *refusal
	if !errors.As(err, &r) || r.code != codeAgentsCheckUnavailable || r.exit != exitParentCheckUnavailable || !strings.Contains(r.message, "(the framework failed)") {
		t.Fatalf("a failed read: %+v; want %s with exit %d", err, codeAgentsCheckUnavailable, exitParentCheckUnavailable)
	}
	// A read that does not answer is cut at the deadline: the resolve does
	// not wait on it.
	previousTimeout := agentsCheckTimeout
	t.Cleanup(func() { agentsCheckTimeout = previousTimeout })
	agentsCheckTimeout = 20 * time.Millisecond
	readStatusRows = func(ctx context.Context, _ string) ([]statusRow, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	_, err = tiedAgentsOf(context.Background(), agentSeat(t, leadRecord()), testParentUUID1)
	if !errors.As(err, &r) || r.code != codeAgentsCheckUnavailable || r.exit != exitParentCheckUnavailable ||
		!strings.Contains(r.message, "(the framework's status did not answer within 20ms)") {
		t.Fatalf("a read that does not answer: %+v; want %s with exit %d", err, codeAgentsCheckUnavailable, exitParentCheckUnavailable)
	}
}

=======
>>>>>>> origin/one-organisation
// The agent line names the agent and what it does there, cut as a title, and
// its Task on a second line.
func TestFormatAgentLine(t *testing.T) {
	if got := formatAgentLine("weasley-fix", "  The fix of\nthe count ", ""); got != "agent: weasley-fix | The fix of the count" {
		t.Fatalf("got %q", got)
	}
	if got := formatAgentLine("weasley-fix", "Review", "task-d13-28"); got != "agent: weasley-fix | Review\ntask: task-d13-28" {
		t.Fatalf("got %q", got)
	}
	long := formatAgentLine("weasley-fix", strings.Repeat("é", 80), "")
	if rest := strings.TrimPrefix(long, "agent: weasley-fix | "); len([]rune(rest)) != maxAgentLineDoingRunes {
		t.Fatalf("doing has %d code points; want %d", len([]rune(rest)), maxAgentLineDoingRunes)
	}
	// Each line is read by the wire's own parse.
	if threadLineKey(formatAgentLine("weasley-fix", "Review", "task-d13-28")) != "agent" {
		t.Fatal("the agent line is no agent line by the wire")
	}
}

// The framework's status answer is the status itself; a refusal is its
// envelope; an envelope whose result is the status is read too.
func TestStatusRowsOf(t *testing.T) {
	status := `{"root":"/org","agents":[{"name":"weasley","instances":[{"instance":"weasley-fix","running":true,"activity":"working","liveState":"working","forThread":{"conversationId":"` + testParentUUID1 + `","opensThread":false,"title":null,"doing":"The fix","task":null}}]},{"name":"moody","instances":[{"instance":"moody-fix","running":false,"liveState":"stopped","forThread":null}]}],"features":[]}`
	for name, output := range map[string]string{"the status": status, "an envelope": `{"ok":true,"result":` + status + `}`} {
		rows, err := statusRowsOf([]byte(output), nil, "")
		if err != nil || len(rows) != 2 || rows[0].Instance != "weasley-fix" || rows[0].LiveState != "working" || rows[0].ForThread == nil ||
			rows[0].ForThread.ConversationID != testParentUUID1 || rows[1].ForThread != nil {
			t.Fatalf("%s: rows %+v, %v", name, rows, err)
		}
	}
	if rows, err := statusRowsOf([]byte(`{"root":"/org","agents":[]}`), nil, ""); err != nil || len(rows) != 0 {
		t.Fatalf("no agents: %+v, %v", rows, err)
	}
	for name, tc := range map[string]struct {
		output string
		runErr error
		want   string
	}{
		"a refusal":     {`{"ok":false,"error":{"code":"E_STATUS_FAILED","message":"cannot inspect status"}}`, errors.New("exit status 1"), "E_STATUS_FAILED: cannot inspect status"},
		"a failed run":  {``, errors.New("exit status 1"), "exit status 1: it broke"},
		"not JSON":      {`status`, nil, "not JSON"},
		"no agents key": {`{"root":"/org"}`, nil, "names no agents"},
		"ok false":      {`{"ok":false}`, nil, "refused"},
	} {
		if _, err := statusRowsOf([]byte(tc.output), tc.runErr, "it broke"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", name, err, tc.want)
		}
	}
}
