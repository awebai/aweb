//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localdrafts"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// `aweb mail draft --local` in an agent's home, and the output of an
// `aweb events stream --json --local-drafts` of the same user: the stream
// prints the home's draft, with the author that the home's certificate
// names. The home's service is at a name that does not resolve: the command
// asks it nothing.
func TestMailDraftLocalReachesTheEventStreamOfTheSameUser(t *testing.T) {
	runtime, err := os.MkdirTemp("", "ld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtime) })
	t.Setenv("XDG_RUNTIME_DIR", runtime)

	key, teamKey := newKey(t), newKey(t)
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: dispatchTeam, MemberDIDKey: didOf(key), Alias: "alice", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	root := memberHome(t, "https://registry.invalid", dispatchTeam, "alice", key, cert)
	bindHome(t, root, dispatchTeam, "alice", "https://aweb.invalid")

	// With no stream, the draft is handed to nobody, and that is no failure.
	draft := []string{"mail", "draft", "--local", "--conversation-id", localConversation, "--message-id", localMessage, "--in-reply-to", localInReplyTo}
	none := runCommandLine(t, nil, root, append(draft, "--seq", "1", "--body", "He")...).answer(t, "status", "streams", "message_id", "seq")
	if none["status"] != "local" || none["streams"] != float64(0) {
		t.Fatalf("answer with no stream: %v", none)
	}

	var out, errOut lockedBuffer
	lines := &eventOutput{out: &out, enc: json.NewEncoder(&out)}
	listener, err := localdrafts.Listen(func(line []byte) { lines.localDraft(line, &errOut) })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	taken := runCommandLine(t, nil, root, append(draft, "--seq", "2", "--body", "Hello", "--final")...).answer(t, "status", "streams", "message_id", "seq")
	if taken["status"] != "local" || taken["streams"] != float64(1) {
		t.Fatalf("answer with one stream: %v", taken)
	}
	// Any process of this user can write to the socket: the stream drops what
	// is not a whole draft.
	sender, err := localdrafts.NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	sender.Send([]byte(`{"type":"actionable_mail","message_id":"` + localMessage + `"}`))

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "\n") || errOut.String() == "" {
		if time.Now().After(deadline) {
			t.Fatalf("the stream printed %q and reported %q", out.String(), errOut.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	printed := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(printed) != 1 {
		t.Fatalf("the stream printed %d lines: %q", len(printed), printed)
	}
	want := map[string]any{
		"type": "message_draft", "conversation_id": localConversation, "message_id": localMessage,
		"in_reply_to": localInReplyTo, "seq": float64(2), "kind": "text", "text": "Hello",
		"final": true, "from_did": didOf(key), "from_stable_id": nil,
	}
	if got := localEvent(t, []byte(printed[0])); !reflect.DeepEqual(got, want) {
		t.Fatalf("event %v, want %v", got, want)
	}
	if !strings.Contains(errOut.String(), "a local line is not a draft") {
		t.Fatalf("stderr: %q", errOut.String())
	}
	if lines.failed() != nil {
		t.Fatal(lines.failed())
	}
}

func TestLocalDraftsOnTheEventStreamAreForJSON(t *testing.T) {
	root := memberHome(t, "https://registry.invalid", dispatchTeam, "alice", newKey(t), nil)
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"--identity-home", root, "events", "stream", "--local-drafts"}, &stdout, &stderr)
	if exit == 0 || !strings.Contains(stderr.String(), "--local-drafts is for --json") {
		t.Fatalf("exit %d, stderr %q", exit, stderr.String())
	}
}

// The command itself, with a real service: `aweb events stream --json
// --local-drafts` prints the service's events, and beside them the local
// drafts of the same user, each as one line.
func TestEventsStreamPrintsLocalDraftsBesideTheServicesEvents(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"))
	})
	runtime, err := os.MkdirTemp("", "ld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtime) })
	t.Setenv("XDG_RUNTIME_DIR", runtime)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, awebBinary(t), "--identity-home", base.home.Root, "events", "stream", "--timeout", "5", "--json", "--local-drafts")
	cmd.Dir = base.userDir
	cmd.Env = []string{"HOME=" + base.userDir, "PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=" + runtime}
	var stdout, stderr lockedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()

	// An agent of the same user writes a mail, a draft each 100 ms, for as
	// long as the stream runs.
	author := localDraftAuthor{DID: didOf(newKey(t)), StableID: "did:aw:agent"}
	sender, err := localdrafts.NewSender()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for seq, running := 1, true; running; seq++ {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatalf("events stream: %v\n%s%s", err, stdout.String(), stderr.String())
			}
			running = false
		case <-time.After(100 * time.Millisecond):
			line, err := author.line(awid.MessageDraft{ConversationID: localConversation, MessageID: localMessage, InReplyTo: localInReplyTo, Seq: seq, Text: strings.Repeat("a", seq)})
			if err != nil {
				t.Fatal(err)
			}
			sender.Send(line)
		}
	}

	var mails, drafts int
	lastSeq := 0.0
	for _, ev := range eventLines(stdout.String()) {
		switch ev["type"] {
		case "actionable_mail":
			mails++
		case "message_draft":
			drafts++
			seq, _ := ev["seq"].(float64)
			if ev["from_did"] != author.DID || ev["from_stable_id"] != "did:aw:agent" || ev["message_id"] != localMessage || seq <= lastSeq {
				t.Fatalf("a local draft was printed as %v", ev)
			}
			lastSeq = seq
		}
	}
	if mails != 1 || drafts == 0 {
		t.Fatalf("the stream printed %d mail event(s) and %d local draft(s):\n%s%s", mails, drafts, stdout.String(), stderr.String())
	}
	// The stream removes its socket when it ends.
	if left, _ := os.ReadDir(runtime + "/aweb/drafts"); len(left) != 0 {
		t.Fatalf("the stream left %d socket(s)", len(left))
	}
}
