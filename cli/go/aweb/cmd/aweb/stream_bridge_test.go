package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// TestStreamBridgeOnTheRealStack runs aweb.messaging's stream bridge
// (framework/oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs)
// with this client against the real server and registry. The suite is
// framework/test/aweb-messaging-stream-bridge.stack.mjs. Here the world is
// made: three seats of one machine under a registered person, all members of
// the team. One seat, `helper`, runs the bridge. The other, `asker`, mails it
// and reads what reaches it: the drafts on its event stream and the mails in
// its conversation. The third, `reader`, runs the bridge for one mail of the
// person's own, which is sent here: the turn on it answers nothing, and the
// person then reads the bridge's receipt. Only Claude is a stand-in: an outside
// program, which the suite scripts.
func TestStreamBridgeOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	// The service takes no request above 256 KiB, so that the suite can make it refuse a reply.
	w := newPersonTeamWorldWith(t, ctx, false, "AWEB_MAX_REQUEST_BODY_BYTES=262144").connected(t, ctx)
	op, person := w.op, w.person
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	helper := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, helper, "helper")
	asker := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, asker, "asker")
	reader := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, reader, "reader")
	// Both publish an encryption key, so the asker may mail the helper encrypted and the helper may answer so.
	for _, seat := range []string{helper.Root, asker.Root} {
		if r := op.run(t, seat, "id", "encryption-key", "setup"); r.exit != 0 {
			t.Fatalf("encryption key of %s: exit %d\n%s%s", seat, r.exit, r.stdout, r.stderr)
		}
	}

	// The person's thread with `reader`, which waits on another thread, and
	// the person's mail in it.
	prompts := new(int)
	w.asPerson(t, prompts)
	asPerson := func(args ...string) commandRun {
		t.Helper()
		defer withTeamServiceResolver(op.stack.TXTResolver())()
		return w.personRun(t, prompts, append([]string{"mail"}, args...)...)
	}
	to := person.Person.StableID
	other := op.run(t, reader.Root, "mail", "send", "--to-did", to, "--subject", "Other", "--body", "Another thread.").thread(t).ConversationID
	thread := op.run(t, reader.Root, "mail", "send", "--to-did", to, "--subject", "The count", "--body", "I count.").thread(t).ConversationID
	waiting := op.run(t, reader.Root, "mail", "state", "waiting", "for the review", "--on", "thread:"+other, "--conversation-id", thread).thread(t).MessageID
	thanks := asPerson("send", "--conversation-id", thread, "--body", "Thanks. Go on.").thread(t).MessageID

	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The channel's node resolves the stack's names through the stack's zone.
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, fmt.Appendf(nil, "require('node:dns').setServers([%q]);\n", op.stack.zoneAddress()), 0o600); err != nil {
		t.Fatal(err)
	}
	world, err := json.Marshal(map[string]any{
		"client": client,
		"seat":   helper.Root,
		"alias":  "helper",
		"team":   op.teamID,
		"asker":  asker.Root,
		"person": map[string]string{"seat": reader.Root, "conversation_id": thread, "message_id": thanks, "waiting": waiting},
		"env": map[string]string{
			clientZoneEnv:         op.stack.zoneAddress(),
			"SSL_CERT_FILE":       op.stack.RegistryCAFile,
			"NODE_EXTRA_CA_CERTS": op.stack.RegistryCAFile,
			"NODE_OPTIONS":        "--require=" + preload,
			"HOME":                os.Getenv("HOME"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	suite, err := filepath.Abs("../../../../../framework/test/aweb-messaging-stream-bridge.stack.mjs")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--test", "--test-reporter=spec", "--test-concurrency=1"}
	if pattern := os.Getenv("AWEB_STREAM_BRIDGE_TESTS"); pattern != "" {
		args = append(args, "--test-name-pattern="+pattern)
	}
	node := exec.CommandContext(ctx, "node", append(args, suite)...)
	node.Dir = filepath.Dir(suite)
	node.Env = append(os.Environ(), "AWEB_STREAM_BRIDGE_WORLD="+string(world))
	out, err := node.CombinedOutput()
	if err != nil {
		t.Fatalf("the stream bridge's suite failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)

	// The person reads the receipt: signed by the agent, for the person's own
	// mail, quiet on the service, and not the thread's state.
	if pattern := os.Getenv("AWEB_STREAM_BRIDGE_TESTS"); pattern != "" {
		t.Logf("only the tests of %q ran: the person's thread is not read", pattern)
		return
	}
	var receipts []awid.InboxMessage
	for _, msg := range asPerson("show", "--conversation-id", thread).thread(t).Messages {
		if line := msg.ThreadLine(); line != nil && line.Key == awid.LineState && *line.Value == awid.LineRead {
			receipts = append(receipts, msg)
		}
	}
	if len(receipts) != 1 || receipts[0].ThreadLine().Answers != thanks || receipts[0].VerificationStatus != awid.Verified {
		t.Fatalf("the bridge's receipts: %+v; want one, verified, that answers %s", receipts, thanks)
	}
	row := threadItem(t, asPerson("threads", "--rows-only"), thread)
	if row.UnreadCount != 1 || row.LastMessagePreview != "Thanks. Go on." {
		t.Fatalf("the person's row: unread %d, last %q; want 1, the agent's first mail, and the person's own mail", row.UnreadCount, row.LastMessagePreview)
	}
	state := threadItem(t, asPerson("threads", "--state"), thread).Thread.State
	if state == nil || state.Word != awid.LineWaiting || state.On == nil || state.On.String() != "thread:"+other {
		t.Fatalf("the thread's state: %+v; want the wait on %s", state, other)
	}
}
