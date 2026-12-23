package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func TestStandingParticipantMailChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	requests := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+requests.receipts)
	founder, team, run := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	asBob := []string{"--team", team, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	bobInvite, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: team, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), bobInvite.Invitation, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), w.stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}

	alice := noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{})
	human := func(args ...string) commandRun {
		return run(append(append([]string{"mail"}, args...), asFounder...)...)
	}
	bob := func(args ...string) commandRun {
		return run(append(append([]string{"mail"}, args...), asBob...)...)
	}
	stack := w.stack
	stack.RegistryURL = w.pin
	// The founder's retained, selected custody issues the machine and local seat.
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
	open := func(p *personSelection, lifetime time.Duration) *participantStream {
		t.Helper()
		m, err := personMessaging(ctx, p, team, "standing participant mail changes")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		stream, err := m.Client.Client.OpenMailChanges(ctx, time.Now().Add(lifetime), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		if event, err := nextParticipantChange(t, stream); err != nil || event.Event != "ready" || event.Data != "{}" {
			t.Fatalf("ready: %+v, %v", event, err)
		}
		return &participantStream{stream}
	}

	changes := open(alice, time.Minute)
	outsider := open(personTerminal(w.person), time.Minute)
	client, _, err := newTeamClient(ctx, seat, team)
	if err != nil {
		t.Fatal(err)
	}
	if stream, err := client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute), ""); err == nil {
		_ = stream.Close()
		t.Fatal("local agent opened a person change subscription")
	}
	wake, stopWake, err := openEventStream(ctx, client.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer stopWake()
	if first, err := wake.Next(ctx); err != nil || first.Type != awid.AgentEventConnected {
		t.Fatalf("agent wake connected %v: %v", first, err)
	}

	var applied = make(map[string]int)
	apply := func(entry awid.InboxMessage) {
		if entry.VerificationStatus == awid.Verified && applied[entry.MessageID] == 0 {
			applied[entry.MessageID]++
		}
	}
	history := func(conversation string) []awid.InboxMessage {
		t.Helper()
		return human("show", "--conversation-id", conversation).thread(t).Messages
	}
	applyHint := func(stream *participantStream, want threadRun) {
		t.Helper()
		stream.expectHint(t, want)
		entry := message(t, awid.InboxResponse{Messages: history(want.ConversationID)}, want.MessageID)
		if entry.VerificationStatus != awid.Verified {
			t.Fatalf("unverified signed history for %s", want.MessageID)
		}
		apply(entry)
		if applied[want.MessageID] != 1 {
			t.Fatalf("applied count for %s: %d", want.MessageID, applied[want.MessageID])
		}
		t.Logf("applied verified %s from selected-team history", want.MessageID)
	}
	// Commit between ready and the first history reconciliation.
	newThread := human("send", "--to", seatKey, "--subject", "Participant private key thread", "--body", "new").thread(t)
	for _, entry := range history(newThread.ConversationID) {
		apply(entry)
	}
	applyHint(changes, newThread)
	assertAgentWake(t, ctx, wake, newThread.MessageID)
	apps := applied[newThread.MessageID]
	if apps != 1 {
		t.Fatalf("subscribe/reconcile double-applied first row: %d", apps)
	}
	agent("inbox").inbox(t)

	continued := human("send", "--conversation-id", newThread.ConversationID, "--body", "continued").thread(t)
	applyHint(changes, continued)
	assertAgentWake(t, ctx, wake, continued.MessageID)
	agent("inbox").inbox(t)
	seeding := human("send", "--to", seatKey, "--subject", "Participant private question", "--body", "Start here").thread(t)
	applyHint(changes, seeding)
	assertAgentWake(t, ctx, wake, seeding.MessageID)
	agent("inbox").inbox(t)
	asked := agent("ask", "--conversation-id", seeding.ConversationID, "--body", "Blue?", "--choice", "Blue").thread(t)
	if got := message(t, awid.InboxResponse{Messages: history(asked.ConversationID)}, asked.MessageID); got.VerificationStatus != awid.Verified {
		t.Fatalf("the unattributed recipient's authorized history lost the question: %+v", got)
	}
	// The ID-addressed question stores no recipient actor on this copy, but the
	// person's passive change names their one actor in the team
	// (aweb.messaging.mail_storage._person_actor): the agent's incoming row is
	// hinted, and then the person's own answer.
	applyHint(changes, asked)
	answer := human("answer", asked.MessageID, "1").thread(t)
	applyHint(changes, answer)
	assertAgentWake(t, ctx, wake, answer.MessageID)
	agent("inbox").inbox(t)
	for _, conversation := range []string{newThread.ConversationID, asked.ConversationID} {
		for _, act := range []string{"resolve", "reopen"} {
			changed := human(act, conversation).thread(t)
			applyHint(changes, changed)
			if got := agent("show", "--conversation-id", conversation).thread(t); got.Thread.Resolved != (act == "resolve") {
				t.Fatalf("%s did not fold: %+v", act, got.Thread)
			}
		}
	}
	barrier := human("send", "--conversation-id", asked.ConversationID, "--body", "Reopened.").thread(t)
	applyHint(changes, barrier)
	assertAgentWake(t, ctx, wake, barrier.MessageID)
	if got := agent("inbox").inbox(t); len(got.Messages) != 1 || got.Messages[0].MessageID != barrier.MessageID {
		t.Fatalf("administrative change affected unread or genuine mail was lost: %v", got.Messages)
	}
	t.Log("ordinary and answered-question state changes stayed passive on the agent's open stream and unread inbox")

	// Bob is on the same team, has an enabled passive stream, and participates
	// only in this next positive-control conversation.
	if got := bob("inbox").inbox(t); len(got.Messages) != 0 {
		t.Fatalf("private writes affected outsider unread: %v", got.Messages)
	}
	visible := bob("send", "--to", "founder", "--subject", "Participant outsider's own mail", "--body", "Bob's control").thread(t)
	outsider.expectHint(t, visible)
	if got := bob("show", "--conversation-id", asked.ConversationID); got.exit == 0 {
		t.Fatalf("same-team outsider can read private history: %s", got.stdout)
	}
	if got := bob("inbox").inbox(t); len(got.Messages) != 0 {
		t.Fatalf("outsider count or messages changed: %v", got.Messages)
	}
	t.Log("same-team nonparticipant saw only its outgoing control, unchanged zero unread and no private history")

	_ = changes.Close()
	// Select the exact local actor through the existing SDK on this control.
	// Alias and ID routes store no recipient actor; the person's passive change
	// now names their actor all the same (the question above). This control
	// sends by the actor's ID, which the row stores.
	sender, err := personMessaging(ctx, alice, team, "attributed participant receipt")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	// psql reads the stack's own disposable database, never a shared server:
	// the stack names it aw_command_<hex> and PGHOST must be loopback, spelled
	// as the developer or CI spells it (client.yml sets localhost).
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(stack.Database, "aw_command_") {
		t.Fatalf("exact actor read requires the disposable loopback database, PGHOST=%q", host)
	}
	actorRead := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", stack.Database,
		"-v", "ON_ERROR_STOP=1", "-v", "team="+team, "-v", "person="+w.person.Person.StableID)
	actorRead.Stdin = strings.NewReader(`SELECT agent_id FROM aweb.agents
		WHERE team_id = :'team' AND did_aw = :'person' AND deleted_at IS NULL;`)
	actor, err := actorRead.Output()
	if err != nil || strings.TrimSpace(string(actor)) == "" {
		t.Fatalf("read Bob's connected actor ID: %q %v", actor, err)
	}
	stored, err := sender.Client.Client.SendMessage(ctx, &awid.SendMessageRequest{
		ToAgentID: strings.TrimSpace(string(actor)), Subject: "Attributed recipient", Body: "For Bob.",
	})
	if err != nil {
		t.Fatal(err)
	}
	addressed := threadRun{MessageID: stored.MessageID, ConversationID: stored.ConversationID}
	outsider.expectHint(t, addressed)
	changes = open(alice, time.Minute)

	questionToWithdraw := agent("ask", "--conversation-id", newThread.ConversationID, "--body", "Keep this?", "--choice", "Yes").thread(t)
	withdrawn := agent("withdraw", questionToWithdraw.MessageID).thread(t)
	entry := message(t, awid.InboxResponse{Messages: history(withdrawn.ConversationID)}, withdrawn.MessageID)
	if act := entry.ThreadAct(); entry.VerificationStatus != awid.Verified || act == nil || act.Act != awid.ThreadWithdraw {
		t.Fatalf("missing signed question withdrawal: %+v", entry)
	}

	// The agent's ID-addressed question and its signed withdrawal reach the
	// person's stream, in order; the person's own send comes after them.
	applyHint(changes, questionToWithdraw)
	applyHint(changes, withdrawn)
	afterWithdrawal := human("send", "--conversation-id", newThread.ConversationID, "--body", "After withdrawal.").thread(t)
	applyHint(changes, afterWithdrawal)
	assertAgentWake(t, ctx, wake, afterWithdrawal.MessageID)
	_ = changes.Close()
	_ = outsider.Close()
	renewing := open(alice, 3500*time.Millisecond)
	reset, err := renewing.Next()
	var position awid.MailChange
	if err != nil || reset.Event != "reset" || json.Unmarshal([]byte(reset.Data), &position) != nil || position.Cursor == "" {
		t.Fatalf("snapshot checkpoint: %+v, %v", reset, err)
	}
	if event, err := nextParticipantChange(t, renewing.SSEStream); event != nil || err != io.EOF {
		t.Fatalf("planned expiration: %+v %v, wanted clean EOF", event, err)
	}
	_ = renewing.Close()
	offline := human("send", "--conversation-id", newThread.ConversationID, "--body", "While the second client is offline.").thread(t)
	observer, err := personMessaging(ctx, alice, team, "verified mail recovery")
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	reconciled := make(chan struct{}, 1)
	onlineDelivered := make(chan struct{}, 1)
	watchDone := make(chan error, 1)
	var onlineID string
	appliedDuringWatch := map[string]int{}
	go func() {
		watchDone <- observer.Client.Client.WatchMailChanges(
			watchCtx, "",
			func(_ context.Context, entry awid.InboxMessage) error {
				if appliedDuringWatch[entry.MessageID] == 0 {
					appliedDuringWatch[entry.MessageID]++
					if entry.Body == "Watch continued." {
						onlineID = entry.MessageID
						onlineDelivered <- struct{}{}
					}
				}
				return nil
			},
			func(_ string, incomplete bool) error {
				if !incomplete {
					select {
					case reconciled <- struct{}{}:
					default:
					}
				}
				return nil
			},
			nil,
		)
	}()
	select {
	case <-reconciled:
	case err := <-watchDone:
		t.Fatalf("standing mail watch ended during recovery: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("mail watch did not finish its initial authorized history pass")
	}
	online := human("send", "--conversation-id", newThread.ConversationID, "--body", "Watch continued.").thread(t)
	select {
	case <-onlineDelivered:
	case err := <-watchDone:
		t.Fatalf("standing mail watch ended before live delivery: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("verified live mail did not arrive on the second client")
	}
	stopWatch()
	<-watchDone
	if onlineID != online.MessageID || appliedDuringWatch[offline.MessageID] != 1 || appliedDuringWatch[online.MessageID] != 1 {
		t.Fatalf("second client applied offline=%d online=%d, live ID %s", appliedDuringWatch[offline.MessageID], appliedDuringWatch[online.MessageID], onlineID)
	}
	t.Log("a fresh watched connection applied the offline row through authorized history and the online row through an exact signed read")

	beforeReplay := len(requests.since(t, 0))
	replaying, err := observer.Client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute), position.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer replaying.Close()
	if first, err := nextParticipantChange(t, replaying); err != nil || first.Event != "ready" {
		t.Fatalf("replay ready: %+v, %v", first, err)
	}
	expectParticipantHint(t, replaying, offline)
	expectParticipantHint(t, replaying, online)
	statusReads := 0
	for _, request := range requests.since(t, beforeReplay) {
		if request == "GET /v1/namespaces/{}/teams/{}/certificates/{}/status" {
			statusReads++
		}
	}
	// The stream decides membership as a signed request does and makes no
	// registry read of its own for readiness or a hint (Juan, 23 Dec 2026).
	if statusReads != 0 {
		t.Fatalf("replay made %d team certificate status reads, want none", statusReads)
	}
}

// An agent writes to its person by stable ID: `aweb mail send --to-did`, and
// every agent's `mail resolve` and `mail reopen`, which address the person's
// ID. That route stores no recipient actor, and the person's passive change
// still names their one actor in the team, so each one is a hint on the
// person's change stream, once and in order (aweb.messaging.mail_storage).
func TestAgentMailByIDReachesThePersonsChangeStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, run := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	human := func(args ...string) commandRun {
		return run(append(append([]string{"mail"}, args...), asFounder...)...)
	}
	stack := w.stack
	stack.RegistryURL = w.pin
	record, err := awconfig.LoadHumanRecord(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	person := personWorld{Stack: stack, Domain: founder.Domain, Resolver: resolver, Person: record}
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	seat := person.seatUnderMachine(t, ctx, machine, machineID)
	agentCert, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: "admin", Namespace: w.domain, DID: didKeyOfHome(t, seat), Name: "helper", Local: true, Registry: w.pin,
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

	alice := noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{})
	open := func(after string) *participantStream {
		t.Helper()
		m, err := personMessaging(ctx, alice, team, "agent mail by ID")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		stream, err := m.Client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute), after)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		if event, err := nextParticipantChange(t, stream); err != nil || event.Event != "ready" || event.Data != "{}" {
			t.Fatalf("ready: %+v, %v", event, err)
		}
		return &participantStream{stream}
	}
	changes := open("")

	byID := agent("send", "--to-did", founder.ID, "--subject", "Agent mail by ID", "--body", "For the person.").thread(t)
	changes.expectHint(t, byID)
	for _, act := range []string{"resolve", "reopen"} {
		changed := agent(act, byID.ConversationID).thread(t)
		changes.expectHint(t, changed)
		entry := message(t, awid.InboxResponse{Messages: human("show", "--conversation-id", byID.ConversationID).thread(t).Messages}, changed.MessageID)
		if got := entry.ThreadAct(); entry.VerificationStatus != awid.Verified || got == nil || string(got.Act) != act {
			t.Fatalf("the agent's %s is not a verified signed thread act: %+v", act, entry)
		}
	}
	// The person's own mail is the next hint: no row above was hinted twice.
	own := human("send", "--conversation-id", byID.ConversationID, "--body", "Seen.").thread(t)
	changes.expectHint(t, own)
	t.Log("the agent's mail by ID, its resolve and its reopen each gave the person's stream one hint")
}

// An agent writes to its person by stable ID: `aweb mail send --to-did`, and
// every agent's `mail resolve` and `mail reopen`, which address the person's
// ID. That route stores no recipient actor, and the person's passive change
// still names their one actor in the team, so each one is a hint on the
// person's change stream, once and in order (aweb.messaging.mail_storage).
func TestAgentMailByIDReachesThePersonsChangeStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, run := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	human := func(args ...string) commandRun {
		return run(append(append([]string{"mail"}, args...), asFounder...)...)
	}
	stack := w.stack
	stack.RegistryURL = w.pin
	record, err := awconfig.LoadHumanRecord(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	person := personWorld{Stack: stack, Domain: founder.Domain, Resolver: resolver, Person: record}
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	seat := person.seatUnderMachine(t, ctx, machine, machineID)
	agentCert, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: "admin", Namespace: w.domain, DID: didKeyOfHome(t, seat), Name: "helper", Local: true, Registry: w.pin,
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

	alice := noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{})
	var open func(after string) *participantStream
	open = func(after string) *participantStream {
		t.Helper()
		m, err := personMessaging(ctx, alice, team, "agent mail by ID")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		stream, err := m.Client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute), after)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		if event, err := nextParticipantChange(t, stream); err != nil || event.Event != "ready" || event.Data != "{}" {
			t.Fatalf("ready: %+v, %v", event, err)
		}
		return &participantStream{SSEStream: stream, cursor: after, reopen: open}
	}
	changes := open("")

	byID := agent("send", "--to-did", founder.ID, "--subject", "Agent mail by ID", "--body", "For the person.").thread(t)
	changes.expectHint(t, byID)
	for _, act := range []string{"resolve", "reopen"} {
		changed := agent(act, byID.ConversationID).thread(t)
		changes.expectHint(t, changed)
		entry := message(t, awid.InboxResponse{Messages: human("show", "--conversation-id", byID.ConversationID).thread(t).Messages}, changed.MessageID)
		if got := entry.ThreadAct(); entry.VerificationStatus != awid.Verified || got == nil || string(got.Act) != act {
			t.Fatalf("the agent's %s is not a verified signed thread act: %+v", act, entry)
		}
	}
	// The person's own mail is the next hint: no row above was hinted twice.
	own := human("send", "--conversation-id", byID.ConversationID, "--body", "Seen.").thread(t)
	changes.expectHint(t, own)
	t.Log("the agent's mail by ID, its resolve and its reopen each gave the person's stream one hint")
}

func nextParticipantChange(t *testing.T, stream *awid.SSEStream) (*awid.SSEEvent, error) {
	t.Helper()
	timer := time.AfterFunc(8*time.Second, func() { _ = stream.Close() })
	defer timer.Stop()
	for {
		event, err := stream.Next()
		if err != nil || (event.Event != "reset" && event.Event != "cursor") {
			return event, err
		}
	}
}

func expectParticipantHint(t *testing.T, stream *awid.SSEStream, expected threadRun) {
	t.Helper()
	event, err := nextParticipantChange(t, stream)
	if err != nil || event.Event != "mail_change" {
		t.Fatalf("mail_change for %s: %+v %v", expected.MessageID, event, err)
	}
	checkParticipantHint(t, event, expected)
}

// A person's passive change stream read for its hints: positions between
// them (reset, cursor) are passed over.
type participantStream struct{ *awid.SSEStream }

func (s *participantStream) expectHint(t *testing.T, expected threadRun) {
	t.Helper()
	timer := time.AfterFunc(8*time.Second, func() { _ = s.Close() })
	defer timer.Stop()
	event, err := s.Next()
	for err == nil && (event.Event == "reset" || event.Event == "cursor") {
		event, err = s.Next()
	}
	if err != nil || event.Event != "mail_change" {
		t.Fatalf("mail_change for %s: %+v %v", expected.MessageID, event, err)
	}
	checkParticipantHint(t, event, expected)
}

func checkParticipantHint(t *testing.T, event *awid.SSEEvent, expected threadRun) string {
	t.Helper()
	var hint awid.MailChange
	dec := json.NewDecoder(strings.NewReader(event.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hint); err != nil || hint.MessageID != expected.MessageID || hint.ConversationID != expected.ConversationID || hint.Seq < 1 || hint.Cursor == "" {
		t.Fatalf("hint %+v %v, want exact IDs for %s", hint, err, expected.MessageID)
	}
	return hint.Cursor
}

func assertAgentWake(t *testing.T, ctx context.Context, stream *awid.AgentEventStream, id string) {
	t.Helper()
	timer := time.AfterFunc(8*time.Second, func() { _ = stream.Close() })
	defer timer.Stop()
	event, err := stream.Next(ctx)
	if err != nil || event.Type != awid.AgentEventActionableMail || event.MessageID != id {
		t.Fatalf("agent wake %+v %v, want only %s", event, err, id)
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
