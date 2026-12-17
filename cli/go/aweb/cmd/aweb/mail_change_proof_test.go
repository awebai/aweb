package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

type mailChangeProofHint struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

func TestDisposablePersonMailChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	w := newFoundedWorld(t, ctx, "AWEB_DISPOSABLE_MAIL_CHANGES=1")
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
	open := func(p *personSelection) *awid.SSEStream {
		t.Helper()
		m, err := personMessaging(ctx, p, team, "disposable mail changes")
		if err != nil {
			t.Fatal(err)
		}
		stream, err := m.Client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute))
		m.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		event, err := proofNext(t, stream)
		if err != nil || event.Event != "ready" || event.Data != "{}" {
			t.Fatalf("ready: %+v, %v", event, err)
		}
		return stream
	}
	changes := open(alice)
	outsider := open(personTerminal(w.person))
	client, _, err := newTeamClient(ctx, seat, team)
	if err != nil {
		t.Fatal(err)
	}
	if stream, err := client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute)); err == nil {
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
	applyHint := func(stream *awid.SSEStream, want threadRun) {
		t.Helper()
		proofHint(t, stream, want)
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
	newThread := human("send", "--to", seatKey, "--subject", "Proof private key thread", "--body", "new").thread(t)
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
	seeding := human("send", "--to", seatKey, "--subject", "Proof private question", "--body", "Start here").thread(t)
	applyHint(changes, seeding)
	assertAgentWake(t, ctx, wake, seeding.MessageID)
	agent("inbox").inbox(t)
	asked := agent("ask", "--conversation-id", seeding.ConversationID, "--body", "Blue?", "--choice", "Blue").thread(t)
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
	visible := bob("send", "--to", "founder", "--subject", "Proof outsider's own mail", "--body", "Bob's control").thread(t)
	proofHint(t, outsider, visible)
	if got := bob("show", "--conversation-id", asked.ConversationID); got.exit == 0 {
		t.Fatalf("same-team outsider can read private history: %s", got.stdout)
	}
	if got := bob("inbox").inbox(t); len(got.Messages) != 0 {
		t.Fatalf("outsider count or messages changed: %v", got.Messages)
	}
	t.Log("same-team nonparticipant saw only its outgoing control, unchanged zero unread and no private history")

	_ = changes.Close()
	offline := human("send", "--conversation-id", newThread.ConversationID, "--body", "while offline").thread(t)
	changes = open(alice)
	online := human("send", "--conversation-id", newThread.ConversationID, "--body", "while restarting").thread(t)
	var repeated int
	for _, entry := range history(newThread.ConversationID) {
		if applied[entry.MessageID] != 0 {
			repeated++
		}
		apply(entry)
	}
	applyHint(changes, online)
	if applied[offline.MessageID] != 1 || applied[online.MessageID] != 1 || repeated < 2 {
		t.Fatalf("restart applied %d offline, %d online, %d repeated IDs", applied[offline.MessageID], applied[online.MessageID], repeated)
	}
	t.Logf("restart reconciled one offline and one subscribed write with %d repeated history IDs", repeated)

	questionToWithdraw := agent("ask", "--conversation-id", newThread.ConversationID, "--body", "Keep this?", "--choice", "Yes").thread(t)
	applyHint(changes, questionToWithdraw)
	withdrawn := agent("withdraw", questionToWithdraw.MessageID).thread(t)
	applyHint(changes, withdrawn)
	entry := message(t, awid.InboxResponse{Messages: history(withdrawn.ConversationID)}, withdrawn.MessageID)
	if act := entry.ThreadAct(); act == nil || act.Act != awid.ThreadWithdraw {
		t.Fatalf("missing signed question withdrawal: %+v", entry)
	}

	proofSQL(t, ctx, stack.Database, `
		CREATE FUNCTION aweb.proof_mail_before() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.body = 'proof chronological first' THEN
				PERFORM pg_advisory_xact_lock(272701);
			ELSIF NEW.subject = 'Proof older outside overlap' THEN
				NEW.created_at := NEW.created_at - interval '3 minutes';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER proof_mail_before BEFORE INSERT ON aweb.messages
			FOR EACH ROW EXECUTE FUNCTION aweb.proof_mail_before();

		CREATE FUNCTION aweb.proof_mail_rollback() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'disposable rollback after storing proof mail';
		END $$;
		CREATE CONSTRAINT TRIGGER proof_mail_rollback AFTER INSERT ON aweb.messages
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
			WHEN (NEW.subject = 'Proof forced rollback') EXECUTE FUNCTION aweb.proof_mail_rollback();
	`)
	hold := proofHoldInsert(t, ctx, stack.Database)
	delayed := make(chan commandRun, 1)
	go func() {
		delayed <- agent("send", "--conversation-id", newThread.ConversationID, "--body", "proof chronological first")
	}()
	for proofSQL(t, ctx, stack.Database, `
		SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE locktype = 'advisory' AND objid = 272701 AND NOT granted);
	`) != "t" {
		select {
		case got := <-delayed:
			t.Fatalf("expected the first insert to wait: exit %d %s %s", got.exit, got.stdout, got.stderr)
		case <-ctx.Done():
			t.Fatal("first insert did not reach the controlled wait")
		case <-time.After(50 * time.Millisecond):
		}
	}
	fast := human("send", "--to", seatKey, "--subject", "Proof later timestamp", "--body", "later").thread(t)
	applyHint(changes, fast)
	hold()
	slow := (<-delayed).thread(t)
	applyHint(changes, slow)
	readAt := func(row threadRun) time.Time {
		t.Helper()
		observed := message(t, awid.InboxResponse{Messages: history(row.ConversationID)}, row.MessageID)
		at, err := time.Parse(time.RFC3339Nano, observed.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	if !readAt(slow).Before(readAt(fast)) {
		t.Fatal("fixture did not commit the older stored timestamp last")
	}
	t.Log("applied the actual late commit from a live hint despite its timestamp preceding the watermark")

	failed := human("send", "--to", seatKey, "--subject", "Proof forced rollback", "--body", "rolled back")
	if failed.exit == 0 || proofSQL(t, ctx, stack.Database, `SELECT count(*) FROM aweb.messages WHERE subject = 'Proof forced rollback';`) != "0" {
		t.Fatalf("rollback control committed: exit %d %s", failed.exit, failed.stdout)
	}
	afterRollback := human("send", "--to", seatKey, "--subject", "Proof rollback barrier", "--body", "genuine").thread(t)
	applyHint(changes, afterRollback)
	t.Log("the deferred commit failure rolled back both the row and its hint")

	// Lose the server-side observer while the HTTP client still holds its
	// connection. The stream must end so the following ready can reconcile.
	channel := proofChannel(team, founder.ID)
	terminated := proofSQL(t, ctx, stack.Database, `
		SELECT pg_terminate_backend(pid)
		FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid()
		  AND query IN ('LISTEN ' || :'channel', 'LISTEN "' || :'channel' || '"');
	`, "channel="+channel)
	if terminated != "t" {
		t.Fatalf("expected to terminate one disposable listener, got %q", terminated)
	}
	if event, err := proofNext(t, changes); event != nil || err != io.EOF {
		t.Fatalf("a lost listener must cleanly end the stream: %v %v", event, err)
	}
	afterLoss := human("send", "--conversation-id", newThread.ConversationID, "--body", "during lost observation").thread(t)
	tooOld := human("send", "--to", seatKey, "--subject", "Proof older outside overlap", "--body", "late backdate").thread(t)
	changes = open(alice)
	watermark := readAt(afterRollback)
	if !readAt(tooOld).Before(watermark.Add(-2 * time.Minute)) {
		t.Fatal("the late commit did not fall outside the two-minute overlap")
	}
	// Read the existing participant-scoped index and signed history in pages.
	// The bounded scan uses the same two-minute time floor as the comparison.
	proofReconcile(t, ctx, alice, team, watermark.Add(-2*time.Minute), apply)
	if applied[afterLoss.MessageID] != 1 || applied[tooOld.MessageID] != 0 {
		t.Fatalf("bounded recovery did not exhibit the expected gap: %v", applied)
	}
	proofReconcile(t, ctx, alice, team, time.Time{}, apply)
	if applied[afterLoss.MessageID] != 1 || applied[tooOld.MessageID] != 1 {
		t.Fatalf("full scoped reconciliation lost or duplicated a verified ID: %v", applied)
	}
	t.Log("observer loss cleanly closed HTTP; bounded reopen missed the older late commit; explicit full scoped read recovered it once")

	// Deliberately signal a thread belonging to someone else on the selected
	// subscriber's channel. The server must still check the exact row.
	proofNotify(t, ctx, stack.Database, proofChannel(team, w.person.Person.StableID), asked.MessageID)
	repeatedControl := bob("send", "--conversation-id", visible.ConversationID, "--body", "outsider barrier").thread(t)
	proofHint(t, outsider, repeatedControl)
	proofNotify(t, ctx, stack.Database, channel, online.MessageID)
	applyHint(changes, online)
	t.Log("a spoofed internal hint could not disclose the private row; repeat of an authorized ID had one local effect")

	// Burst validly formatted IDs into the private observer's finite queue.
	// None names a stored row. Saturation must end the passive stream.
	proofSQL(t, ctx, stack.Database, `
		SELECT pg_notify(:'channel', gen_random_uuid()::text) FROM generate_series(1, 512);
	`, "channel="+channel)
	if event, err := proofNext(t, changes); event != nil || err != io.EOF {
		t.Fatalf("a saturated listener must cleanly end the stream: %v %v", event, err)
	}
	changes = open(alice)
	proofReconcile(t, ctx, alice, team, time.Time{}, apply)
	last := human("send", "--conversation-id", newThread.ConversationID, "--body", "after saturation").thread(t)
	applyHint(changes, last)
	t.Log("128-entry listener closed on saturation; resubscribe, scoped read and live delivery recovered")

	removed, err := removeTeamMember(ctx, teamRemoveMemberRequest{
		Team: "admin", Namespace: w.domain, CertificateID: bobInvite.CertificateID,
	}, founderTeamController(w.home, resolver))
	if err != nil || removed.Status != "revoked" {
		t.Fatalf("withdraw Bob's exact membership: %+v %v", removed, err)
	}
	for {
		if got := bob("show", "--conversation-id", visible.ConversationID); got.exit != 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("withdrawn participant can still read via the selected team")
		case <-time.After(100 * time.Millisecond):
		}
	}
	proofNotify(t, ctx, stack.Database, proofChannel(team, w.person.Person.StableID), repeatedControl.MessageID)
	event, err := proofNext(t, outsider)
	if event != nil && event.Event != "team_membership_not_current" || err != nil && err != io.EOF {
		t.Fatalf("withdrawn stream returned %+v, %v, want terminal or EOF", event, err)
	}
	t.Log("withdrawal refused signed history and suppressed an injected repeat on the already-open subscription")
}

func proofNext(t *testing.T, stream *awid.SSEStream) (*awid.SSEEvent, error) {
	t.Helper()
	timer := time.AfterFunc(8*time.Second, func() { _ = stream.Close() })
	defer timer.Stop()
	return stream.Next()
}

func proofHint(t *testing.T, stream *awid.SSEStream, expected threadRun) {
	t.Helper()
	event, err := proofNext(t, stream)
	if err != nil || event.Event != "mail_change" {
		t.Fatalf("mail_change for %s: %+v %v", expected.MessageID, event, err)
	}
	var hint mailChangeProofHint
	dec := json.NewDecoder(strings.NewReader(event.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hint); err != nil || hint.MessageID != expected.MessageID || hint.ConversationID != expected.ConversationID {
		t.Fatalf("hint %+v %v, want exact IDs for %s", hint, err, expected.MessageID)
	}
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

func proofSQL(t *testing.T, ctx context.Context, db, sql string, vars ...string) string {
	t.Helper()
	if !strings.HasPrefix(db, "aw_command_") || os.Getenv("PGHOST") != "127.0.0.1" {
		t.Fatal("proof SQL requires the disposable stack database on loopback")
	}
	args := []string{"-X", "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt"}
	for _, variable := range vars {
		args = append(args, "-v", variable)
	}
	cmd := exec.CommandContext(ctx, "psql", args...)
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("private PostgreSQL fixture: %v %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func proofChannel(team, person string) string {
	sum := sha256.Sum256([]byte(team + "\x00" + person))
	return fmt.Sprintf("aweb_mail_%x", sum[:24])
}

func proofNotify(t *testing.T, ctx context.Context, db, channel, messageID string) {
	t.Helper()
	proofSQL(t, ctx, db, `SELECT pg_notify(:'channel', :'message');`, "channel="+channel, "message="+messageID)
}

func proofHoldInsert(t *testing.T, ctx context.Context, db string) func() {
	t.Helper()
	if !strings.HasPrefix(db, "aw_command_") || os.Getenv("PGHOST") != "127.0.0.1" {
		t.Fatal("proof lock requires the disposable stack database on loopback")
	}
	cmd := exec.CommandContext(ctx, "psql", "-X", "-d", db, "-v", "ON_ERROR_STOP=1", "-qAt")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	release := func() {
		if input != nil {
			_ = input.Close()
			input = nil
			if err := cmd.Wait(); err != nil {
				t.Errorf("releasing the fixture's advisory lock: %v", err)
			}
		}
	}
	t.Cleanup(release)
	if _, err := fmt.Fprintln(input, "SELECT pg_advisory_lock(272701);"); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(input, `\echo ready`); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(output)
	for lines.Scan() {
		if lines.Text() == "ready" {
			return release
		}
	}
	t.Fatal("held-insert fixture did not take its private advisory lock")
	return nil
}

func proofReconcile(t *testing.T, ctx context.Context, person *personSelection, team string, floor time.Time, apply func(awid.InboxMessage)) {
	t.Helper()
	m, err := personMessaging(ctx, person, team, "disposable paged reconcile")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	index := awid.ConversationListParams{Limit: 100, ConversationType: "mail"}
	for {
		page, err := m.ListConversationsWithParams(ctx, index)
		if err != nil {
			t.Fatal(err)
		}
		for _, thread := range page.Conversations {
			activity, _ := time.Parse(time.RFC3339Nano, thread.LastMessageAt)
			if !activity.IsZero() && activity.Before(floor) {
				return
			}
			if thread.ConversationID == "" {
				continue
			}
			history := awid.MailConversationParams{ConversationID: thread.ConversationID, Limit: 100, KeepUndecryptable: true}
			for {
				result, err := m.MailConversationWithParams(ctx, history)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range result.Messages {
					at, err := time.Parse(time.RFC3339Nano, entry.CreatedAt)
					if err != nil {
						t.Fatal(err)
					}
					if !at.Before(floor) {
						apply(entry)
					}
				}
				if !result.HasMore || result.NextCursor == "" {
					break
				}
				history.Cursor = result.NextCursor
			}
		}
		if page.NextCursor == "" {
			return
		}
		index.Cursor = page.NextCursor
	}
}
