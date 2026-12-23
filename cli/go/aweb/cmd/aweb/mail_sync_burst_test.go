package main

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/registrysel"
)

// burstNoticeLimit bounds how long after the service took the last mail of a
// burst its notice may reach the person's sync. One mail alone arrives in
// about half a second; the service may wait up to one second for a fresh
// reading of the person's membership (TEAM_PACE_SECONDS in
// server/src/aweb/messaging/mail_changes.py), and that reading is good for
// every notice of the next two seconds.
const burstNoticeLimit = 2 * time.Second

// The notices of a person's busy thread do not queue one a second (snape's
// relay a3f9be0a): each of six mails sent one after the other, the last
// standing for a resolve, which is a mail like the others to the stream,
// reaches the person's sync within burstNoticeLimit of the service taking it.
func TestMailSyncDeliversTheLastMailOfABurstWithoutQueueingBehindTheOthers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, _ := w.mailing(t, ctx)

	// The founder's teammate, as TestMailSyncWatchesAndSendsWithTheRetainedPerson
	// admits one.
	resolver := w.stack.TXTResolver()
	recipient := w.person.Person
	registry, err := registrysel.Client(resolver, recipient.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, recipient.RegistryURL, recipient.Domain, "recipient", recipient.StableID, recipient.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	admitted, err := addTeamMember(ctx, teamAddMemberRequest{
		Namespace: w.domain, Team: "admin", Name: "recipient", Address: recipient.Domain + "/recipient", DID: recipient.DIDKey,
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
	type timed struct {
		mailSyncLine
		at time.Time
	}
	lines := make(chan timed, 64)
	go func() {
		defer close(lines)
		dec := json.NewDecoder(out)
		for {
			var line mailSyncLine
			if dec.Decode(&line) != nil {
				return
			}
			select {
			case lines <- timed{line, time.Now()}:
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = write.Close()
		_ = out.Close()
	})
	// taken is when the service's receipt of a send was printed, and shown
	// when its mail was.
	taken, shown := map[string]time.Time{}, map[string]time.Time{}
	sent, thread := map[string]string{}, ""
	read := func() {
		t.Helper()
		select {
		case line, ok := <-lines:
			switch {
			case !ok:
				t.Fatalf("mail sync ended before the burst was printed: %v", <-done)
			case line.Type == "error":
				t.Fatalf("mail sync reported %+v", line.mailSyncLine)
			case line.Type == "sent":
				taken[line.MessageID], sent[line.ID], thread = line.at, line.MessageID, line.ConversationID
			case line.Mail != nil:
				shown[line.Mail.MessageID] = line.at
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	printed := func(id string) bool { return sent[id] != "" && !shown[sent[id]].IsZero() }
	enc := json.NewEncoder(write)
	if err := enc.Encode(mailSyncOp{Op: "send", ID: "open", To: recipient.StableID, Subject: "A busy thread", Body: "Opens it"}); err != nil {
		t.Fatal(err)
	}
	for !printed("open") {
		read()
	}
	const burst = 6
	for i := range burst {
		if err := enc.Encode(mailSyncOp{Op: "send", ID: strconv.Itoa(i), ConversationID: thread, Body: "Line " + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	last := strconv.Itoa(burst - 1)
	for !printed(last) {
		read()
	}
	for i := range burst {
		id := sent[strconv.Itoa(i)]
		t.Logf("mail %d was printed %s after the service took it", i, shown[id].Sub(taken[id]).Round(time.Millisecond))
	}
	if late := shown[sent[last]].Sub(taken[sent[last]]); late > burstNoticeLimit {
		t.Fatalf("the last mail of the burst was printed %s after the service took it, want within %s", late.Round(time.Millisecond), burstNoticeLimit)
	}
}
