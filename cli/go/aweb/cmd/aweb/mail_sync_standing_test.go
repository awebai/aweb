package main

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person's mail sync sends a burst on the member standing statement its
// first send verified: the sends that follow ask the registry nothing. A
// statement serves for its lifetime (docs/team-auth-envelope-v2.md, "Ordinary
// member standing"), as an agent's commands reuse the one in their home;
// before, each send of the process fetched its own, three registry requests
// a mail.
func TestMailSyncSendsABurstOnOneStandingStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requests := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+requests.receipts)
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
	lines := make(chan mailSyncLine, 64)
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
	// sent waits for the receipt of the send with that id: its conversation.
	sent := func(id string) string {
		t.Helper()
		for {
			select {
			case line, ok := <-lines:
				switch {
				case !ok:
					t.Fatalf("mail sync ended before send %s was taken: %v", id, <-done)
				case line.Type == "error":
					t.Fatalf("mail sync reported %+v", line)
				case line.Type == "sent" && line.ID == id:
					return line.ConversationID
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	enc := json.NewEncoder(write)
	if err := enc.Encode(mailSyncOp{Op: "send", ID: "open", To: recipient.StableID, Subject: "A busy thread", Body: "Opens it"}); err != nil {
		t.Fatal(err)
	}
	thread := sent("open")
	afterFirst := len(requests.since(t, 0))
	const burst = 20
	for i := range burst {
		if err := enc.Encode(mailSyncOp{Op: "send", ID: strconv.Itoa(i), ConversationID: thread, Body: "Line " + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	sent(strconv.Itoa(burst - 1))
	// A statement fetch is the certificate read with its statement and the
	// registry's signing key (teamStandingSource.Statements). The service's
	// own reads of the registry are not the client's and are not counted.
	fetched := 0
	for _, request := range requests.since(t, afterFirst) {
		switch request {
		case "GET /v1/registry/signing-key", "GET /v1/namespaces/{}/teams/{}/certificates/{}":
			fetched++
		}
	}
	if fetched != 0 {
		t.Fatalf("%d sends after the first made %d requests of a statement fetch, want none: %v", burst, fetched, requests.since(t, afterFirst))
	}
}
