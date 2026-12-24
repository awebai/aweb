package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person's mail sync asks the registry for one member standing statement:
// its catch-up, its streams and its first send, which begin together, share
// it, and a burst of sends that follows asks the registry nothing. A
// statement serves for its lifetime (docs/team-auth-envelope-v2.md, "Ordinary
// member standing"), as an agent's commands reuse the one in their home. When
// the service refuses it, the sync fetches one new statement and sends on that.
func TestMailSyncSendsABurstOnOneStandingStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requests := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	var backend string
	proxy := &syncProxy{}
	origin := proxy.serve(t, &backend)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+requests.receipts,
		"AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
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

	before := len(requests.since(t, 0))
	sync := startMailSync(t, "--team", team, "--human", founder.ID, "--human-domain", founder.Domain)
	// sent waits for the receipt of the send with that id: its conversation.
	sent := func(id string) string {
		t.Helper()
		lines := sync.until("the line of "+id, func(line map[string]any) bool {
			if line["type"] == "error" {
				t.Fatalf("mail sync reported %v", line)
			}
			return line["type"] == "sent" && line["id"] == id
		})
		conversation, _ := lines[len(lines)-1]["conversation_id"].(string)
		return conversation
	}
	send := func(op syncOp) {
		t.Helper()
		line, err := json.Marshal(op)
		if err != nil {
			t.Fatal(err)
		}
		sync.write(string(line))
	}
	send(syncOp{Op: "send", ID: "open", To: recipient.StableID, Subject: "A busy thread", Body: "Opens it"})
	thread := sent("open")
	const burst = 20
	for i := range burst {
		send(syncOp{Op: "send", ID: strconv.Itoa(i), ConversationID: thread, Body: "Line " + strconv.Itoa(i)})
	}
	sent(strconv.Itoa(burst - 1))
	// A statement fetch is the certificate read with its statement and the
	// registry's signing key (teamStandingSource.Statements): 2 requests. The
	// service's own reads of the registry are not the client's and are not
	// counted.
	fetches := func(want int, what string) {
		t.Helper()
		fetched := 0
		for _, request := range requests.since(t, before) {
			switch request {
			case "GET /v1/registry/signing-key", "GET /v1/namespaces/{}/teams/{}/certificates/{}":
				fetched++
			}
		}
		if fetched != 2*want {
			t.Fatalf("%s: %d requests of a statement fetch, want the 2 of each of %d: %v", what, fetched, want, requests.since(t, before))
		}
	}
	fetches(1, "a mail sync with "+strconv.Itoa(1+burst)+" sends")
	// Each send opens a client, which starts with the statement kept on disk.
	// While another command holds the person's lock, that stays the first one.
	dir, err := awconfig.HumanRecordDir(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := awconfig.TryLockExclusive(awconfig.IdentityInvitationsDir(dir) + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	for _, refused := range []string{"first", "second"} {
		// A statement names its end in whole seconds: one fetched in the same
		// second is the same statement.
		time.Sleep(1100 * time.Millisecond)
		proxy.refuseStanding()
		for i := range 3 {
			id := "after the " + refused + " refusal, " + strconv.Itoa(i)
			send(syncOp{Op: "send", ID: id, ConversationID: thread, Body: id})
			sent(id)
		}
	}
	fetches(3, "and 6 sends after two refused statements")
}

// A statement that the service refused is shared no more, also when the client
// that it was refused to has a copy of it from disk. A new one that another
// client fetched since stays.
func TestARefusedStandingStatementIsNotSharedAgain(t *testing.T) {
	refused, renewed := &awid.CachedMemberStanding{Statement: "refused"}, &awid.CachedMemberStanding{Statement: "renewed"}
	shared := &sharedStanding{cached: refused}
	fromDisk := &awid.CachedMemberStanding{Statement: "refused"}
	first, second := &teamStandingSource{shared: shared, cached: fromDisk}, &teamStandingSource{shared: shared, cached: refused}
	first.Renew()
	if shared.cached != nil || first.cached != nil {
		t.Fatalf("after its refusal the statement is still shared: %+v, %+v", shared.cached, first.cached)
	}
	shared.cached = renewed
	second.Renew()
	if shared.cached != renewed || second.cached != nil {
		t.Fatalf("a second refusal of the old statement left %+v shared, want the new one", shared.cached)
	}
}
