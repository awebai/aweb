package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// inbound-mode is aw's (cli/go/cmd/aw/inbound_mode.go; TestAwInboundModeShow,
// TestAwInboundModeSetTeamAndContacts, TestAwInboundModeRejectsUnknownValue):
// a global identity reads and sets its own delivery policy, read back as the
// service retains it; a local identity's is not configurable and its set is
// the service's refusal; an unknown mode sends nothing.
func TestInboundModeShowsAndSetsAGlobalIdentitysOwnPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	pat, _, _ := registeredMember(t, ctx, w, "pat", "agent")
	alice, _, _ := member(t, ctx, w, "alice")
	mode := func(root string, args ...string) (awebRun, inboundModeOutput) {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", root, "--team", w.teamID, "inbound-mode", "--json"}, args...)...)
		var out inboundModeOutput
		if r.exit == 0 {
			if err := json.Unmarshal(r.stdout, &out); err != nil {
				t.Fatalf("inbound-mode stdout %q: %v", r.stdout, err)
			}
		}
		return r, out
	}
	if r, out := mode(pat.Root); r.exit != 0 || out.InboundMode != "open" || !out.Configurable || out.IdentityMode != "global" {
		t.Fatalf("pat's mode: exit %d %+v; stderr=%s", r.exit, out, r.stderr)
	}
	for _, value := range []string{"contacts-only", "team-and-contacts", "open"} {
		want := strings.ReplaceAll(value, "-", "_")
		if r, out := mode(pat.Root, value); r.exit != 0 || out.InboundMode != want {
			t.Fatalf("set %s: exit %d %+v; stdout=%s", value, r.exit, out, r.stdout)
		}
		if r, out := mode(pat.Root); r.exit != 0 || out.InboundMode != want {
			t.Fatalf("after set %s, read %+v", value, out)
		}
	}

	if r, out := mode(alice.Root); r.exit != 0 || out.Configurable {
		t.Fatalf("a local identity's mode: exit %d %+v", r.exit, out)
	}
	r, _ := mode(alice.Root, "contacts-only")
	var refused struct {
		Error struct {
			HTTPStatus int `json:"http_status"`
		} `json:"error"`
	}
	if r.exit != 2 || json.Unmarshal(r.stdout, &refused) != nil || refused.Error.HTTPStatus != 409 {
		t.Fatalf("a local identity's set: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	server, requests := countingServer(t)
	if r := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "inbound-mode", "everyone", "--json"); r.exit != 2 ||
		!strings.Contains(string(r.stdout), "must be one of") {
		t.Fatalf("an unknown mode: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// contacts is aw's (cli/go/cmd/aw/contacts.go; TestAwContactsList, Add,
// Remove, RemoveNotFound), acting for the selected identity's own contact
// set. Under contacts-only, a teammate's mail is refused until the recipient
// adds the teammate's exact address, admitted while the contact is active, and
// refused again once it is removed (identity-messaging-contract.md:90-123).
func TestContactsAdmitExactlyTheActiveContactsUnderContactsOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost", "AWEB_FEDERATION_TEST=1", "AWEB_FEDERATION_TEST_DEFAULT_REGISTRY=1", "SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	pat, _, _ := registeredMember(t, ctx, w, "pat", "agent")
	rae, _, _ := registeredMember(t, ctx, w, "rae", "agent")
	registeredMember(t, ctx, w, "sol", "agent")
	raeAddress, solAddress := w.domain+"/rae", w.domain+"/sol"
	// The namespace's addresses route to this stack's server, as a namespace
	// served by one aweb server publishes; a contact add resolves the address
	// through the server's federation authority, which requires that route.
	if _, err := w.registry.UpdateNamespaceDeliveryOriginAt(ctx, w.stack.RegistryURL, w.domain, w.namespaceKey, w.stack.ServerURL); err != nil {
		t.Fatalf("publish the namespace's delivery origin: %v", err)
	}
	run := func(root string, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", root, "--team", w.teamID}, args...)...)
	}
	contacts := func() []string {
		r := run(pat.Root, "contacts", "list", "--json")
		var list awid.ContactListResponse
		if r.exit != 0 || json.Unmarshal(r.stdout, &list) != nil {
			t.Fatalf("contacts list: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		var out []string
		for _, c := range list.Contacts {
			out = append(out, c.ContactAddress+"["+c.Label+"]")
		}
		sort.Strings(out)
		return out
	}
	send := func(body string) awebRun {
		return run(rae.Root, "mail", "send", "--to", "pat", "--subject", body, "--body-file", bodyFile(t, body), "--json")
	}
	// A refusal by pat's contacts-only policy, and nothing else.
	policyRefused := func(label string, r awebRun) {
		t.Helper()
		var refusal struct {
			Error struct {
				HTTPStatus int    `json:"http_status"`
				Reason     string `json:"reason"`
			} `json:"error"`
		}
		if r.exit != 2 || json.Unmarshal(r.stdout, &refusal) != nil ||
			refusal.Error.HTTPStatus != 403 || refusal.Error.Reason != "recipient_policy_rejected" {
			t.Fatalf("%s: exit %d; stdout=%s", label, r.exit, r.stdout)
		}
	}
	if r := run(pat.Root, "inbound-mode", "contacts-only", "--json"); r.exit != 0 {
		t.Fatalf("set contacts-only: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if got := contacts(); len(got) != 0 {
		t.Fatalf("pat starts with contacts %v", got)
	}
	policyRefused("a teammate's mail under contacts-only", send("before"))

	r := run(pat.Root, "contacts", "add", raeAddress, "--label", "rae", "--json")
	var added awid.ContactCreateResponse
	if r.exit != 0 || json.Unmarshal(r.stdout, &added) != nil || added.ContactAddress != raeAddress {
		t.Fatalf("contacts add: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if r := run(pat.Root, "contacts", "add", solAddress, "--json"); r.exit != 0 {
		t.Fatalf("contacts add sol: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if got := strings.Join(contacts(), ","); got != raeAddress+"[rae],"+solAddress+"[]" {
		t.Fatalf("contacts after add %s", got)
	}
	if r := send("while a contact"); r.exit != 0 {
		t.Fatalf("an exact contact's mail: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	if r := run(pat.Root, "contacts", "remove", raeAddress, "--json"); r.exit != 0 {
		t.Fatalf("contacts remove: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if got := strings.Join(contacts(), ","); got != solAddress+"[]" {
		t.Fatalf("contacts after removing rae %s", got)
	}
	policyRefused("a removed contact's mail", send("after removal"))
	if r := run(pat.Root, "contacts", "remove", raeAddress, "--json"); r.exit == 0 {
		t.Fatalf("removing an absent contact: exit 0; stdout=%s", r.stdout)
	}
}

// A person reads and sets who may write to them, signed through their own
// custody as their mail is, and the service holds them to it: under
// contacts-only a teammate's mail is refused, under team-and-contacts it is
// delivered. The person's session is closed after each run, so every run asks
// for their passphrase once.
func TestAPersonShowsAndSetsWhoMayWriteToThem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	mode := func(args ...string) inboundModeOutput {
		t.Helper()
		run := w.personRun(t, &prompts, append([]string{"inbound-mode"}, args...)...)
		var out inboundModeOutput
		if run.exit != 0 || json.Unmarshal(run.stdout, &out) != nil {
			t.Fatalf("inbound-mode %v: exit %d: %s %s", args, run.exit, run.stdout, run.stderr)
		}
		return out
	}
	if out := mode(); !out.Configurable || out.IdentityMode != "global" || out.Alias != "person" {
		t.Fatalf("the person's mode: %+v", out)
	}
	if out := mode("contacts-only"); out.InboundMode != "contacts_only" {
		t.Fatalf("set contacts-only: %+v", out)
	}
	if out := mode(); out.InboundMode != "contacts_only" {
		t.Fatalf("after the set the person's mode reads %+v", out)
	}
	if run := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Hello", "--body", "Refused"); run.exit == 0 {
		t.Fatalf("a teammate's mail reached a contacts-only person: %s", run.stdout)
	}
	if out := mode("team-and-contacts"); out.InboundMode != "team_and_contacts" {
		t.Fatalf("set team-and-contacts: %+v", out)
	}
	if run := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Hello", "--body", "Delivered"); run.exit != 0 {
		t.Fatalf("a teammate's mail to a team-and-contacts person: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	if got := w.personRun(t, &prompts, "mail", "inbox").inbox(t); len(got.Messages) != 1 || got.Messages[0].Body != "Delivered" {
		t.Fatalf("the person's inbox shows %+v, want only the delivered mail", got.Messages)
	}
}
