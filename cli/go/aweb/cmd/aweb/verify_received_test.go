package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// receivedWorld is a real stack where a seat issued by a machine under a
// registered person, a member of the team, mails a distinct member of the
// same team.
type receivedWorld struct {
	op        serviceOperator
	person    personWorld
	machine   standinghome.Home
	machineID string
	sender    standinghome.Home
	recipient string
}

func newReceivedWorld(t *testing.T, ctx context.Context) receivedWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	// The registry signs member standing, which the service requires on
	// every ordinary team request.
	op := newServiceOperatorWith(t, ctx, "/api", "AW_COMMAND_STANDING=true", "AWEB_MEMBER_STANDING=true")
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	person := registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	sender := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, sender, "agent")
	recipient := op.member(t, ctx)
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, recipient), op.base, op.teamID, op.stack.TXTResolver()); err != nil {
		t.Fatalf("connect the recipient: %v", err)
	}
	return receivedWorld{op: op, person: person, machine: machine, machineID: machineID, sender: sender, recipient: recipient}
}

// joined adds the seat to the operator's team as name, installs its
// certificate in the seat's home and connects it to the team's service.
func joined(t *testing.T, ctx context.Context, op serviceOperator, seat standinghome.Home, name string) {
	t.Helper()
	resolver := op.stack.TXTResolver()
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: didKeyOfHome(t, seat), Name: name, Local: true, Registry: op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("add %s to the team: %v", name, err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, op.domain, "crew", added.CertificateID, false, resolver); err != nil {
		t.Fatalf("install %s's certificate: %v", name, err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, op.base, op.teamID, resolver); err != nil {
		t.Fatalf("connect %s: %v", name, err)
	}
}

func didKeyOfHome(t *testing.T, home standinghome.Home) string {
	t.Helper()
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	return awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
}

// mailed is the id of a message the seat sends the recipient.
func (w receivedWorld) mailed(t *testing.T, body string) string {
	t.Helper()
	return w.mailedFrom(t, w.sender, body)
}

// mailedFrom is the id of a message sender sends the recipient.
func (w receivedWorld) mailedFrom(t *testing.T, sender standinghome.Home, body string) string {
	t.Helper()
	id, _ := w.mailedIn(t, sender, body)
	return id
}

// mailedIn is the id and conversation of a message sender sends the
// recipient.
func (w receivedWorld) mailedIn(t *testing.T, sender standinghome.Home, body string) (string, string) {
	t.Helper()
	sent := runCommandLine(t, w.op.stack.TXTResolver(), sender.Root, "mail", "send", "--to", "seat", "--subject", "Report", "--body", body).
		answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")
	return sent["message_id"].(string), sent["conversation_id"].(string)
}

// exported is the recipient's own export of the message's envelope.
func (w receivedWorld) exported(t *testing.T, messageID string) []byte {
	t.Helper()
	run := runCommandLine(t, w.op.stack.TXTResolver(), w.recipient, "mail", "show", "--message-id", messageID, "--envelope")
	if run.exit != 0 {
		t.Fatalf("export: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	return run.stdout
}

// revokeMachine revokes the machine's ID certificate, the seat's required
// current agent edge, with the namespace's key.
func (w receivedWorld) revokeMachine(t *testing.T, ctx context.Context) {
	t.Helper()
	chain, err := standinghome.LoadInstalledChain(w.machine.Root)
	if err != nil || chain == nil {
		t.Fatalf("the machine's chain: %v", err)
	}
	head := leafIDOfChain(t, chain)
	registry := awid.NewAWIDRegistryClient(nil, w.person.Resolver)
	if err := registry.Resolver.TrustRegistryOrigin(w.person.Stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, w.person.Stack.RegistryURL, w.person.Domain, w.machineID, awid.KeySigner(w.person.NamespaceKey), &head, nil); err != nil {
		t.Fatalf("revoke the machine: %v", err)
	}
}

// verified runs `aweb verify FILE --registry R --json` with no identity
// selected, R being the test stack's registry, which its _awid records name,
// on a private address only an explicit registry may reach; it returns the
// answer and exit.
func (w receivedWorld) verified(t *testing.T, resolver awid.TXTResolver, envelope []byte) (whoAnswer, int) {
	t.Helper()
	path := filepath.Join(canonicalDir(t), "message.json")
	if err := os.WriteFile(path, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	return w.verifiedWith(t, resolver, "verify", path, "--registry", w.op.stack.RegistryURL)
}

// verifiedWith runs the command line args with --json and resolver as its
// DNS, and returns its one answer and exit.
func (w receivedWorld) verifiedWith(t *testing.T, resolver awid.TXTResolver, args ...string) (whoAnswer, int) {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = resolver
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append(args, "--json"), &stdout, &stderr)
	if exit != 0 && strings.TrimSpace(stderr.String()) == "" {
		t.Fatalf("exit %d with no diagnostic on stderr", exit)
	}
	var answer whoAnswer
	decoder := json.NewDecoder(&stdout)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&answer); err != nil {
		t.Fatalf("verify answer (stderr %q): %v", stderr.String(), err)
	}
	if decoder.More() {
		t.Fatalf("verify printed more than one document (stderr %q)", stderr.String())
	}
	return answer, exit
}

// refusedAuthority fails unless the answer grants no human and no valid
// identity.
func refusedAuthority(t *testing.T, answer whoAnswer) {
	t.Helper()
	if answer.HumanID != nil || answer.Kind != nil || len(answer.Chain) != 0 || (answer.IdentityValid != nil && *answer.IdentityValid) {
		t.Fatalf("refused proof granted authority: %+v", answer)
	}
}

// failingResolver is DNS that does not answer.
type failingResolver struct{}

func (failingResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("dns does not answer")
}

// The recipient of a seat's mail exports the original envelope and verifies
// it with no identity of its own: the person who issued the seat's machine
// is the responsible human, identity valid, exit 0. An altered message, a
// chain that is another sender's, DNS that does not answer, and a revoked
// machine, the seat's required current agent edge, each grant no human.
func TestRecipientVerifiesTheResponsiblePersonOfReceivedMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newReceivedWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	envelope := w.exported(t, w.mailed(t, "Status: green"))

	answer, exit := w.verified(t, resolver, envelope)
	if exit != 0 || answer.Outcome != "nearest_human" || answer.HumanID == nil || *answer.HumanID != w.person.Person.StableID ||
		answer.IdentityValid == nil || !*answer.IdentityValid || answer.ID != didKeyOfHome(t, w.sender) {
		t.Fatalf("verify: exit %d, %+v; want nearest_human %s, identity valid", exit, answer, w.person.Person.StableID)
	}

	t.Run("an altered message is invalid", func(t *testing.T) {
		altered := bytes.Replace(envelope, []byte("Status: green"), []byte("Status: red"), 1)
		if bytes.Equal(altered, envelope) {
			t.Fatal("control must alter the signed body")
		}
		answer, exit := w.verified(t, resolver, altered)
		refusedAuthority(t, answer)
		if exit != 1 || answer.IdentityValid == nil || answer.Reason != "message_signature_invalid" {
			t.Fatalf("altered: exit %d, %+v", exit, answer)
		}
	})

	t.Run("another sender's chain is invalid", func(t *testing.T) {
		recipientChain, err := standinghome.LoadInstalledChain(w.person.seatUnderMachine(t, ctx, w.machine, w.machineID).Root)
		if err != nil || recipientChain == nil {
			t.Fatalf("the other seat's chain: %v", err)
		}
		var export messageExport
		if err := json.Unmarshal(envelope, &export); err != nil {
			t.Fatal(err)
		}
		export.IDChain = recipientChain
		raw, err := json.Marshal(export)
		if err != nil {
			t.Fatal(err)
		}
		answer, exit := w.verified(t, resolver, raw)
		refusedAuthority(t, answer)
		if exit != 1 || answer.IdentityValid == nil {
			t.Fatalf("crossed chain: exit %d, %+v", exit, answer)
		}
	})

	t.Run("DNS that does not answer is unavailable", func(t *testing.T) {
		answer, exit := w.verified(t, failingResolver{}, envelope)
		refusedAuthority(t, answer)
		if exit != 2 || answer.Outcome != "unavailable" || answer.IdentityValid != nil {
			t.Fatalf("no DNS: exit %d, %+v", exit, answer)
		}
	})

	t.Run("reserved evidence changes neither a valid nor an invalid result", func(t *testing.T) {
		altered := bytes.Replace(envelope, []byte("Status: green"), []byte("Status: red"), 1)
		wantValid, _ := w.verified(t, resolver, envelope)
		wantInvalid, _ := w.verified(t, resolver, altered)
		for _, evidence := range []string{
			`{"v":1,"links":[]}`,
			`{"v":999,"future":{"v":1}}`,
			`{"v":1,"identity_valid":false,"human_id":null,"grade":"certified_hardware"}`,
			`{"v":1,"v":2,"nested":{"signature":"first","signature":"last"}}`,
			`null`, `"opaque"`,
		} {
			withEvidence := func(raw []byte) []byte {
				return []byte(strings.TrimSuffix(strings.TrimSpace(string(raw)), "}") + `,"evidence":` + evidence + `}`)
			}
			if got, exit := w.verified(t, resolver, withEvidence(envelope)); exit != 0 || !reflect.DeepEqual(got, wantValid) {
				t.Fatalf("evidence %s changed the valid result: exit %d, %+v want %+v", evidence, exit, got, wantValid)
			}
			if got, exit := w.verified(t, resolver, withEvidence(altered)); exit != 1 || !reflect.DeepEqual(got, wantInvalid) {
				t.Fatalf("evidence %s changed the invalid result: exit %d, %+v want %+v", evidence, exit, got, wantInvalid)
			}
		}
	})

	t.Run("verify reads no identity and writes nothing", func(t *testing.T) {
		dir := canonicalDir(t)
		path := filepath.Join(dir, "message.json")
		if err := os.WriteFile(path, envelope, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		missing := filepath.Join(dir, "no-such-home")
		t.Setenv(standinghome.EnvVar, missing)
		t.Setenv("AWEB_IDENTITY_HOME", missing)
		t.Setenv("AWEB_TEAM", "no-such-team")
		before := treeOf(t, dir)
		got, exit := w.verifiedWith(t, resolver, "--identity-home", missing, "verify", path, "--registry", w.op.stack.RegistryURL)
		if exit != 0 || !reflect.DeepEqual(got, answer) {
			t.Fatalf("verify with no usable identity: exit %d, %+v want %+v", exit, got, answer)
		}
		if after := treeOf(t, dir); !reflect.DeepEqual(after, before) {
			t.Fatalf("verify wrote %v, had %v", after, before)
		}
		stdin, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		previous := os.Stdin
		os.Stdin = stdin
		defer func() { os.Stdin = previous }()
		if got, exit := w.verifiedWith(t, resolver, "verify", "-", "--registry", w.op.stack.RegistryURL); exit != 0 || !reflect.DeepEqual(got, answer) {
			t.Fatalf("verify from stdin: exit %d, %+v want %+v", exit, got, answer)
		}
	})

	t.Run("the export is exact and acknowledges nothing", func(t *testing.T) {
		id, conversation := w.mailedIn(t, w.sender, "Unread")
		w.exported(t, id)
		unread := runCommandLine(t, resolver, w.recipient, "mail", "inbox").inbox(t)
		message(t, unread, id)
		for _, args := range [][]string{
			{"mail", "show", "--envelope"},
			{"mail", "show", "--conversation-id", conversation, "--envelope"},
		} {
			if run := runCommandLine(t, resolver, w.recipient, args...); run.exit == 0 {
				t.Fatalf("%v exported %s", args, run.stdout)
			}
		}
	})

	t.Run("a seat with no human above it is valid and names none", func(t *testing.T) {
		machine := rootIssuedMachine(t, ctx, w.op.stack, w.op.domain, w.person.NamespaceKey)
		relay := w.person.seatUnderMachine(t, ctx, resolvedHome(t, machine.Home), machine.DIDAW)
		joined(t, ctx, w.op, relay, "relay")
		got, exit := w.verified(t, resolver, w.exported(t, w.mailedFrom(t, relay, "Relayed")))
		if exit != 0 || got.Outcome != "no_human" || got.HumanID != nil || got.IdentityValid == nil || !*got.IdentityValid || got.ID != didKeyOfHome(t, relay) {
			t.Fatalf("no-human seat: exit %d, %+v", exit, got)
		}
	})

	// Last: it revokes the world's machine.
	t.Run("a revoked machine edge grants no human", func(t *testing.T) {
		w.revokeMachine(t, ctx)
		answer, exit := w.verified(t, resolver, envelope)
		refusedAuthority(t, answer)
		if exit != 1 || answer.IdentityValid == nil || strings.TrimSpace(answer.Reason) == "" {
			t.Fatalf("revoked person: exit %d, %+v", exit, answer)
		}
	})
}
