package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// requestedMachine is a registered machine whose request against its
// person's --subject-id invitation the person has received.
type requestedMachine struct {
	Home      standinghome.Home
	ID        string
	Requested idParentRequestOutput
}

func (w personWorld) requestedMachine(t *testing.T, ctx context.Context) requestedMachine {
	t.Helper()
	machine, machineID := w.registeredMachine(t, ctx)
	person := w.personAtTerminal(true, nil)
	invitation, err := executeIDChildInvite(ctx, person, idChildInviteRequest{Kind: "agent", Recipient: "my laptop", SubjectID: machineID, Expires: time.Hour, Resolver: w.Resolver})
	if err != nil {
		t.Fatalf("person invites the machine: %v", err)
	}
	requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: w.Person.StableID, Domain: w.Domain})
	if err != nil {
		t.Fatalf("machine requests: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, person, request, w.Resolver); err != nil {
		t.Fatalf("person receives: %v", err)
	}
	return requestedMachine{Home: machine, ID: machineID, Requested: requested}
}

// unsigned asserts the person's received request is still pending, with no
// response recorded: nothing was signed.
func (w personWorld) unsigned(t *testing.T, requestID string) {
	t.Helper()
	dir, err := awconfig.HumanRecordDir(w.Domain, w.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := awid.FindIDInvitationForRequest(awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(dir)}, requestID)
	if err != nil || inv == nil || inv.Request.State != awid.IDRequestPending || inv.Request.Response != "" {
		t.Fatalf("the person's request after a refused approval: %+v (%v), want pending and unsigned", inv, err)
	}
}

// A person's invitation names its registered machine, and only a person's
// does: an invitation without --subject-id, one naming a local did:key, and
// a machine's invitation naming a subject are refused with nothing written.
func TestPersonInvitationNamesItsRegisteredMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	person := w.personAtTerminal(true, nil)
	_, machineID := w.registeredMachine(t, ctx)
	issuingMachine, _, _ := w.machineUnderPerson(t, ctx)
	dir, err := awconfig.HumanRecordDir(w.Domain, w.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	invitations := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(dir)}
	before, err := invitations.Invitations()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		sel  issuerSelection
		id   string
		want string
	}{
		{"a person's invitation without --subject-id", person, "", "--subject-id is required"},
		{"a person's invitation for a local did:key", person, didOf(newKey(t)), "registered did:aw"},
		{"a machine's invitation naming a subject", issuerSelection{Home: issuingMachine}, machineID, "without it"},
	} {
		_, err := executeIDChildInvite(ctx, tc.sel, idChildInviteRequest{Kind: "agent", Recipient: "r", SubjectID: tc.id, Expires: time.Hour, Resolver: w.Resolver})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	if after, err := invitations.Invitations(); err != nil || len(after) != len(before) {
		t.Fatalf("refused invitations wrote %d (%v)", len(after)-len(before), err)
	}
}

// The person's invitation binds only the machine it names: another
// registered machine's request against it is refused and binds nothing,
// and the named machine's request then binds.
func TestReceiveBindsOnlyTheInvitedMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	person := w.personAtTerminal(true, nil)
	invited, invitedID := w.registeredMachine(t, ctx)
	other, _ := w.registeredMachine(t, ctx)
	invitation, err := executeIDChildInvite(ctx, person, idChildInviteRequest{Kind: "agent", Recipient: "my laptop", SubjectID: invitedID, Expires: time.Hour, Resolver: w.Resolver})
	if err != nil {
		t.Fatal(err)
	}

	_, wrong, err := executeIDParentRequest(other, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: w.Person.StableID, Domain: w.Domain})
	if err != nil {
		t.Fatal(err)
	}
	var refusal *awid.IDCertificateError
	if _, err := executeIDChildReceive(ctx, person, wrong, w.Resolver); !errors.As(err, &refusal) || refusal.Code != string(awid.IDRefusalSubjectMismatch) {
		t.Fatalf("another machine's request: %v", err)
	}
	_, right, err := executeIDParentRequest(invited, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: w.Person.StableID, Domain: w.Domain})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDChildReceive(ctx, person, right, w.Resolver); err != nil {
		t.Fatalf("the invited machine's request after a refused one: %v", err)
	}
}

// A person approves their machine only at a terminal and only on a yes to
// the fingerprint: no terminal, and a no, each sign nothing.
func TestPersonApprovalNeedsTheTerminalAndAYes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	m := w.requestedMachine(t, ctx)

	noTerminal := w.personAtTerminal(true, nil)
	noTerminal.Person.Terminal = func() error { return &awid.IDCertificateError{Code: "human_approval_required"} }
	if _, err := executeIDChildApprove(ctx, noTerminal, m.Requested.RequestID, w.Resolver); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("approval without a terminal: %v", err)
	}
	w.unsigned(t, m.Requested.RequestID)

	var asked []string
	var refusal *awid.IDCertificateError
	if _, err := executeIDChildApprove(ctx, w.personAtTerminal(false, &asked), m.Requested.RequestID, w.Resolver); !errors.As(err, &refusal) || refusal.Code != "human_approval_required" {
		t.Fatalf("approval answered no: %v", err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], m.Requested.Fingerprint) {
		t.Fatalf("asked %q", asked)
	}
	w.unsigned(t, m.Requested.RequestID)

	if _, err := executeIDChildApprove(ctx, w.personAtTerminal(true, nil), m.Requested.RequestID, w.Resolver); err != nil {
		t.Fatalf("approval answered yes: %v", err)
	}
}

// If the machine's registered key changes after the person received its
// request, approval signs nothing: the invitation was for the former key.
func TestApproveRefusesAMachineWhoseKeyChanged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	m := w.requestedMachine(t, ctx)
	oldKey, err := awid.LoadSigningKey(filepath.Join(m.Home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(nil, w.Resolver)
	if err := registry.Resolver.TrustRegistryOrigin(w.Stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateDIDKey(ctx, w.Stack.RegistryURL, m.ID, oldKey, newKey(t)); err != nil {
		t.Fatalf("rotate the machine's key: %v", err)
	}

	if _, err := executeIDChildApprove(ctx, w.personAtTerminal(true, nil), m.Requested.RequestID, w.Resolver); err == nil || !strings.Contains(err.Error(), "no longer") {
		t.Fatalf("approval after the machine's key changed: %v", err)
	}
	w.unsigned(t, m.Requested.RequestID)
}

// The person's selection is the one approval signs as: a change to the
// person's record during the evidence read is refused before the person's
// key is unlocked, and one during the passphrase prompt before the
// signature is used. Neither signs anything, and both keep the change.
func TestApproveRefusesAPersonChangedDuringItsGaps(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	repin := func() {
		record, err := awconfig.LoadHumanRecord(w.Domain, w.Person.StableID)
		if err != nil {
			t.Fatal(err)
		}
		record.RegistryURL = "https://registry.elsewhere.test"
		if err := awconfig.SaveHumanRecord(record); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() {
		if err := awconfig.SaveHumanRecord(w.Person); err != nil {
			t.Fatal(err)
		}
	}
	kept := func() {
		record, err := awconfig.LoadHumanRecord(w.Domain, w.Person.StableID)
		if err != nil || record.RegistryURL != "https://registry.elsewhere.test" {
			t.Fatalf("the concurrent change was not kept: %+v (%v)", record, err)
		}
	}

	m := w.requestedMachine(t, ctx)
	rebinding := &rebindingResolver{base: w.Resolver, change: repin}
	unlocked := 0
	changedFirst := w.personAtTerminal(true, nil)
	changedFirst.Person.Prompt = func(string) ([]byte, error) {
		unlocked++
		return []byte(personPassphrase), nil
	}
	if _, err := executeIDChildApprove(ctx, changedFirst, m.Requested.RequestID, rebinding); !rebinding.done || err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a person changed during the evidence read (changed %v): %v", rebinding.done, err)
	}
	if unlocked != 0 {
		t.Fatalf("a person changed before the lock was asked to unlock their key %d times; nothing may be signed", unlocked)
	}
	w.unsigned(t, m.Requested.RequestID)
	kept()
	restore()

	prompting := w.personAtTerminal(true, nil)
	prompting.Person.Prompt = func(string) ([]byte, error) {
		repin()
		return []byte(personPassphrase), nil
	}
	if _, err := executeIDChildApprove(ctx, prompting, m.Requested.RequestID, w.Resolver); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a person changed during the passphrase prompt: %v", err)
	}
	w.unsigned(t, m.Requested.RequestID)
	kept()
}

// A registered machine's import that cannot read its registered leaf back
// installs nothing and keeps the verified response; run again, it resumes
// from that response and settles.
func TestRegisteredImportResumesAfterAFailedReadBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	m := w.requestedMachine(t, ctx)
	response, err := executeIDChildApprove(ctx, w.personAtTerminal(true, nil), m.Requested.RequestID, w.Resolver)
	if err != nil {
		t.Fatal(err)
	}
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(m.Home.Root)}
	failing := &failAfterResponseResolver{base: w.Resolver, store: store, requestID: m.Requested.RequestID}

	if _, err := executeIDParentImport(ctx, m.Home, response, idParentImportInput{Domain: w.Domain, Resolver: failing}); err == nil || !strings.Contains(err.Error(), "run import again") || !failing.failed {
		t.Fatalf("import whose read-back fails (failed lookup %v): %v", failing.failed, err)
	}
	if chain, err := standinghome.LoadInstalledChain(m.Home.Root); err != nil || chain != nil {
		t.Fatalf("a failed read-back installed a chain (%v)", err)
	}
	outgoing, err := store.Request(m.Requested.RequestID)
	if err != nil || outgoing.State != awconfig.IDRequestOutstanding || outgoing.Response != string(response) {
		t.Fatalf("the request after a failed read-back: %+v (%v)", outgoing, err)
	}

	imported, err := executeIDParentImport(ctx, m.Home, response, idParentImportInput{Domain: w.Domain, Resolver: w.Resolver})
	if err != nil || imported.Registration != "registered" {
		t.Fatalf("import run again: %+v, %v", imported, err)
	}
	who, err := executeWho(ctx, resolvedHome(t, m.Home.Root), "", w.Resolver)
	if err != nil || who.HumanID == nil || *who.HumanID != w.Person.StableID {
		t.Fatalf("who on the resumed machine: %+v (%v)", who, err)
	}
}

// A machine home rebound while its import registers and reads back is not
// written: the former subject's chain is not installed over the new one.
func TestRegisteredImportRefusesAMachineReboundDuringItsRegistration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	m := w.requestedMachine(t, ctx)
	response, err := executeIDChildApprove(ctx, w.personAtTerminal(true, nil), m.Requested.RequestID, w.Resolver)
	if err != nil {
		t.Fatal(err)
	}
	replacement, replacementDID := localSeat(t, ctx)
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(m.Home.Root)}
	rebinding := &rebindAfterResponseResolver{base: w.Resolver, store: store, requestID: m.Requested.RequestID, change: rebindTo(t, m.Home, replacement)}

	if _, err := executeIDParentImport(ctx, m.Home, response, idParentImportInput{Domain: w.Domain, Resolver: rebinding}); err == nil || !strings.Contains(err.Error(), "changed") || !rebinding.done {
		t.Fatalf("import into a machine rebound during registration (rebound %v): %v", rebinding.done, err)
	}
	if chain, err := standinghome.LoadInstalledChain(m.Home.Root); err != nil || chain != nil {
		t.Fatalf("the former machine's chain was installed (%v)", err)
	}
	current, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(m.Home.Root, standinghome.IdentityFile))
	if err != nil || current.DID != replacementDID {
		t.Fatalf("the replacement identity was not kept: %+v (%v)", current, err)
	}
}

// failAfterResponseResolver is the real resolver until the import records
// the verified response; every lookup after that fails, as a lost network
// would.
type failAfterResponseResolver struct {
	base      awid.TXTResolver
	store     awconfig.IDRequestFileStore
	requestID string
	failed    bool
}

func (r *failAfterResponseResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if outgoing, err := r.store.Request(r.requestID); err == nil && outgoing != nil && outgoing.Response != "" {
		r.failed = true
		return nil, errors.New("lookup failed: network unreachable")
	}
	return r.base.LookupTXT(ctx, name)
}

// rebindAfterResponseResolver is the real resolver; at its first lookup
// after the import records the response, it runs change once.
type rebindAfterResponseResolver struct {
	base      awid.TXTResolver
	store     awconfig.IDRequestFileStore
	requestID string
	change    func()
	done      bool
}

func (r *rebindAfterResponseResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	rows, err := r.base.LookupTXT(ctx, name)
	if outgoing, e := r.store.Request(r.requestID); !r.done && e == nil && outgoing != nil && outgoing.Response != "" {
		r.done = true
		r.change()
	}
	return rows, err
}

// twoCertificates is a registered machine with two requests its person
// approved, issued in different seconds, so they are two certificates for the
// same subject, key and person parent. Neither is imported.
func (w personWorld) twoCertificates(t *testing.T, ctx context.Context) (standinghome.Home, [2][]byte) {
	t.Helper()
	machine, machineID := w.registeredMachine(t, ctx)
	person := w.personAtTerminal(true, nil)
	var responses [2][]byte
	for i := range responses {
		invitation, err := executeIDChildInvite(ctx, person, idChildInviteRequest{Kind: "agent", Recipient: "my laptop", SubjectID: machineID, Expires: time.Hour, Resolver: w.Resolver})
		if err != nil {
			t.Fatal(err)
		}
		requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: w.Person.StableID, Domain: w.Domain})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDChildReceive(ctx, person, request, w.Resolver); err != nil {
			t.Fatal(err)
		}
		// issued_at has one-second resolution: the second certificate is
		// issued in a later second, so it is a different certificate.
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		if responses[i], err = executeIDChildApprove(ctx, person, requested.RequestID, w.Resolver); err != nil {
			t.Fatal(err)
		}
	}
	if leafID(t, responses[0]) == leafID(t, responses[1]) {
		t.Fatal("the two certificates are the same certificate")
	}
	return machine, responses
}

// Import settles only on the issued leaf: once the machine's registered head
// is its second certificate, importing the first installs nothing, leaves the
// installed chain and the first request as they were, and says why.
func TestImportRefusesWhenTheRegisteredHeadIsAnotherCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, responses := w.twoCertificates(t, ctx)
	if _, err := executeIDParentImport(ctx, machine, responses[1], idParentImportInput{Domain: w.Domain, Resolver: w.Resolver}); err != nil {
		t.Fatalf("import of the second certificate: %v", err)
	}
	installed, err := standinghome.LoadInstalledChain(machine.Root)
	if err != nil || installed == nil {
		t.Fatalf("the second certificate's chain: %v", err)
	}

	_, err = executeIDParentImport(ctx, resolvedHome(t, machine.Root), responses[0], idParentImportInput{Domain: w.Domain, Resolver: w.Resolver})
	if err == nil {
		t.Fatal("import of a certificate that is not the registered head succeeded")
	}
	t.Logf("refused: %v", err)
	after, err := standinghome.LoadInstalledChain(machine.Root)
	if err != nil || leafIDOfChain(t, after) != leafIDOfChain(t, installed) {
		t.Fatalf("the refused import changed the installed chain (%v)", err)
	}
	first, err := awid.DecodeIDCertificateResponse(responses[0])
	if err != nil {
		t.Fatal(err)
	}
	outgoing, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(machine.Root)}.Request(first.RequestID())
	if err != nil || outgoing == nil || outgoing.State == awconfig.IDRequestImported {
		t.Fatalf("the refused request: %+v (%v)", outgoing, err)
	}
}

// leafID is the certificate ID of a response's issued leaf.
func leafID(t *testing.T, response []byte) string {
	t.Helper()
	decoded, err := awid.DecodeIDCertificateResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	certificates := decoded.Chain().Bundle()["certificates"].([]any)
	id, err := awid.IDCertificateID(certificates[len(certificates)-1].(map[string]any)["certificate"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A person who is not on this machine is refused, and selecting them
// creates nothing under the person records.
func TestPersonIssuerRefusesAPersonNotOnThisMachineWithoutWriting(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	missing := awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))
	sel := issuerSelection{Person: &personSelection{ID: missing, Domain: "example.test", Keychain: &memoryKeychain{}}}
	if _, err := executeIDChildInvite(context.Background(), sel, idChildInviteRequest{Kind: "agent", Recipient: "r", SubjectID: missing, Expires: time.Hour}); err == nil || !strings.Contains(err.Error(), "no human") {
		t.Fatalf("a person not on this machine: %v", err)
	}
	humans, err := awconfig.HumansDir("example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(humans); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selecting a missing person created %s (%v)", humans, err)
	}
}

// Read-back is the second boundary: if a registration were accepted while
// the registry's head is another certificate, the read-back of the issued
// leaf is refused at the shared verifier (superseded_certificate), which
// compares the leaf with the snapshot's current certificate ID.
func TestReadBackRefusesALeafThatIsNotTheRegisteredHead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, responses := w.twoCertificates(t, ctx)
	if _, err := executeIDParentImport(ctx, machine, responses[0], idParentImportInput{Domain: w.Domain, Resolver: w.Resolver}); err != nil {
		t.Fatalf("import of the first certificate: %v", err)
	}
	second, err := awid.DecodeIDCertificateResponse(responses[1])
	if err != nil {
		t.Fatal(err)
	}
	r, err := selectRequester(resolvedHome(t, machine.Root), w.Domain, w.Resolver)
	if err != nil {
		t.Fatal(err)
	}
	outgoing, err := r.requests().Request(second.RequestID())
	if err != nil || outgoing == nil {
		t.Fatalf("the second request: %v", err)
	}
	request, err := awid.DecodeIDCertificateRequest([]byte(outgoing.Request))
	if err != nil {
		t.Fatal(err)
	}
	if err := readBackRegisteredLeaf(ctx, r, request, second.Chain().Bundle(), w.Stack.RegistryURL); err == nil || !strings.Contains(err.Error(), "superseded_certificate") {
		t.Fatalf("read-back of a leaf that is not the registered head: %v", err)
	}
}

func leafIDOfChain(t *testing.T, chain map[string]any) string {
	t.Helper()
	certificates := chain["certificates"].([]any)
	id, err := awid.IDCertificateID(certificates[len(certificates)-1].(map[string]any)["certificate"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	return id
}
