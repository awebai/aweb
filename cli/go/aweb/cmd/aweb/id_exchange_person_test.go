package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// memoryKeychain is a test keychain: it holds the passphrase-encrypted key
// backup aw's keychain holds, in memory.
type memoryKeychain struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func (k *memoryKeychain) LoadHumanKey(id string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	blob, ok := k.blobs[id]
	if !ok {
		return nil, fmt.Errorf("no key for %s", id)
	}
	return append([]byte(nil), blob...), nil
}

func (k *memoryKeychain) SaveHumanKey(id string, blob []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.blobs == nil {
		k.blobs = map[string][]byte{}
	}
	k.blobs[id] = append([]byte(nil), blob...)
	return nil
}

const personPassphrase = "correct horse battery staple"

// personWorld is a real stack with a namespace and one registered self-held
// person on this machine, made by the steps of aw's `id human init
// --as-root` (cmd/aw/id_human.go:128-245) through the same library calls:
// a test-only setup of the person's key, keychain and record, not a client
// lane.
type personWorld struct {
	Stack    realStack
	Domain   string
	Resolver awid.TXTResolver
	Person   *awconfig.HumanRecord
	Keychain *memoryKeychain
	// NamespaceKey is the key of the namespace that issued the person.
	NamespaceKey ed25519.PrivateKey
}

func newPersonWorld(t *testing.T, ctx context.Context) personWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "")
	resolver := stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	return registeredPerson(t, ctx, stack, stack.RegistryURL, domain, namespaceKey)
}

// registeredPerson registers a self-held person, issued by the namespace's
// key, in a namespace already registered at registryURL, one of the stack's
// registries.
func registeredPerson(t *testing.T, ctx context.Context, stack realStack, registryURL, domain string, namespaceKey ed25519.PrivateKey) personWorld {
	t.Helper()
	resolver := stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(registryURL); err != nil {
		t.Fatal(err)
	}
	public, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keychain := &memoryKeychain{}
	record := &awconfig.HumanRecord{
		StableID: awid.ComputeStableID(public), DIDKey: awid.ComputeDIDKey(public), Domain: domain,
		RegistryURL: registryURL, RegistryOperatorOrigin: registryURL, State: awconfig.HumanPrepared, Path: awconfig.HumanPathRoot,
	}
	if err := awid.InstallHumanKey(keychain, record.StableID, key, []byte(personPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveHumanRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterIdentitySigned(ctx, registryURL, record.DIDKey, record.StableID, awid.KeySigner(key)); err != nil {
		t.Fatalf("register the person's did:aw: %v", err)
	}
	evidence := awid.NewIDStatusClient(registry, resolver)
	evidence.Route = func(context.Context, string) (string, error) { return registryURL, nil }
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}, awid.IDChild{
		ID: record.StableID, Domain: domain, Parent: map[string]any{"kind": "namespace", "id": domain}, Kind: "human",
	}, nil, evidence.IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: record.StableID, DIDKey: record.DIDKey}, domain), awid.KeySigner(namespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the person: %v", err)
	}
	receipt, err := registry.RegisterIDCertificateAt(ctx, registryURL, bundle, awid.KeySigner(key), nil, nil)
	if err != nil {
		t.Fatalf("register the person's certificate: %v", err)
	}
	dir, err := awconfig.HumanRecordDir(domain, record.StableID)
	if err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveInstalledIDChain(dir, bundle); err != nil {
		t.Fatal(err)
	}
	record.State = awconfig.HumanRegistered
	record.RegisteredAt, _ = receipt["registered_at"].(string)
	if err := awconfig.SaveHumanRecord(record); err != nil {
		t.Fatal(err)
	}
	return personWorld{Stack: stack, Domain: domain, Resolver: resolver, Person: record, Keychain: keychain, NamespaceKey: namespaceKey}
}

// personAtTerminal is the person issuer as the --human selector chooses it,
// at a terminal that answers each confirmation with confirm. asked collects
// every confirmation question.
func (w personWorld) personAtTerminal(confirm bool, asked *[]string) issuerSelection {
	return issuerSelection{Person: &personSelection{
		ID: w.Person.StableID, Domain: w.Domain, Keychain: w.Keychain,
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Confirm: func(question string) (bool, error) {
			if asked != nil {
				*asked = append(*asked, question)
			}
			return confirm, nil
		},
		Show: &bytes.Buffer{},
	}}
}

// registeredMachine is a machine created by `aweb id create --no-address
// --registry R`: its own did:aw registered at the person's registry.
func (w personWorld) registeredMachine(t *testing.T, ctx context.Context) (standinghome.Home, string) {
	t.Helper()
	home := freshHome(t)
	created, err := executeUnaddressedCreate(ctx, home, noAddressCreate(t, w.Stack))
	if err != nil {
		t.Fatalf("machine create --no-address: %v", err)
	}
	return resolvedHome(t, home.Root), created["did_aw"].(string)
}

// machineUnderPerson runs the person -> registered machine exchange to its
// import and returns the machine's home, did:aw and import result.
func (w personWorld) machineUnderPerson(t *testing.T, ctx context.Context) (standinghome.Home, string, idParentImportOutput) {
	t.Helper()
	machine, machineID := w.registeredMachine(t, ctx)
	var asked []string
	person := w.personAtTerminal(true, &asked)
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
	response, err := executeIDChildApprove(ctx, person, requested.RequestID, w.Resolver)
	if err != nil {
		t.Fatalf("person approves: %v", err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], requested.Fingerprint) {
		t.Fatalf("the person was asked %q, want one confirmation naming %s", asked, requested.Fingerprint)
	}
	imported, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: w.Domain, Resolver: w.Resolver})
	if err != nil {
		t.Fatalf("machine imports: %v", err)
	}
	return resolvedHome(t, machine.Root), machineID, imported
}

// seatUnderMachine runs the machine -> local seat exchange to its import and
// returns the seat's home, whose chain is root -> person -> machine -> seat.
func (w personWorld) seatUnderMachine(t *testing.T, ctx context.Context, machine standinghome.Home, machineID string) standinghome.Home {
	t.Helper()
	seat, _ := localSeat(t, ctx)
	return w.importSeat(t, ctx, machine, machineID, seat)
}

// seatUnderMachineAt is seatUnderMachine with the seat's home at root.
func (w personWorld) seatUnderMachineAt(t *testing.T, ctx context.Context, machine standinghome.Home, machineID, root string) standinghome.Home {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := executeUnaddressedCreate(ctx, freshHomeAt(t, root), unaddressedCreate{}); err != nil {
		t.Fatalf("seat create --local: %v", err)
	}
	return w.importSeat(t, ctx, machine, machineID, resolvedHome(t, root))
}

// importSeat makes seat, a local seat, the machine's child.
func (w personWorld) importSeat(t *testing.T, ctx context.Context, machine standinghome.Home, machineID string, seat standinghome.Home) standinghome.Home {
	t.Helper()
	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machine}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: w.Resolver})
	if err != nil {
		t.Fatalf("machine invites its seat: %v", err)
	}
	requested, request, err := executeIDParentRequest(seat, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: machineID, Domain: w.Domain})
	if err != nil {
		t.Fatalf("seat requests: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machine}, request, w.Resolver); err != nil {
		t.Fatalf("machine receives: %v", err)
	}
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: machine}, requested.RequestID, w.Resolver)
	if err != nil {
		t.Fatalf("machine approves its seat: %v", err)
	}
	if _, err := executeIDParentImport(ctx, seat, response, idParentImportInput{Domain: w.Domain, Registry: w.Stack.RegistryURL, Resolver: w.Resolver}); err != nil {
		t.Fatalf("seat imports: %v", err)
	}
	return resolvedHome(t, seat.Root)
}

// A self-held person signs their registered machine, which registers and
// reads back its exact leaf, then signs a local seat. The seat's own chain
// is root -> person -> machine -> seat, and who names the person as its
// nearest human.
func TestPersonSignsARegisteredMachineThatSignsASeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, machineID, imported := w.machineUnderPerson(t, ctx)
	if imported.Registration != "registered" || imported.RegisteredAt == "" || imported.ID != machineID {
		t.Fatalf("machine import: %+v", imported)
	}
	machineWho, err := executeWho(ctx, machine, "", w.Resolver)
	if err != nil {
		t.Fatalf("who on the machine: %v", err)
	}
	if machineWho.Outcome != "nearest_human" || machineWho.HumanID == nil || *machineWho.HumanID != w.Person.StableID {
		t.Fatalf("who on the machine: %+v", machineWho)
	}

	seat := w.seatUnderMachine(t, ctx, machine, machineID)
	who, err := executeWho(ctx, seat, "", w.Resolver)
	if err != nil {
		t.Fatalf("who on the seat: %v", err)
	}
	if who.Outcome != "nearest_human" || who.HumanID == nil || *who.HumanID != w.Person.StableID || who.IdentityValid == nil || !*who.IdentityValid {
		t.Fatalf("who on the seat: %+v", who)
	}
	if len(who.Chain) != 3 || who.Chain[0].ID != w.Person.StableID || who.Chain[1].ID != machineID {
		t.Fatalf("seat chain %+v, want person -> machine -> seat", who.Chain)
	}
}
