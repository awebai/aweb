package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// publishedRecordStack is a real stack whose _awid TXT for domain is what the
// test publishes in its record file, as an operator publishes DNS: until the
// test publishes, the namespace has no controller record.
type publishedRecordStack struct {
	realStack
	domain string
	file   string
}

func startPublishedRecordStack(t *testing.T, ctx context.Context) publishedRecordStack {
	t.Helper()
	domain := freshDomain(t)
	file := filepath.Join(canonicalDir(t), "awid-record.txt")
	stack := startRealStack(t, ctx, domain, "", "", "AW_COMMAND_DNS_RECORD_FILE="+file)
	return publishedRecordStack{realStack: stack, domain: domain, file: file}
}

// publish atomically replaces the published _awid value, then reads it back
// through the fixture's DNS before the test goes on.
func (s publishedRecordStack) publish(t *testing.T, ctx context.Context, value string) {
	t.Helper()
	next := s.file + ".next"
	if err := os.WriteFile(next, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, s.file); err != nil {
		t.Fatal(err)
	}
	records, err := s.TXTResolver().LookupTXT(ctx, awid.AWIDTXTName(s.domain))
	if err != nil || len(records) != 1 || records[0] != value {
		t.Fatalf("the published _awid record reads back as %q (%v), want %q", records, err, value)
	}
}

// The organisation's first person enrols with native aweb alone, the
// namespace root and the person in separate homes with separate keys: the
// root prepares its controller, the operator publishes the record it
// prints, the root registers the namespace and nothing else, invites the
// person, and approves their request at its terminal; the person prepares
// their key, requests and imports. Only then does the root create the
// organisation's team. A withheld or substituted record refuses before any
// effect. Prompts here are hooks: component evidence, not the attended run.
func TestTheNamespaceRootEnrolsTheFirstPersonWithNativeAweb(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	stack := startPublishedRecordStack(t, ctx)
	resolver := stack.TXTResolver()
	domain := stack.domain
	personHome := canonicalDir(t)
	t.Setenv("HOME", personHome)
	rootRoot := filepath.Join(canonicalDir(t), "root")
	pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}

	prepared, err := executeIDNamespacePrepareController(resolvedHome(t, rootRoot), domain, stack.RegistryURL)
	if err != nil || prepared.Status != "prepared" || prepared.DNSName != awid.AWIDTXTName(domain) {
		t.Fatalf("prepare-controller: %+v (%v)", prepared, err)
	}
	rootHome := resolvedHome(t, rootRoot)
	asRoot := func(confirm func(string) (bool, error)) issuerSelection {
		return issuerSelection{Home: rootHome, Root: &rootSelection{Domain: domain, Terminal: func() error { return nil }, Confirm: confirm, Show: &strings.Builder{}}}
	}
	noEffects := func(t *testing.T, step string) {
		t.Helper()
		for _, path := range []string{
			filepath.Join(rootRoot, "team-keys"),
			filepath.Join(rootRoot, standinghome.ControllersDir, domain+".invitations"),
			filepath.Join(rootRoot, standinghome.ControllersDir, domain+".id-issuance"),
		} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: wrote %s (%v)", step, path, err)
			}
		}
		registry, err := registrysel.Client(resolver, pin)
		if err != nil {
			t.Fatal(err)
		}
		// Only the registry's explicit 404 shows the namespace is absent; any
		// other error leaves it unknown (as ensureStandaloneNamespace reads it).
		_, _, err = registry.GetNamespaceAt(ctx, pin, domain)
		if err == nil {
			t.Fatalf("%s: the namespace was registered", step)
		}
		if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusNotFound {
			t.Fatalf("%s: the registry did not answer that the namespace is absent: %v", step, err)
		}
	}
	refusedBeforeEffects := func(t *testing.T, step string) {
		t.Helper()
		if _, err := executeIDNamespaceRegister(ctx, rootHome, idNamespaceRegisterRequest{Domain: domain, Resolver: resolver}); err == nil {
			t.Fatalf("%s: the namespace register went ahead", step)
		}
		if _, err := executeIDTeamCreate(ctx, rootHome, idTeamCreateRequest{Name: "backend", Namespace: domain, Resolver: resolver}); err == nil {
			t.Fatalf("%s: team create went ahead", step)
		}
		if _, err := executeIDChildInvite(ctx, asRoot(nil), idChildInviteRequest{Kind: "human", Recipient: "first person", Expires: time.Hour, Resolver: resolver}); err == nil {
			t.Fatalf("%s: the root invited", step)
		}
		noEffects(t, step)
	}

	refusedBeforeEffects(t, "record withheld")
	stack.publish(t, ctx, awidRecord(newKey(t), pin))
	refusedBeforeEffects(t, "record substituted")
	// prepare-controller prints the record naming the stack's loopback
	// registry, which no _awid record can name (awid's TXT parser refuses a
	// literal IP), so it is published without its registry field: the pin
	// then comes from the root's home, and the person's import names it.
	wantValue := "awid=v1; controller=" + prepared.ControllerDID + "; registry=" + pin + ";"
	if prepared.DNSValue != wantValue {
		t.Fatalf("prepare-controller printed %q, want %q", prepared.DNSValue, wantValue)
	}
	stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")

	registered, err := executeIDNamespaceRegister(ctx, rootHome, idNamespaceRegisterRequest{Domain: domain, Resolver: resolver})
	if err != nil || registered.Status != "registered" || registered.ControllerDID != prepared.ControllerDID || registered.RegistryURL != pin {
		t.Fatalf("namespace register: %+v (%v)", registered, err)
	}
	// Registering the namespace made no team: the root's home holds no team
	// key until the team is created after the person's enrolment.
	if _, err := os.Lstat(filepath.Join(rootRoot, "team-keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the namespace register wrote team keys: %v", err)
	}

	keychain := &memoryKeychain{}
	answers := []string{personPassphrase, personPassphrase}
	person, err := executeIDHumanInit(ctx, idHumanInitOptions{
		Domain: domain, HumanAtTerminal: func() error { return nil }, Keychain: keychain,
		Prompt: func(string) ([]byte, error) { a := answers[0]; answers = answers[1:]; return []byte(a), nil },
	})
	if err != nil {
		t.Fatalf("person init: %v", err)
	}
	personSel := &personSelection{ID: person.ID, Domain: domain, Keychain: keychain,
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil }, Show: &strings.Builder{}}

	invitation, err := executeIDChildInvite(ctx, asRoot(nil), idChildInviteRequest{Kind: "human", Recipient: "first person", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("root invite: %v", err)
	}
	requested, raw, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: personSel, InvitationID: invitation.InvitationID, RootParent: true})
	if err != nil {
		t.Fatalf("person request: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, asRoot(nil), raw, resolver); err != nil {
		t.Fatalf("root receive: %v", err)
	}
	var asked []string
	response, err := executeIDChildApprove(ctx, asRoot(func(question string) (bool, error) {
		asked = append(asked, question)
		return true, nil
	}), requested.RequestID, resolver)
	if err != nil {
		t.Fatalf("root approve: %v", err)
	}
	if len(asked) != 1 || !strings.Contains(asked[0], requested.Fingerprint) {
		t.Fatalf("the root confirmed %q, want the person's fingerprint %s", asked, requested.Fingerprint)
	}
	// The record names no registry, so the person's first import names it.
	imported, err := executeIDParentImport(ctx, standinghome.Home{}, response, idParentImportInput{Domain: domain, Registry: stack.RegistryURL, Person: personSel, Resolver: resolver})
	if err != nil || imported.ID != person.ID {
		t.Fatalf("person import: %+v (%v)", imported, err)
	}

	// A fresh read of the registry: its current head for the person is the
	// exact leaf the root's prepared controller issued, under the namespace,
	// in the domain, and the person's registered key is their original one.
	dir, err := awconfig.HumanRecordDir(domain, person.ID)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || installed == nil {
		t.Fatalf("installed chain: %v", err)
	}
	certificates, _ := installed.Bundle["certificates"].([]any)
	if len(certificates) != 1 {
		t.Fatalf("the person's chain has %d certificates, want the root's one", len(certificates))
	}
	signed, _ := certificates[0].(map[string]any)
	leaf, _ := signed["certificate"].(map[string]any)
	if leaf["id"] != person.ID || leaf["issuer_key"] != prepared.ControllerDID || leaf["domain"] != domain || leaf["kind"] != "human" ||
		!reflect.DeepEqual(leaf["parent"], map[string]any{"kind": "namespace", "id": domain}) {
		t.Fatalf("issued leaf %v", leaf)
	}
	issued, err := awid.IDCertificateID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	status, err := pinnedStatus(ctx, resolver, domain, pin)
	if err != nil {
		t.Fatal(err)
	}
	subject := awid.IDChainSubject{ID: person.ID, DIDKey: person.DIDKey}
	evidence := status.IDChainEvidence(ctx, installed.Bundle, subject, domain)
	verdict := awid.VerifyIDChain(installed.Bundle, subject, evidence, domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != "human" {
		t.Fatalf("the person's registered chain: %+v", verdict)
	}
	head, err := awid.RegisteredIDHead(evidence, domain, person.ID)
	if err != nil || head != issued {
		t.Fatalf("the registry's head for %s is %s (%v), want the issued %s", person.ID, head, err, issued)
	}
	if key, err := currentSubjectKey(ctx, resolver, pin, person.ID); err != nil || key != person.DIDKey {
		t.Fatalf("the registry's key for %s is %s (%v), want the person's original %s", person.ID, key, err, person.DIDKey)
	}

	// The organisation's team comes after its first person, in the namespace
	// already registered.
	team, err := executeIDTeamCreate(ctx, rootHome, idTeamCreateRequest{Name: "backend", Namespace: domain, Resolver: resolver})
	if err != nil || team.Status != "created" || team.TeamID != awid.BuildTeamID(domain, "backend") {
		t.Fatalf("team create: %+v (%v)", team, err)
	}

	// The root acted only from its own home: nothing in the person's HOME is
	// the root's, as aw's ~/.awid/controllers would be.
	if _, err := os.Lstat(filepath.Join(personHome, ".awid", "controllers")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the root wrote under the person's HOME: %v", err)
	}
	resolvedHome(t, rootRoot)
}
