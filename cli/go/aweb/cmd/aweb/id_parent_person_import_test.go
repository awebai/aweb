package main

// The person's import of their first certificate. The first three tests are
// aw's (cli/go/cmd/aw at 81d110e41c: id_parent_test.go:116-213, 233-251, with
// staticTXTResolver from id_commands_test.go:3019-3032). Where aw passed its
// root harness's options, these pass the person selection, the domain, the
// --registry origin and a resolver whose _awid record names a controller, as
// aw's root harness published it. The real-stack controls after them are the
// approved minimum for a partial registration and its retry (coordinator
// b8b464af).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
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

type staticTXTResolver map[string][]string

func (r staticTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if records, ok := r[name]; ok {
		return records, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Err: "no such host", Name: name}
}

// importRun is aw's parentRun for import: the prepared human, the --registry
// origin and example.com's _awid record naming a namespace controller.
type importRun struct {
	parentRun
	registry string
	resolver staticTXTResolver
}

func newImportRun(t *testing.T, registryURL string) *importRun {
	t.Helper()
	p := newParentRun(t)
	return &importRun{parentRun: *p, registry: registryURL,
		resolver: staticTXTResolver{"_awid.example.com": {"awid=v1; controller=" + didOf(newKey(t)) + ";"}}}
}

func (p *importRun) input() idParentImportInput {
	return idParentImportInput{Domain: "example.com", Registry: p.registry, Resolver: p.resolver, Person: p.person()}
}

// frozenOutstanding prepares here the frozen root-issued human with its frozen
// request outstanding, and returns the frozen response to it.
func (p *importRun) frozenOutstanding(t *testing.T) (response []byte, requestID string) {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChildRequests struct {
			Requests map[string]struct {
				CanonicalUTF8 string `json:"canonical_utf8"`
			} `json:"requests"`
			Responses map[string]struct {
				CanonicalUTF8 string `json:"canonical_utf8"`
			} `json:"responses"`
		} `json:"child_requests"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	request := v.ChildRequests.Requests["root-human-issue"].CanonicalUTF8
	signed, err := awid.ParseIDCertificateRequest([]byte(request))
	if err != nil {
		t.Fatal(err)
	}
	r := signed["request"].(map[string]any)
	frozen := &awconfig.HumanRecord{StableID: r["id"].(string), DIDKey: r["subject_key"].(string), Domain: "example.com", State: awconfig.HumanPrepared, Path: awconfig.HumanPathRequest}
	if err := awconfig.SaveHumanRecord(frozen); err != nil {
		t.Fatal(err)
	}
	p.human.ID = frozen.StableID
	if err := p.requests(t).Put(&awconfig.IDOutgoingRequest{RequestID: r["request_id"].(string), InvitationID: r["invitation_id"].(string), Request: request, State: awconfig.IDRequestOutstanding}); err != nil {
		t.Fatal(err)
	}
	return []byte(v.ChildRequests.Responses["root-human-issued"].CanonicalUTF8), r["request_id"].(string)
}

// assertOutstanding checks that nothing of the response was kept or installed
// and that the human was never asked to sign.
func (p *importRun) assertOutstanding(t *testing.T, requestID string) {
	t.Helper()
	outgoing, err := p.requests(t).Request(requestID)
	if err != nil || outgoing.State != awconfig.IDRequestOutstanding || outgoing.Response != "" {
		t.Fatalf("outgoing %+v (%v)", outgoing, err)
	}
	dir, err := awconfig.HumanRecordDir("example.com", p.human.ID)
	if err != nil {
		t.Fatal(err)
	}
	if installed, err := awconfig.LoadInstalledIDChain(dir); err != nil || installed != nil {
		t.Fatalf("a chain was installed: %v %v", installed, err)
	}
	if state, err := awconfig.ReadCredentialState(dir); err != nil || state.Generation != 0 || state.Marker != nil {
		t.Fatalf("a refused import published %+v (%v)", state, err)
	}
	if rec, err := awconfig.LoadHumanRecord("example.com", p.human.ID); err != nil || rec.State != awconfig.HumanPrepared || rec.RegisteredAt != "" {
		t.Fatalf("human record %+v (%v)", rec, err)
	}
	if p.prompts != 0 {
		t.Fatalf("the human was asked to sign %d times", p.prompts)
	}
}

// Import answers only an outstanding request of this requester, and verifies
// before anything is installed. No registry answers at the --registry
// origin, so the root-issued response has no current status: it is refused,
// the request stays outstanding and no chain is installed.
func TestParentImportVerifiesBeforeInstalling(t *testing.T) {
	p := newImportRun(t, "http://127.0.0.1:1")
	other := *p
	response, requestID := p.frozenOutstanding(t)
	if _, err := executeIDParentImport(context.Background(), standinghome.Home{}, response, other.input()); awid.IDCertificateErrorCode(err) != "request_binding_mismatch" {
		t.Fatalf("a response to another requester's request: %v", err)
	}
	if _, err := executeIDParentImport(context.Background(), standinghome.Home{}, response, p.input()); awid.IDCertificateErrorCode(err) != "evidence_unavailable" {
		t.Fatalf("imported without current status: %v", err)
	}
	p.assertOutstanding(t, requestID)
}

// The requester reads status from the registry its domain's _awid record
// names, as the issuer does; a --registry that contradicts it is refused.
func TestParentImportRefusesARegistryTheDomainDoesNotName(t *testing.T) {
	p := newImportRun(t, "https://registry.example.com")
	response, requestID := p.frozenOutstanding(t)
	controller := p.resolver["_awid.example.com"][0]
	p.resolver["_awid.example.com"] = []string{strings.TrimSuffix(controller, ";") + "; registry=https://registry.other.example;"}
	var typed *refusal
	if _, err := executeIDParentImport(context.Background(), standinghome.Home{}, response, p.input()); !errors.As(err, &typed) || typed.exit != 2 {
		t.Fatalf("err=%v", err)
	}
	p.assertOutstanding(t, requestID)
}

// A request already imported takes only its own exact response again.
func TestParentImportOfAnImportedRequestTakesOnlyItsResponse(t *testing.T) {
	p := newImportRun(t, "https://registry.example.com")
	response, requestID := p.frozenOutstanding(t)
	store := p.requests(t)
	outgoing, err := store.Request(requestID)
	if err != nil {
		t.Fatal(err)
	}
	outgoing.State, outgoing.Response, outgoing.Registration = awconfig.IDRequestImported, "{}", "pending"
	if err := store.Put(outgoing); err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDParentImport(context.Background(), standinghome.Home{}, response, p.input()); awid.IDCertificateErrorCode(err) != "request_binding_mismatch" {
		t.Fatalf("a different response was taken: %v", err)
	}
	if p.prompts != 0 {
		t.Fatalf("the human was asked to sign %d times", p.prompts)
	}
}

// importWorld is a real stack whose namespace root has issued a person's
// first certificate: the person was prepared by `aweb id human init` and
// requested it with `aweb id parent request --human --root-parent`; the root
// is the test-only namespace root. The _awid record names no registry, so
// the person's first import names it with --registry.
type importWorld struct {
	Stack     realStack
	Domain    string
	Resolver  awid.TXTResolver
	Keychain  *memoryKeychain
	Person    idHumanInitOutput
	Dir       string
	RequestID string
	Response  []byte
	Prompts   int
}

func newImportWorld(t *testing.T, ctx context.Context, env ...string) *importWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "", env...)
	w := &importWorld{Stack: stack, Domain: domain, Resolver: stack.TXTResolver(), Keychain: &memoryKeychain{}}
	registry, err := registrysel.Client(w.Resolver, stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	answers := []string{personPassphrase, personPassphrase}
	if w.Person, err = executeIDHumanInit(ctx, idHumanInitOptions{
		Domain: domain, HumanAtTerminal: func() error { return nil }, Keychain: w.Keychain,
		Prompt: func(string) ([]byte, error) { a := answers[0]; answers = answers[1:]; return []byte(a), nil },
	}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if w.Dir, err = awconfig.HumanRecordDir(domain, w.Person.ID); err != nil {
		t.Fatal(err)
	}
	root := newNamespaceRoot(t, domain, namespaceKey)
	inv := root.invite()
	out, raw, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: w.person(), InvitationID: inv.InvitationID, RootParent: true})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := root.receive(raw); err != nil {
		t.Fatal(err)
	}
	status, err := pinnedStatus(ctx, w.Resolver, domain, stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	subject := awid.IDChainSubject{ID: w.Person.ID, DIDKey: w.Person.DIDKey}
	if w.Response, err = root.approve(ctx, out.RequestID, status.IDChainEvidence(ctx, nil, subject, domain)); err != nil {
		t.Fatalf("the root approves: %v", err)
	}
	w.RequestID, w.Prompts = out.RequestID, 0
	return w
}

// person is the --human selection of the prepared person, at a terminal.
func (w *importWorld) person() *personSelection {
	return &personSelection{ID: w.Person.ID, Domain: w.Domain, Keychain: w.Keychain,
		Prompt:   func(string) ([]byte, error) { w.Prompts++; return []byte(personPassphrase), nil },
		Terminal: func() error { return nil }, Show: &strings.Builder{}}
}

func (w *importWorld) importAt(ctx context.Context, registry string, resolver awid.TXTResolver) (idParentImportOutput, error) {
	return executeIDParentImport(ctx, standinghome.Home{}, w.Response, idParentImportInput{Domain: w.Domain, Registry: registry, Resolver: resolver, Person: w.person()})
}

// state is the person's local records: the request record, the person's
// record and the installed chain, and the keychain's encrypted key.
type personImportState struct {
	Outgoing *awconfig.IDOutgoingRequest
	Record   *awconfig.HumanRecord
	Chain    map[string]any
	Key      []byte
}

func (w *importWorld) state(t *testing.T) personImportState {
	t.Helper()
	outgoing, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(w.Dir)}.Request(w.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, w.Person.ID)
	if err != nil {
		t.Fatal(err)
	}
	s := personImportState{Outgoing: outgoing, Record: record}
	if installed, err := awconfig.LoadInstalledIDChain(w.Dir); err != nil {
		t.Fatal(err)
	} else if installed != nil {
		s.Chain = installed.Bundle
	}
	if s.Key, err = w.Keychain.LoadHumanKey(w.Person.ID); err != nil {
		t.Fatal(err)
	}
	return s
}

// registeredKey is the person's did:aw's current key at the stack's registry,
// or "" when it is not registered.
func (w *importWorld) registeredKey(t *testing.T, ctx context.Context) string {
	t.Helper()
	client, err := registrysel.Client(w.Resolver, w.Stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := client.ResolveKeyAt(ctx, w.Stack.RegistryURL, w.Person.ID)
	if err != nil {
		return ""
	}
	return resolution.CurrentDIDKey
}

// A registration that stops after the person's did:aw is registered keeps
// the verified exact response, the installed chain, the person's key and the
// registry it chose, pinned in the still-prepared record. A retry naming
// another registry, or under an _awid record that now names another, is
// refused before any request; a retry at the chosen registry registers the
// certificate and finishes the record from the receipt.
func TestPersonImportResumesAPartialRegistrationAtItsRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newImportWorld(t, ctx, "AW_COMMAND_ID_CERTIFICATE_REFUSAL=true")
	before := w.state(t)
	response, err := awid.DecodeIDCertificateResponse(w.Response)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := w.importAt(ctx, w.Stack.RegistryURL, w.Resolver); err == nil || !strings.Contains(err.Error(), "run import again") {
		t.Fatalf("a refused certificate registration: %v", err)
	}
	partial := w.state(t)
	if partial.Outgoing.State != awconfig.IDRequestImported || partial.Outgoing.Response != string(w.Response) || partial.Outgoing.Registration != "pending" ||
		partial.Outgoing.InvitationID != before.Outgoing.InvitationID || partial.Outgoing.Request != before.Outgoing.Request {
		t.Fatalf("the verified response was not kept for the retry: %+v", partial.Outgoing)
	}
	if !reflect.DeepEqual(partial.Chain, response.Chain().Bundle()) {
		t.Fatalf("the verified chain was not installed: %v", partial.Chain)
	}
	if partial.Record.State != awconfig.HumanPrepared || partial.Record.RegisteredAt != "" || partial.Record.RegistryURL != w.Stack.RegistryURL ||
		partial.Record.StableID != w.Person.ID || partial.Record.DIDKey != w.Person.DIDKey || !bytes.Equal(partial.Key, before.Key) {
		t.Fatalf("the person was not kept, prepared and pinned to %s: %+v", w.Stack.RegistryURL, partial.Record)
	}
	if key := w.registeredKey(t, ctx); key != w.Person.DIDKey {
		t.Fatalf("the person's did:aw is registered to %q", key)
	}
	if w.Prompts != 1 {
		t.Fatalf("the person was asked %d times", w.Prompts)
	}

	var typed *refusal
	if _, err := w.importAt(ctx, "https://registry.elsewhere.test", w.Resolver); !errors.As(err, &typed) || typed.exit != 2 {
		t.Fatalf("a retry naming another registry: %v", err)
	}
	if _, err := w.importAt(ctx, "", otherRegistryRecord{resolver: w.Resolver, domain: w.Domain}); !errors.As(err, &typed) || typed.exit != 2 || !strings.Contains(err.Error(), "elsewhere.example") {
		t.Fatalf("a retry under a record naming another registry: %v", err)
	}
	if w.Prompts != 1 || !reflect.DeepEqual(w.state(t), partial) {
		t.Fatalf("a refused retry changed the person (asked %d times): %+v", w.Prompts, w.state(t))
	}

	out, err := w.importAt(ctx, "", w.Resolver)
	if err != nil {
		t.Fatalf("a retry at the chosen registry: %v", err)
	}
	done := w.state(t)
	if out.Registration != "registered" || out.RegisteredAt == "" || out.RequestID != w.RequestID || out.ID != w.Person.ID ||
		done.Outgoing.Registration != "registered" || done.Outgoing.RegisteredAt != out.RegisteredAt {
		t.Fatalf("out %+v, request %+v", out, done.Outgoing)
	}
	if done.Record.State != awconfig.HumanRegistered || done.Record.RegisteredAt != out.RegisteredAt || done.Record.RegistryURL != w.Stack.RegistryURL ||
		!reflect.DeepEqual(done.Chain, partial.Chain) || !bytes.Equal(done.Key, before.Key) {
		t.Fatalf("the person was not finished from the receipt: %+v", done.Record)
	}
}

// The registration receipt is recorded before the person's record is
// finished. When the record cannot be written then, import fails and
// leaves the person prepared; run again, it finishes the record from the
// receipt, without signing or registering anything again.
func TestPersonImportFinishesTheRecordFromTheReceipt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newImportWorld(t, ctx)
	t.Cleanup(func() { _ = os.Chmod(w.Dir, 0o700) })
	selection := w.person()
	selection.Prompt = func(string) ([]byte, error) {
		w.Prompts++
		// The person's directory, where the record is written, becomes
		// read-only once the response is installed; the request records
		// below it stay writable.
		if err := os.Chmod(w.Dir, 0o500); err != nil {
			t.Fatal(err)
		}
		return []byte(personPassphrase), nil
	}
	out, err := executeIDParentImport(ctx, standinghome.Home{}, w.Response, idParentImportInput{Domain: w.Domain, Registry: w.Stack.RegistryURL, Resolver: w.Resolver, Person: selection})
	if err == nil {
		t.Fatalf("import reported %+v with the person's record unwritten", out)
	}
	stopped := w.state(t)
	if stopped.Outgoing.Registration != "registered" || stopped.Outgoing.RegisteredAt == "" ||
		stopped.Record.State != awconfig.HumanPrepared || stopped.Record.RegistryURL != w.Stack.RegistryURL {
		t.Fatalf("request %+v, record %+v", stopped.Outgoing, stopped.Record)
	}
	if _, err := os.Stat(filepath.Join(w.Dir, "identity.yaml")); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(w.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err = w.importAt(ctx, "", w.Resolver)
	if err != nil {
		t.Fatalf("a retry after the receipt: %v", err)
	}
	done := w.state(t)
	if w.Prompts != 1 {
		t.Fatalf("the retry asked the person to sign: %d prompts", w.Prompts)
	}
	if out.Registration != "registered" || out.RegisteredAt != stopped.Outgoing.RegisteredAt ||
		done.Record.State != awconfig.HumanRegistered || done.Record.RegisteredAt != stopped.Outgoing.RegisteredAt || done.Record.RegistryURL != w.Stack.RegistryURL {
		t.Fatalf("out %+v, record %+v", out, done.Record)
	}
}
