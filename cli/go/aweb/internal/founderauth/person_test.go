//go:build !windows

package founderauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

type dnsRecords map[string][]string

func (d dnsRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := d[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

// retainRequest gives p the request for its own ID that the organisation at
// domain was sent.
func retainRequest(t *testing.T, p *Profile, domain string) {
	t.Helper()
	p.state.Domain = domain
	raw, err := awid.SignIDCertificateRequest(map[string]any{"v": 1, "type": "aweb.id-certificate-request", "request_id": "20000000-0000-4000-8000-000000000001", "operation": "issue", "id": p.state.ID, "domain": p.state.Domain, "parent": map[string]any{"kind": "namespace", "id": p.state.Domain}, "kind": "human", "subject_key": p.state.Key, "invitation_id": "10000000-0000-4000-8000-000000000001", "old_certificate": nil}, awid.KeySigner(p.key))
	if err != nil {
		t.Fatal(err)
	}
	p.state.Request = raw
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
}
func responseBytes(t *testing.T, p *Profile, requestID string) []byte {
	t.Helper()
	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	fields := map[string]any{"v": 1, "type": "aweb.id-certificate", "id": p.state.ID, "domain": p.state.Domain, "parent": map[string]any{"kind": "namespace", "id": p.state.Domain}, "kind": "human", "issuer_key": awid.ComputeDIDKey(pub), "issued_at": "2026-01-01T00:00:00Z"}
	payload, err := awid.IDCertificateSigningBytes(fields)
	if err != nil {
		t.Fatal(err)
	}
	chain := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{map[string]any{"certificate": fields, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))}}}
	raw, err := awid.EncodeIDCertificateResponse(requestID, chain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The request for a sign-in's own ID is signed once, for the organisation it
// founds first, and every retry is the same bytes; it is dropped only while
// no organisation has answered it. The response is bound to that request
// and, once retained, to its own bytes.
func TestFounderRequestIsSignedOnceAndItsResponseIsBound(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.checkRequest(); err == nil {
		t.Fatal("a sign-in with no ID has a request for one")
	}
	if p.Selection().ID != "" || p.Selection().Domain != "" {
		t.Fatalf("a sign-in alone names a person: %+v", p.Selection())
	}
	if err := p.founderRequest(t.Context(), "taken.example.com"); err != nil {
		t.Fatal(err)
	}
	// The name was taken: the request is forgotten, and the next names
	// another organisation.
	if err := p.forgetFounderRequest(); err != nil || p.state.Domain != "" || len(p.state.Request) != 0 {
		t.Fatalf("the unanswered request was kept: %q, %v", p.state.Domain, err)
	}
	if err := p.founderRequest(t.Context(), "acme.example.com"); err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), p.state.Request...)
	request, err := p.checkRequest()
	if err != nil || request.ID() != p.ID() || request.SubjectKey() != p.Key() || request.Domain() != "acme.example.com" {
		t.Fatalf("the request is not for this sign-in's key under the organisation: %v", err)
	}
	if err := p.founderRequest(t.Context(), "acme.example.com"); err != nil || string(p.state.Request) != string(original) {
		t.Fatalf("a retry signed another request: %v", err)
	}
	var refused *Error
	if err := p.founderRequest(t.Context(), "other.example.com"); !errors.As(err, &refused) || refused.Code != "founding_another_organisation" || string(p.state.Request) != string(original) {
		t.Fatalf("a second organisation replaced the request: %v", err)
	}

	response := responseBytes(t, p, request.RequestID())
	decoded, err := awid.DecodeIDCertificateResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	// Correlation is locally joined; it is not a signature over the transaction.
	crossed, err := awid.EncodeIDCertificateResponse("30000000-0000-4000-8000-000000000001", decoded.Chain().Bundle())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.acceptResponse(crossed); !errors.As(err, &refused) || refused.Code != "response_binding_conflict" || len(p.state.Response) != 0 {
		t.Fatalf("a response to another request was accepted: %v", err)
	}
	if err := p.acceptResponse(response); err != nil {
		t.Fatal(err)
	}
	if err := p.acceptResponse(responseBytes(t, p, request.RequestID())); !errors.As(err, &refused) || refused.Code != "response_bytes_conflict" || string(p.state.Response) != string(response) {
		t.Fatalf("other bytes replaced the retained response: %v", err)
	}
	// Receiving the response is neither registration nor a person, and an
	// answered request is never forgotten.
	if p.state.Registered || p.state.Person != nil || p.Selection().ID != "" {
		t.Fatal("receiving the response claimed a registered person")
	}
	if err := p.forgetFounderRequest(); err != nil || p.state.Domain != "acme.example.com" || string(p.state.Request) != string(original) {
		t.Fatalf("an answered request was forgotten: %v", err)
	}
}

// An account whose person the service holds has no use for an ID asked for
// here: a request no organisation answered gives way to that person, as when
// the instruction never arrived and they made their organisation in the
// browser. An ID an organisation issued to this sign-in's key does not.
func TestAnUnansweredFounderRequestGivesWayToTheAccountsPerson(t *testing.T) {
	held := &Person{ID: "did:aw:held", Key: "did:key:held", Custody: CustodyService, Domain: "browser.example.com"}
	for name, tc := range map[string]struct{ issued, registered bool }{
		"unanswered": {}, "issued": {issued: true}, "registered": {issued: true, registered: true},
	} {
		t.Run(name, func(t *testing.T) {
			o := testOptions(t, "https://cloud.example.test")
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.founderRequest(t.Context(), "acme.example.com"); err != nil {
				t.Fatal(err)
			}
			if tc.issued {
				request, err := p.checkRequest()
				if err != nil {
					t.Fatal(err)
				}
				if err := p.acceptResponse(responseBytes(t, p, request.RequestID())); err != nil {
					t.Fatal(err)
				}
			}
			p.state.Registered = tc.registered
			original := string(p.state.Request)
			session := answer(o.Origin)
			session.Person = held
			err = p.accept(session)
			if tc.issued {
				if !isCode(err, "person_binding_conflict") || p.state.Person != nil || p.state.Domain != "acme.example.com" || string(p.state.Request) != original {
					t.Fatalf("the ID issued here gave way: %v, %+v", err, p.state.Person)
				}
				return
			}
			if err != nil || len(p.state.Request) != 0 || p.Selection().ID != held.ID || p.Selection().Domain != held.Domain {
				t.Fatalf("the account's person was refused: %v, %+v", err, p.Selection())
			}
		})
	}
}

func TestReopenedProfilePreservesTheStrictOriginalChain(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	retainRequest(t, p, "acme.aweb.ai")
	request, err := p.checkRequest()
	if err != nil {
		t.Fatal(err)
	}
	response := responseBytes(t, p, request.RequestID())
	if err := p.acceptResponse(response); err != nil {
		t.Fatal(err)
	}
	before, err := awid.EncodeIDChainHeader(p.state.Chain)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	p, err = OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Status, organisation creation and the selected signer read this chain
	// directly; they must not need another enroll to repair JSON number types.
	chain, err := awid.IDChainFromBundle(p.state.Chain)
	if err != nil {
		t.Fatal("reopening invalidated the retained original:", err)
	}
	after, err := awid.EncodeIDChainHeader(chain.Bundle())
	if err != nil || before != after || string(p.state.Response) != string(response) {
		t.Fatal("reopening changed the original chain/response")
	}
}
func TestHostedCustodyHomeIsExcludedBeforeKeyCreation(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	o := testOptions(t, "https://cloud.example.test")
	o.Home = filepath.Join(repo, "private-login")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	for _, name := range []string{"signing.key", "login.json", "login.lock"} {
		if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", filepath.Join("private-login", name)).Run(); err != nil {
			t.Fatalf("custody is visible to git: %s", name)
		}
	}
	before, err := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if err != nil {
		t.Fatal(err)
	}
	o.Registry = "https://crossed.example.test"
	if p, err := Open(o); err == nil {
		p.Close()
		t.Fatal("reopening changed the original pin")
	}
	after, _ := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if string(before) != string(after) {
		t.Fatal("crossed selection overwrote state")
	}
}

func TestOpenExistingDoesNotPrepareAnAbsentIdentity(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	if p, err := OpenExisting(o); err == nil {
		p.Close()
		t.Fatal("missing state was prepared by a read/logout operation")
	}
	if _, err := os.Stat(o.Home); !os.IsNotExist(err) {
		t.Fatalf("read operation created custody: %v", err)
	}
}
