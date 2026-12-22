package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// heldPersonService stands in for the hosted service of a person who signed up in
// the browser: it holds the person's key, and signs their machine's parent
// certificate once the person approves this exact machine in the browser
// (aweb-aeie; docs/design/oats-machine-identity.md §3.2). Its signing side
// is aweb's own (invite, receive, approve), with the person's key, so the
// certificate is the contract's own and the client registers it at the real
// stack registry itself. The wire is the one agreed with the service
// (machine/prepare, machine/issue).
type heldPersonService struct {
	t        *testing.T
	person   personWorld
	origin   string
	resolver awid.TXTResolver
	mu       sync.Mutex
	scopes   []any
	// invitation, request and approved are the one machine request of the
	// session, as the service keeps it.
	invitation string
	request    string
	key        string
	reads      int
	approvals  int
	// fingerprint, when set, is what the service says the key's fingerprint
	// is, in place of the request's.
	fingerprint string
}

const heldApproveURL = "https://dashboard.example.test/machines/approve/7f3a"

func (h *heldPersonService) signer() issuerSelection {
	p := &personSelection{ID: h.person.Person.StableID, Domain: h.person.Domain, Show: io.Discard,
		Keychain: h.person.Keychain,
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		// The person's click in the browser.
		Confirm: func(string) (bool, error) { return true, nil },
	}
	return issuerSelection{Person: p}
}

func (h *heldPersonService) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	sessionPath := "/api/v1/cli/sessions/" + hostedIssuerSession
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	pending := func() {
		fingerprint := h.fingerprint
		if fingerprint == "" {
			fingerprint, _ = awid.IDKeyFingerprint(h.key)
		}
		reply(http.StatusAccepted, map[string]any{"state": "pending", "approve_url": heldApproveURL, "key_fingerprint": fingerprint, "expires_at": later})
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/cli/sign-in/start":
		var body struct {
			Scopes []any `json:"scopes"`
		}
		_ = json.Unmarshal(raw, &body)
		h.scopes = body.Scopes
		reply(http.StatusAccepted, map[string]any{"attempt_id": hostedIssuerAttempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": h.person.Domain})
	case "POST /api/v1/cli/sign-in/complete", "GET " + sessionPath:
		reply(http.StatusOK, map[string]any{
			"session": map[string]any{"session_id": hostedIssuerSession, "account_id": hostedIssuerAccount, "scopes": h.scopes, "audience": h.origin, "expires_at": later, "idle_expires_at": later},
			"person":  map[string]any{"did_aw": h.person.Person.StableID, "did_key": h.person.Person.DIDKey, "custody": "service"},
		})
	case "POST " + sessionPath + "/person/prepare":
		reply(http.StatusConflict, map[string]any{"code": "account_has_id"})
	case "POST " + sessionPath + "/machine/prepare":
		var body struct {
			ID  string `json:"subject_did_aw"`
			Key string `json:"subject_did_key"`
		}
		_ = json.Unmarshal(raw, &body)
		if h.invitation == "" {
			made, err := executeIDChildInvite(r.Context(), h.signer(), idChildInviteRequest{Kind: "agent", Recipient: body.ID, SubjectID: body.ID, SubjectKey: body.Key, Expires: time.Hour, Resolver: h.resolver})
			if err != nil {
				h.t.Errorf("the service invites the machine: %v", err)
				reply(http.StatusConflict, map[string]any{"code": "invitation_subject_mismatch"})
				return
			}
			h.invitation, h.key = made.InvitationID, body.Key
		}
		reply(http.StatusOK, map[string]any{"invitation": map[string]any{
			"invitation_id": h.invitation, "parent": map[string]any{"kind": "identity", "id": h.person.Person.StableID},
			"domain": h.person.Domain, "kind": "agent", "recipient": map[string]any{"did_aw": body.ID, "did_key": h.key}, "expires_at": later,
		}, "registry_origin": h.person.Person.RegistryURL})
	case "POST " + sessionPath + "/machine/issue":
		var body struct {
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		request, err := base64.RawURLEncoding.DecodeString(body.Request)
		if err != nil {
			reply(http.StatusBadRequest, map[string]any{"code": "malformed"})
			return
		}
		if h.request == "" {
			received, err := executeIDChildReceive(r.Context(), h.signer(), request, h.resolver)
			if err != nil {
				h.t.Errorf("the service receives the machine's request: %v", err)
				reply(http.StatusConflict, map[string]any{"code": "invitation_subject_mismatch"})
				return
			}
			h.request = received.RequestID
		}
		pending()
	case "GET " + sessionPath + "/machine/issue":
		h.reads++
		// The person approves in the browser between the first read and
		// the second.
		if h.reads < 2 || h.fingerprint != "" {
			pending()
			return
		}
		response, _, err := approveIDChild(r.Context(), h.signer(), h.request, h.resolver, nil)
		if err != nil {
			h.t.Errorf("the service signs the machine: %v", err)
			reply(http.StatusConflict, map[string]any{"code": "approval_refused"})
			return
		}
		h.approvals++
		reply(http.StatusOK, map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(response)})
	default:
		h.t.Errorf("unexpected request to the service %s %s", r.Method, r.URL.Path)
		reply(http.StatusInternalServerError, nil)
	}
}

// signInHeld signs the held person in, as aweb auth login does for an ID
// whose key the service holds, and returns the selection it leaves.
func signInHeld(t *testing.T, ctx context.Context, h *heldPersonService) personlocal.Selection {
	t.Helper()
	peer := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(peer.Close)
	h.origin = peer.URL
	p, err := founderauth.Open(founderauth.Options{Origin: peer.URL, Address: "bea@example.test", Home: filepath.Join(canonicalDir(t), "sign-in"),
		Registry: h.person.Person.RegistryURL, IssuerDomain: h.person.Domain, Resolver: h.resolver, Client: peer.Client()})
	if err != nil {
		t.Fatalf("open the sign-in: %v", err)
	}
	defer p.Close()
	if err := p.LoginSession(ctx, func(context.Context) (string, error) { return "68195342", nil }); err != nil {
		t.Fatalf("the sign-in of a person whose key the service holds: %v", err)
	}
	signedIn, err := p.Finish(ctx, nil)
	if err != nil || signedIn.Status != "registered" || signedIn.ID != h.person.Person.StableID {
		t.Fatalf("finish the sign-in: %+v, %v", signedIn, err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != h.person.Person.StableID || selection.Domain != h.person.Domain {
		t.Fatalf("the selection a held sign-in leaves: %+v, %v", selection, err)
	}
	return selection
}

// A person who signed up in the browser, whose key the service holds, signs
// in and adds this machine: the machine makes its own key, the person
// approves it in the browser against the fingerprint the terminal shows, and
// the service's signature makes the machine theirs. Nothing on the machine
// holds the person's key (aweb-aeie).
func TestAPersonWhoseKeyTheServiceHoldsAddsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	h := &heldPersonService{t: t, person: w.person, resolver: resolver}
	selection := signInHeld(t, ctx, h)
	if !strings.Contains(strings.Join(func() []string {
		out := []string{}
		for _, s := range h.scopes {
			out = append(out, s.(string))
		}
		return out
	}(), " "), "cli.machine_add") {
		t.Fatalf("the sign-in asks for scopes %v, without cli.machine_add", h.scopes)
	}

	var shown bytes.Buffer
	out, err := executeHeldMachineAdd(ctx, selection, resolver, &shown, 10*time.Millisecond)
	if err != nil || out.Status != "added" || out.HumanID != h.person.Person.StableID {
		t.Fatalf("add the machine of a held person: %+v, %v\n%s", out, err, shown.String())
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != out.ID || who.HumanID == nil || *who.HumanID != h.person.Person.StableID {
		t.Fatalf("the machine is %+v (%v), want its person %s", who, err, h.person.Person.StableID)
	}
	fingerprint, err := awid.IDKeyFingerprint(h.key)
	if err != nil {
		t.Fatal(err)
	}
	want := "To add this machine, approve it in your browser:\n  " + heldApproveURL + "\nCheck that the page shows this key: " + fingerprint + "\nWaiting for your approval…\n"
	if shown.String() != want || h.approvals != 1 {
		t.Fatalf("the add showed %q (approved %d times), want %q", shown.String(), h.approvals, want)
	}
	again, err := executeHeldMachineAdd(ctx, selection, resolver, &bytes.Buffer{}, 10*time.Millisecond)
	if err != nil || again.Status != "already_added" || again.ID != out.ID || h.approvals != 1 {
		t.Fatalf("add again: %+v, %v", again, err)
	}
}

// The terminal's fingerprint is the machine's own key's; a service that names
// another one is refused before the person is asked to approve anything.
func TestAHeldMachineAddRefusesAServiceFingerprintThatIsNotTheMachines(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	h := &heldPersonService{t: t, person: w.person, resolver: resolver, fingerprint: "00000000-00000000-00000000-00000000"}
	selection := signInHeld(t, ctx, h)
	var shown bytes.Buffer
	var not *refusal
	if out, err := executeHeldMachineAdd(ctx, selection, resolver, &shown, 10*time.Millisecond); !errors.As(err, &not) || not.code != "machine_fingerprint_mismatch" {
		t.Fatalf("a service naming another key: %+v, %v", out, err)
	}
	if strings.Contains(shown.String(), heldApproveURL) || h.approvals != 0 {
		t.Fatalf("the person was sent to approve: %q (approved %d)", shown.String(), h.approvals)
	}
}
