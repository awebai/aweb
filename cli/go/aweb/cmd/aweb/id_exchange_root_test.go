package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The namespace root issues as aw's `id child --as-root --domain D` does
// (cmd/aw/id_child.go:163-188, id_create_parent.go:117-165), from the home
// that holds D's controller. The tests from aw's childHarness tests
// (cmd/aw/id_child_test.go:148-343 at 584ca030e6) are copied for the root,
// on the home instead of ~/.awid.

const rootNote = "Bob, met at the offsite"

// rootHarness is a namespace root: a home holding example.com's controller,
// pinned to registryURL, and the _awid record naming both. It is aw's
// childHarness (cmd/aw/id_child_test.go:20-64) on the home.
type rootHarness struct {
	t         *testing.T
	home      standinghome.Home
	key       ed25519.PrivateKey
	resolver  staticTXTResolver
	confirms  []string
	answer    bool
	shown     bytes.Buffer
	recipient ed25519.PrivateKey
}

func newRootHarness(t *testing.T, registryURL string) *rootHarness {
	t.Helper()
	h := &rootHarness{t: t, key: newKey(t), recipient: newKey(t)}
	root := filepath.Join(canonicalDir(t), "root")
	saveController(t, root, "example.com", h.key, registryURL)
	h.home = resolvedHome(t, root)
	h.resolver = staticTXTResolver{"_awid.example.com": {awidRecord(h.key, registryURL)}}
	return h
}

// saveController puts domain's controller in the home at root, as
// prepare-controller leaves it, pinned to registryURL.
func saveController(t *testing.T, root, domain string, key ed25519.PrivateKey, registryURL string) {
	t.Helper()
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerKey(root, domain, key); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(root, domain, &awconfig.ControllerMeta{
		Domain: domain, ControllerDID: didOf(key), RegistryURL: registryURL, CreatedAt: "2026-12-03T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
}

func awidRecord(controller ed25519.PrivateKey, registryURL string) string {
	return fmt.Sprintf("awid=v1; controller=%s; registry=%s;", didOf(controller), registryURL)
}

// asRoot is the issuer --as-root --domain example.com selects, at a terminal
// whose confirmations the harness records and answers.
func (h *rootHarness) asRoot() issuerSelection {
	return issuerSelection{Home: h.home, Root: &rootSelection{
		Domain:   "example.com",
		Terminal: func() error { return nil },
		Confirm: func(question string) (bool, error) {
			h.confirms = append(h.confirms, question)
			return h.answer, nil
		},
		Show: &h.shown,
	}}
}

func (h *rootHarness) invite(kind string) idChildInviteOutput {
	h.t.Helper()
	out, err := executeIDChildInvite(context.Background(), h.asRoot(), idChildInviteRequest{Kind: kind, Recipient: rootNote, Expires: 24 * time.Hour, Resolver: h.resolver})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// request is the recipient's signed request for the invitation, under its
// own key.
func (h *rootHarness) request(inv idChildInviteOutput) ([]byte, string) {
	h.t.Helper()
	pub := h.recipient.Public().(ed25519.PublicKey)
	requestID, err := newInvitationID()
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := awid.SignIDCertificateRequest(map[string]any{
		"v": 1, "type": "aweb.id-certificate-request", "request_id": requestID, "operation": "issue",
		"id": awid.ComputeStableID(pub), "domain": inv.Domain, "parent": inv.Parent, "kind": inv.Kind,
		"subject_key": awid.ComputeDIDKey(pub), "invitation_id": inv.InvitationID, "old_certificate": nil,
	}, awid.KeySigner(h.recipient))
	if err != nil {
		h.t.Fatal(err)
	}
	return raw, requestID
}

func (h *rootHarness) received(kind string) (idChildRequestOutput, string) {
	h.t.Helper()
	raw, requestID := h.request(h.invite(kind))
	out, err := executeIDChildReceive(context.Background(), h.asRoot(), raw, h.resolver)
	if err != nil {
		h.t.Fatal(err)
	}
	return out, requestID
}

func (h *rootHarness) approve(requestID string) ([]byte, error) {
	return executeIDChildApprove(context.Background(), h.asRoot(), requestID, h.resolver)
}

func (h *rootHarness) state(requestID string) *awid.IDInvitation {
	h.t.Helper()
	inv, err := awconfig.IDInvitationFileStore{Dir: h.storeDir(".invitations")}.InvitationForRequest(requestID)
	if err != nil || inv == nil {
		h.t.Fatalf("no invitation request %s: %v", requestID, err)
	}
	return inv
}

// storeDir is the root's store beside its key in the home.
func (h *rootHarness) storeDir(suffix string) string {
	return filepath.Join(h.home.Root, standinghome.ControllersDir, "example.com"+suffix)
}

func (h *rootHarness) invitations() int {
	h.t.Helper()
	invitations, err := awconfig.IDInvitationFileStore{Dir: h.storeDir(".invitations")}.Invitations()
	if err != nil {
		h.t.Fatal(err)
	}
	return len(invitations)
}

func (h *rootHarness) issued() int {
	h.t.Helper()
	entries, err := os.ReadDir(h.storeDir(".id-issuance"))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return len(entries)
}

// aw :148-168, the invitation in the home's controllers directory.
func TestRootInviteExportsNeitherTheRecipientNoteNorAnyKey(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	out := h.invite("human")
	exported, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exported), rootNote) || strings.Contains(formatIDChildInvite(out), rootNote) {
		t.Fatalf("the invitation exports the private note: %s", exported)
	}
	if out.Kind != "human" || out.Domain != "example.com" || out.Parent["kind"] != "namespace" || out.Parent["id"] != "example.com" {
		t.Fatalf("invitation %+v", out)
	}
	inv, err := awconfig.IDInvitationFileStore{Dir: h.storeDir(".invitations")}.Invitation(out.InvitationID)
	if err != nil || inv == nil || inv.Recipient != rootNote || inv.Mode != awid.IDInvitationSelfCustodial {
		t.Fatalf("stored invitation %+v (%v)", inv, err)
	}
}

// aw :170-202, with native's selection refusal of two issuers.
func TestRootInviteRefusesAnIncompleteInvitation(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	for name, req := range map[string]idChildInviteRequest{
		"no kind":        {Kind: "", Recipient: rootNote, Expires: time.Hour},
		"unknown kind":   {Kind: "robot", Recipient: rootNote, Expires: time.Hour},
		"no recipient":   {Kind: "human", Recipient: " ", Expires: time.Hour},
		"no expiry left": {Kind: "human", Recipient: rootNote, Expires: 0},
		"a subject":      {Kind: "agent", Recipient: rootNote, Expires: time.Hour, SubjectID: "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"},
		"two issuers":    {Kind: "human", Recipient: rootNote, Expires: time.Hour},
	} {
		req.Resolver = h.resolver
		sel := h.asRoot()
		if name == "two issuers" {
			sel.Person = &personSelection{ID: "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", Domain: "example.com"}
		}
		if _, err := executeIDChildInvite(context.Background(), sel, req); err == nil {
			t.Fatalf("%s: invited", name)
		}
	}
	if n := h.invitations(); n != 0 {
		t.Fatalf("stored %d invitations", n)
	}
	_, err := executeIDChildInvite(context.Background(), h.asRoot(), idChildInviteRequest{Kind: "agent", Recipient: rootNote, Expires: time.Hour, SubjectID: "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", Resolver: h.resolver})
	if err == nil || !strings.Contains(err.Error(), "the namespace root invites without it") {
		t.Fatalf("the root named a subject: %v", err)
	}
	h.invite("human")
}

// aw :204-225.
func TestRootReceiveBindsTheRequestAndShowsItsOwnFingerprint(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	out, requestID := h.received("human")
	want, err := awid.IDKeyFingerprint(awid.ComputeDIDKey(h.recipient.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if out.RequestID != requestID || out.State != awid.IDRequestPending || out.Fingerprint != want {
		t.Fatalf("received %+v want fingerprint %s", out, want)
	}
	listed, err := listIDChildRequests(context.Background(), h.asRoot())
	if err != nil || len(listed) != 1 || listed[0].RequestID != requestID {
		t.Fatalf("pending %+v (%v)", listed, err)
	}
	if strings.Contains(formatIDChildPending(listed), rootNote) {
		t.Fatal("pending shows the private note")
	}
}

// aw :227-249: the fingerprint the root confirms is the one of the stored
// request's own key, for the request it then approves. A no signs nothing
// and leaves the request pending and the invitation live.
func TestRootApproveOfAPersonAsksAboutTheStoredRequestsFingerprint(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	received, requestID := h.received("human")
	h.answer = false
	response, err := h.approve(requestID)
	if code := awid.IDCertificateErrorCode(err); code != "human_approval_required" || response != nil {
		t.Fatalf("code=%q err=%v", code, err)
	}
	if len(h.confirms) != 1 || !strings.Contains(h.confirms[0], received.Fingerprint) || !strings.Contains(h.confirms[0], rootNote) || !strings.HasSuffix(h.confirms[0], "[y/N] ") {
		t.Fatalf("asked %q", h.confirms)
	}
	if !strings.Contains(h.shown.String(), received.ID) || !strings.Contains(h.shown.String(), received.Fingerprint) {
		t.Fatalf("shown:\n%s", h.shown.String())
	}
	inv := h.state(requestID)
	if inv.Request.State != awid.IDRequestPending || inv.Void || h.issued() != 0 {
		t.Fatalf("state=%s void=%v issued=%d", inv.Request.State, inv.Void, h.issued())
	}
}

// aw :251-264.
func TestRootApproveOfAPersonNeedsTheRootAtTheTerminal(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	_, requestID := h.received("human")
	refusal := errors.New("this command needs a human at an interactive terminal")
	sel := h.asRoot()
	sel.Root.Terminal = func() error { return refusal }
	h.answer = true
	if response, err := executeIDChildApprove(context.Background(), sel, requestID, h.resolver); !errors.Is(err, refusal) || response != nil {
		t.Fatalf("err=%v", err)
	}
	if len(h.confirms) != 0 || h.issued() != 0 || h.state(requestID).Request.State != awid.IDRequestPending {
		t.Fatalf("confirms=%d issued=%d", len(h.confirms), h.issued())
	}
}

// aw :266-283: a confirmed approval still signs only against current
// status. No registry answers at the pinned origin (an .invalid host never
// resolves), so the root has no open epoch: nothing is signed and the
// request stays pending.
func TestRootApproveSignsNothingWithoutCurrentStatus(t *testing.T) {
	h := newRootHarness(t, "https://registry.invalid")
	_, requestID := h.received("human")
	h.answer = true
	response, err := h.approve(requestID)
	if code := awid.IDCertificateErrorCode(err); code != "evidence_unavailable" || response != nil {
		t.Fatalf("code=%q err=%v", code, err)
	}
	if h.issued() != 0 || h.state(requestID).Request.State != awid.IDRequestPending {
		t.Fatalf("issued=%d", h.issued())
	}
}

// aw :285-305.
func TestRootRefuseSignsNothingAndEndsTheRequest(t *testing.T) {
	h := newRootHarness(t, "https://registry.example.com")
	_, requestID := h.received("agent")
	if err := executeIDChildRefuse(context.Background(), h.asRoot(), requestID); err != nil {
		t.Fatal(err)
	}
	if state := h.state(requestID).Request.State; state != awid.IDRequestFailed {
		t.Fatalf("state=%s", state)
	}
	if response, err := h.approve(requestID); err == nil || response != nil {
		t.Fatal("approved a refused request")
	}
	if h.issued() != 0 {
		t.Fatal("a refused request was signed")
	}
}

// Only the namespace root invites a person: an agent issuer still invites
// agents only (aw :307-343's rule, on the native agent issuer).
func TestOnlyTheRootInvitesAPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	machineHome := resolvedHome(t, machine.Home)
	_, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "human", Recipient: rootNote, Expires: time.Hour, Resolver: machine.Stack.TXTResolver()})
	if err == nil {
		t.Fatal("an agent invited a person")
	}
}

// The root's selection reads its controller and pin only from the home, and
// checks the namespace's record names them, before anything is written.
func TestRootIssuesOnlyWithTheHomesNamedController(t *testing.T) {
	t.Run("a home without the controller", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.example.com")
		other := filepath.Join(canonicalDir(t), "other")
		if err := standinghome.WriteMarker(other); err != nil {
			t.Fatal(err)
		}
		sel := h.asRoot()
		sel.Home = resolvedHome(t, other)
		_, err := executeIDChildInvite(context.Background(), sel, idChildInviteRequest{Kind: "human", Recipient: rootNote, Expires: time.Hour, Resolver: h.resolver})
		var r *refusal
		if !errors.As(err, &r) || r.code != "controller_key_missing" {
			t.Fatalf("err=%v", err)
		}
		if _, err := os.Lstat(filepath.Join(other, standinghome.ControllersDir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused invite wrote under controllers/: %v", err)
		}
	})

	t.Run("a record naming another controller", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.example.com")
		_, requestID := h.received("agent")
		h.resolver["_awid.example.com"] = []string{awidRecord(newKey(t), "https://registry.example.com")}
		if response, err := h.approve(requestID); err == nil || response != nil {
			t.Fatalf("approved under a record naming another controller: %v", err)
		}
		if _, err := executeIDChildInvite(context.Background(), h.asRoot(), idChildInviteRequest{Kind: "agent", Recipient: rootNote, Expires: time.Hour, Resolver: h.resolver}); err == nil {
			t.Fatal("invited under a record naming another controller")
		}
		if h.issued() != 0 || h.state(requestID).Request.State != awid.IDRequestPending || h.invitations() != 1 {
			t.Fatalf("issued=%d invitations=%d", h.issued(), h.invitations())
		}
	})

	t.Run("a record that changes while the root is asked", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.example.com")
		_, requestID := h.received("human")
		sel := h.asRoot()
		sel.Root.Confirm = func(string) (bool, error) {
			h.resolver["_awid.example.com"] = []string{awidRecord(newKey(t), "https://registry.example.com")}
			return true, nil
		}
		response, err := executeIDChildApprove(context.Background(), sel, requestID, h.resolver)
		if err == nil || response != nil || !strings.Contains(err.Error(), "does not name this home's controller") {
			t.Fatalf("approved after the record changed during the prompt: %v", err)
		}
		if h.issued() != 0 || h.state(requestID).Request.State != awid.IDRequestPending {
			t.Fatalf("issued=%d", h.issued())
		}
	})
}

// rootWorld is a real stack whose namespace is registered by the controller
// a root home holds, as `aweb id team create` registers it.
func newRootWorld(t *testing.T, ctx context.Context) (createWorld, *rootHarness) {
	t.Helper()
	w := newCreateWorld(t, ctx)
	if _, err := w.registry(t).RegisterNamespaceAt(ctx, w.pin(t), w.domain, didOf(w.controller), w.controller); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	h := &rootHarness{t: t, home: resolvedHome(t, w.home), key: w.controller, recipient: newKey(t)}
	return w, h
}

// The root signs a person, at its terminal, and an agent, without asking,
// against the real registry's current status.
func TestRootSignsAPersonAndAnAgentOnTheRealRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w, h := newRootWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	sel := h.asRoot()
	sel.Root.Domain = w.domain
	h.answer = true
	for _, kind := range []string{"human", "agent"} {
		inv, err := executeIDChildInvite(ctx, sel, idChildInviteRequest{Kind: kind, Recipient: rootNote, Expires: time.Hour, Resolver: resolver})
		if err != nil {
			t.Fatal(err)
		}
		raw, requestID := h.request(inv)
		if _, err := executeIDChildReceive(ctx, sel, raw, resolver); err != nil {
			t.Fatal(err)
		}
		response, err := executeIDChildApprove(ctx, sel, requestID, resolver)
		if err != nil || response == nil {
			t.Fatalf("%s: approve: %v", kind, err)
		}
		h.recipient = newKey(t)
	}
	if len(h.confirms) != 1 {
		t.Fatalf("the root was asked %d times, want once, for the person: %q", len(h.confirms), h.confirms)
	}
	issued, err := os.ReadDir(filepath.Join(w.home, standinghome.ControllersDir, w.domain+".id-issuance"))
	if err != nil || len(issued) != 2 {
		t.Fatalf("issued %d (%v)", len(issued), err)
	}
	// The root's stores are inside controllers/, so the home still resolves.
	resolvedHome(t, w.home)
}

// A home whose controller changes while the root is asked signs nothing:
// the lock rechecks the controller the run selected.
func TestRootSignsNothingWhenTheHomesControllerChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w, h := newRootWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	sel := h.asRoot()
	sel.Root.Domain = w.domain
	inv, err := executeIDChildInvite(ctx, sel, idChildInviteRequest{Kind: "human", Recipient: rootNote, Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	raw, requestID := h.request(inv)
	if _, err := executeIDChildReceive(ctx, sel, raw, resolver); err != nil {
		t.Fatal(err)
	}
	sel.Root.Confirm = func(string) (bool, error) {
		path, err := standinghome.ControllerKeyPath(w.home, w.domain)
		if err != nil {
			return false, err
		}
		if err := os.Remove(path); err != nil {
			return false, err
		}
		return true, standinghome.SaveControllerKey(w.home, w.domain, newKey(t))
	}
	if response, err := executeIDChildApprove(ctx, sel, requestID, resolver); err == nil || response != nil {
		t.Fatalf("signed after the home's controller changed: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(w.home, standinghome.ControllersDir, w.domain+".id-issuance")); err == nil && len(entries) != 0 {
		t.Fatalf("issued %d", len(entries))
	}
}

// `aweb id child --as-root` selects one issuer: it names the namespace root
// only with --as-root, never beside --human, and only from a home that holds
// the controller. Each refusal comes before any request and writes nothing.
func TestChildAsRootSelectsOneIssuer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	dir := canonicalDir(t)
	home := filepath.Join(dir, "root")
	saveController(t, home, "example.com", newKey(t), "https://registry.example.com")
	bare := filepath.Join(dir, "bare")
	if err := standinghome.WriteMarker(bare); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		home string
		args []string
		want string
	}{
		{"--as-root beside --human", home, []string{"--as-root", "--domain", "example.com", "--human", "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", "--human-domain", "example.com"}, "choose one"},
		{"--domain without --as-root", home, []string{"--domain", "example.com"}, "use them with --as-root"},
		{"--registry without --as-root", home, []string{"--registry", "https://registry.example.com"}, "use them with --as-root"},
		{"a home without the controller", bare, []string{"--as-root", "--domain", "example.com"}, "holds no controller for example.com"},
	} {
		args := append([]string{"--identity-home", tc.home, "id", "child", "invite", "--kind", "human", "--recipient", rootNote}, tc.args...)
		run := runAweb(t, ctx, bin, dir, server.URL, nil, args...)
		if run.exit != 2 || !strings.Contains(string(run.stderr), tc.want) {
			t.Fatalf("%s: exit %d, stderr %s", tc.name, run.exit, run.stderr)
		}
	}
	for _, root := range []string{home, bare} {
		for _, store := range []string{"example.com.invitations", "example.com.id-issuance"} {
			if _, err := os.Lstat(filepath.Join(root, standinghome.ControllersDir, store)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused invite wrote %s in %s: %v", store, root, err)
			}
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("refusals made %d requests", n)
	}
}
