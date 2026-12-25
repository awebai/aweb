package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// linkService stands in for the dashboard service's POST /auth/id-link
// (Cloud custody-and-bootstrap.md §3.4 at 37b36bcc; the exchange Pilot fixed
// as r1). It records every request and answers with status and body.
type linkService struct {
	server   *httptest.Server
	origin   string
	requests []*linkRequest
	status   int
	body     string
}

type linkRequest struct {
	path   string
	header http.Header
	body   []byte
}

func newLinkService(t *testing.T) *linkService {
	t.Helper()
	s := &linkService{status: http.StatusAccepted, body: `{"code":"confirm_in_browser"}`}
	s.server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.requests = append(s.requests, &linkRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(s.status)
		_, _ = io.WriteString(rw, s.body)
	}))
	t.Cleanup(s.server.Close)
	s.origin = s.server.URL
	return s
}

const linkAccount = "6f1c2d3e-4b5a-4c6d-8e7f-90a1b2c3d4e5"
const linkAddress = "person@example.com"
const linkChallenge = "Q2hhbGxlbmdlLW9mLTMyLWJ5dGVzLWZvci10aGUtdGVzdA"

// linkCode is the code the dashboard shows, for fields.
func linkCode(t *testing.T, fields map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return "aw_link_v1_" + base64.RawURLEncoding.EncodeToString(raw)
}

func (s *linkService) code(t *testing.T) string {
	return linkCode(t, map[string]any{"v": 1, "service": s.origin, "account": linkAccount, "address": linkAddress, "challenge": linkChallenge})
}

// linkTerminal is the person at a terminal: code is what they paste, confirm
// their answer to the confirmation. It counts passphrase prompts and keeps
// every question and everything shown.
type linkTerminal struct {
	code      string
	confirm   bool
	prompts   int
	questions []string
	show      bytes.Buffer
}

func (w personWorld) linkingAt(term *linkTerminal) (*personSelection, func(string) (string, error)) {
	p := &personSelection{
		ID: w.Person.StableID, Domain: w.Domain, Keychain: w.Keychain,
		Prompt: func(string) ([]byte, error) {
			term.prompts++
			return []byte(personPassphrase), nil
		},
		Terminal: func() error { return nil },
		Confirm: func(question string) (bool, error) {
			term.questions = append(term.questions, question)
			return term.confirm, nil
		},
		Show: &term.show,
	}
	read := func(question string) (string, error) {
		term.questions = append(term.questions, question)
		return term.code, nil
	}
	return p, read
}

// The person proposes their registered ID to the dashboard account whose
// code they paste: after confirming the service, account and address they
// see, their current key signs one v2 identity request to the code's
// service, whose audience is that service and whose body is exactly the
// account, address and challenge. The service records a candidate, and the
// person is told to confirm it in the browser that asked: nothing is linked
// yet. Their key is unlocked once, and the challenge is never shown.
func TestPersonProposesTheirIDToADashboardAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	service := newLinkService(t)
	service.status, service.body = http.StatusAccepted, `{"code":"confirm_in_browser"}`
	term := &linkTerminal{code: service.code(t), confirm: true}
	p, read := w.linkingAt(term)
	sentAsAweb(t)

	out, err := executePersonIDLink(ctx, p, read, w.Resolver)
	if err != nil {
		t.Fatalf("link: %v", err)
	}
	want := idLinkOutput{Status: "pending", Service: service.origin, Account: linkAccount, Address: linkAddress, DIDAW: w.Person.StableID}
	if out != want {
		t.Fatalf("link answered %+v, want %+v", out, want)
	}
	if text := formatIDLink(out); !strings.Contains(text, "confirm it in the dashboard") || !strings.Contains(text, "Nothing is linked yet") || strings.HasPrefix(text, "Linked") {
		t.Fatalf("the person was not told to confirm in the browser: %q", text)
	}
	if term.prompts != 1 || len(service.requests) != 1 {
		t.Fatalf("prompts %d, requests %d; want one unlock and one request", term.prompts, len(service.requests))
	}
	confirmation := term.questions[len(term.questions)-1]
	for _, shown := range []string{service.origin, linkAccount, linkAddress, w.Person.StableID} {
		if !strings.Contains(confirmation, shown) {
			t.Fatalf("the confirmation does not show %q: %q", shown, confirmation)
		}
	}
	if !strings.Contains(term.show.String(), "Sign as "+w.Person.StableID) {
		t.Fatalf("the person was not told what they sign: %q", term.show.String())
	}
	if strings.Contains(term.show.String()+strings.Join(term.questions, ""), linkChallenge) {
		t.Fatal("the challenge was shown")
	}

	got := service.requests[0]
	if got.path != "/auth/id-link" {
		t.Fatalf("posted to %s", got.path)
	}
	if agent := got.header.Get("User-Agent"); agent != userAgent("aweb") {
		t.Fatalf("the link was sent as %q", agent)
	}
	wantBody := `{"account":"` + linkAccount + `","address":"` + linkAddress + `","challenge":"` + linkChallenge + `"}`
	if string(got.body) != wantBody {
		t.Fatalf("body %s, want exactly %s", got.body, wantBody)
	}
	if got.header.Get("X-AWEB-DID-AW") != w.Person.StableID || got.header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", got.header)
	}
	// The v2 identity envelope (docs/aweb-sot.md §Request authentication),
	// signed by the person's current key.
	payload, err := base64.RawURLEncoding.DecodeString(got.header.Get("X-AWEB-Signed-Payload"))
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(got.body)
	wantEnvelope := map[string]any{
		"v": float64(2), "aud": service.origin, "method": "POST", "path": "/auth/id-link",
		"body_sha256": hex.EncodeToString(sum[:]), "timestamp": got.header.Get("X-AWEB-Timestamp"), "did_aw": w.Person.StableID,
	}
	if !reflect.DeepEqual(envelope, wantEnvelope) {
		t.Fatalf("signed envelope %v, want %v", envelope, wantEnvelope)
	}
	fields := strings.Fields(got.header.Get("Authorization"))
	if len(fields) != 3 || fields[0] != "DIDKey" || fields[1] != w.Person.DIDKey {
		t.Fatalf("Authorization %q", got.header.Get("Authorization"))
	}
	public, err := awid.ExtractPublicKey(w.Person.DIDKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signaturewire.DecodeStd(fields[2])
	if err != nil || !signaturewire.Verify(signaturewire.Proof{PublicKey: public, Payload: payload, Signature: signature}) {
		t.Fatal("the request is not signed by the person's current key")
	}
	// The person's public chain, as their connect and mail present it.
	dir, err := awconfig.HumanRecordDir(w.Domain, w.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil {
		t.Fatal(err)
	}
	presented, err := awid.DecodeIDChainHeader(got.header.Get("X-AWID-ID-Chain"))
	if err != nil || chain == nil || !reflect.DeepEqual(presented, chain.Bundle) {
		t.Fatalf("presented chain %v (%v), want the record's", presented, err)
	}
}

// A code that is not exactly the dashboard's is refused before the person is
// asked anything, their key is unlocked or the service is contacted.
func TestPersonLinkRefusesACodeThatIsNotTheDashboards(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	service := newLinkService(t)
	good := func() map[string]any {
		return map[string]any{"v": 1, "service": service.origin, "account": linkAccount, "address": linkAddress, "challenge": linkChallenge}
	}
	with := func(name string, value any) string {
		fields := good()
		if value == nil {
			delete(fields, name)
		} else {
			fields[name] = value
		}
		return linkCode(t, fields)
	}
	raw, _ := json.Marshal(good())
	cases := map[string]string{
		"empty":                  "",
		"another prefix":         "aw_link_v2_" + base64.RawURLEncoding.EncodeToString(raw),
		"padded base64url":       "aw_link_v1_" + base64.URLEncoding.EncodeToString(append(raw, ' ')),
		"standard base64":        "aw_link_v1_" + strings.NewReplacer("-", "+", "_", "/").Replace(base64.RawURLEncoding.EncodeToString(raw)) + "+/",
		"not JSON":               "aw_link_v1_" + base64.RawURLEncoding.EncodeToString([]byte("account")),
		"another version":        with("v", 2),
		"no account":             with("account", nil),
		"no address":             with("address", nil),
		"no challenge":           with("challenge", nil),
		"an empty challenge":     with("challenge", ""),
		"an extra field":         with("team", "crew"),
		"a service with a path":  with("service", service.origin+"/auth"),
		"plain http elsewhere":   with("service", "http://dashboard.example.com"),
		"a service with a query": with("service", service.origin+"?next=x"),
		"longer than any code":   with("address", strings.Repeat("a", idLinkCodeMaxBytes)+"@example.com"),
		"a control character":    with("address", "person@example.com\x1b[2J"),
		"a duplicate service": "aw_link_v1_" + base64.RawURLEncoding.EncodeToString([]byte(
			`{"v":1,"service":"https://elsewhere.example","account":"`+linkAccount+`","address":"`+linkAddress+`","challenge":"`+linkChallenge+`","service":"`+service.origin+`"}`)),
		"trailing data": "aw_link_v1_" + base64.RawURLEncoding.EncodeToString(append(raw, []byte(` {}`)...)),
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			term := &linkTerminal{code: code, confirm: true}
			p, read := w.linkingAt(term)
			before := len(service.requests)
			_, err := executePersonIDLink(ctx, p, read, w.Resolver)
			var r *refusal
			if !errors.As(err, &r) || r.code != "link_code_invalid" {
				t.Fatalf("%s: %v, want link_code_invalid", name, err)
			}
			if term.prompts != 0 || len(term.questions) != 1 || len(service.requests) != before {
				t.Fatalf("prompts %d, questions %d, requests %d; want only the code asked for", term.prompts, len(term.questions), len(service.requests)-before)
			}
		})
	}
}

// The valid neighbour of the refused codes: exactly the dashboard's fields,
// with an address in printable Unicode, is proposed.
func TestPersonLinkAcceptsAPrintableUnicodeAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	service := newLinkService(t)
	address := "pérsona@example.com"
	term := &linkTerminal{code: linkCode(t, map[string]any{"v": 1, "service": service.origin, "account": linkAccount, "address": address, "challenge": linkChallenge}), confirm: true}
	p, read := w.linkingAt(term)
	out, err := executePersonIDLink(ctx, p, read, w.Resolver)
	if err != nil || out.Status != "pending" || out.Address != address {
		t.Fatalf("a Unicode address: %+v, %v", out, err)
	}
	if len(service.requests) != 1 || !strings.Contains(string(service.requests[0].body), address) {
		t.Fatalf("requests %d", len(service.requests))
	}
}

// Nothing is unlocked, signed or sent until the person confirms what they
// see; a person not at a terminal is refused before the code is asked for,
// and a person whose ID is no longer current before they are asked to
// confirm.
func TestPersonLinkNeedsTheConfirmationOfACurrentPersonAtATerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)

	t.Run("declined", func(t *testing.T) {
		service := newLinkService(t)
		term := &linkTerminal{code: service.code(t), confirm: false}
		p, read := w.linkingAt(term)
		_, err := executePersonIDLink(ctx, p, read, w.Resolver)
		var r *refusal
		if !errors.As(err, &r) || r.code != "link_not_confirmed" {
			t.Fatalf("declined: %v", err)
		}
		if term.prompts != 0 || len(service.requests) != 0 {
			t.Fatalf("prompts %d, requests %d after a declined link", term.prompts, len(service.requests))
		}
	})

	t.Run("not at a terminal", func(t *testing.T) {
		service := newLinkService(t)
		term := &linkTerminal{code: service.code(t), confirm: true}
		p, read := w.linkingAt(term)
		p.Terminal = func() error { return &awid.IDCertificateError{Code: "human_approval_required"} }
		if _, err := executePersonIDLink(ctx, p, read, w.Resolver); err == nil || !strings.Contains(err.Error(), "human_approval_required") {
			t.Fatalf("no terminal: %v", err)
		}
		if len(term.questions) != 0 || term.prompts != 0 || len(service.requests) != 0 {
			t.Fatalf("questions %d, prompts %d, requests %d without a terminal", len(term.questions), term.prompts, len(service.requests))
		}
	})

	// Last: it revokes the world's person.
	t.Run("a person whose ID certificate is revoked", func(t *testing.T) {
		dir, err := awconfig.HumanRecordDir(w.Domain, w.Person.StableID)
		if err != nil {
			t.Fatal(err)
		}
		installed, err := awconfig.LoadInstalledIDChain(dir)
		if err != nil || installed == nil {
			t.Fatalf("the person's chain: %v", err)
		}
		head := leafIDOfChain(t, installed.Bundle)
		registry := awid.NewAWIDRegistryClient(nil, w.Resolver)
		if err := registry.Resolver.TrustRegistryOrigin(w.Stack.RegistryURL); err != nil {
			t.Fatal(err)
		}
		if _, err := registry.RevokeIDCertificateAt(ctx, w.Stack.RegistryURL, w.Domain, w.Person.StableID, awid.KeySigner(w.NamespaceKey), &head, nil); err != nil {
			t.Fatalf("revoke the person: %v", err)
		}
		service := newLinkService(t)
		term := &linkTerminal{code: service.code(t), confirm: true}
		p, read := w.linkingAt(term)
		if _, err := executePersonIDLink(ctx, p, read, w.Resolver); err == nil || !strings.Contains(err.Error(), "is not current") {
			t.Fatalf("a revoked person: %v", err)
		}
		if len(term.questions) != 1 || term.prompts != 0 || len(service.requests) != 0 {
			t.Fatalf("questions %d, prompts %d, requests %d for a revoked person", len(term.questions), term.prompts, len(service.requests))
		}
	})
}

// Each refusal the service answers is the person's to read, by its code, and
// the command fails; nothing else in the answer is printed. A redirect is not
// followed.
func TestPersonLinkReportsTheServicesRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	service := newLinkService(t)
	cases := []struct {
		status int
		code   string
		says   string
	}{
		{http.StatusBadRequest, "malformed", "malformed"},
		{http.StatusUnauthorized, "request_unauthenticated", "did not accept the signature"},
		{http.StatusForbidden, "not_a_person", "as a current person"},
		{http.StatusNotFound, "challenge_unknown", "ask the dashboard for a new code"},
		{http.StatusConflict, "id_linked_elsewhere", "another account"},
		{http.StatusServiceUnavailable, "evidence_unavailable", "try again"},
	}
	for _, c := range cases {
		t.Run(c.code, func(t *testing.T) {
			service.status, service.body = c.status, `{"code":"`+c.code+`"}`
			term := &linkTerminal{code: service.code(t), confirm: true}
			p, read := w.linkingAt(term)
			_, err := executePersonIDLink(ctx, p, read, w.Resolver)
			var r *refusal
			if !errors.As(err, &r) || r.code != c.code || !strings.Contains(r.message, c.says) {
				t.Fatalf("status %d: %v, want %s saying %q", c.status, err, c.code, c.says)
			}
		})
	}

	t.Run("an unknown answer", func(t *testing.T) {
		service.status, service.body = http.StatusInternalServerError, `{"code":"`+linkChallenge+`"}`
		term := &linkTerminal{code: service.code(t), confirm: true}
		p, read := w.linkingAt(term)
		_, err := executePersonIDLink(ctx, p, read, w.Resolver)
		var r *refusal
		if !errors.As(err, &r) || r.code != "link_failed" || !strings.Contains(r.message, "500") || strings.Contains(r.message, linkChallenge) {
			t.Fatalf("500: %v", err)
		}
	})

	t.Run("a redirect", func(t *testing.T) {
		before := len(service.requests)
		service.status, service.body = http.StatusTemporaryRedirect, ""
		term := &linkTerminal{code: service.code(t), confirm: true}
		p, read := w.linkingAt(term)
		if _, err := executePersonIDLink(ctx, p, read, w.Resolver); err == nil {
			t.Fatal("a redirect was taken as a link")
		}
		if len(service.requests) != before+1 {
			t.Fatalf("requests %d after a redirect, want one", len(service.requests)-before)
		}
	})

	// Only the browser links; an answer that claims a link, or a 202 that
	// is not exactly confirm_in_browser, is not a recorded candidate.
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"a 200 claiming a link":        {http.StatusOK, `{"link_id":"link-1","account":"` + linkAccount + `","did_aw":"` + w.Person.StableID + `"}`},
		"a 202 with another code":      {http.StatusAccepted, `{"code":"linked"}`},
		"a 202 with an extra field":    {http.StatusAccepted, `{"code":"confirm_in_browser","link_id":"link-1"}`},
		"a 202 with a second document": {http.StatusAccepted, `{"code":"confirm_in_browser"}{"code":"linked"}`},
		"a 202 with trailing text":     {http.StatusAccepted, `{"code":"confirm_in_browser"} linked`},
		"a 202 with another key case":  {http.StatusAccepted, `{"CODE":"confirm_in_browser"}`},
		"a 202 with a duplicate code":  {http.StatusAccepted, `{"code":"linked","code":"confirm_in_browser"}`},
		"a 404 with another key case":  {http.StatusNotFound, `{"Code":"challenge_unknown"}`},
	} {
		t.Run(name, func(t *testing.T) {
			service.status, service.body = answer.status, answer.body
			term := &linkTerminal{code: service.code(t), confirm: true}
			p, read := w.linkingAt(term)
			_, err := executePersonIDLink(ctx, p, read, w.Resolver)
			var r *refusal
			if !errors.As(err, &r) || r.code != "link_failed" {
				t.Fatalf("%s: %v, want link_failed", name, err)
			}
		})
	}
}

// The command takes no code argument: a code given on the command line is
// refused before anything is read.
func TestPersonLinkTakesNoCodeOnTheCommandLine(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "human", "link", "aw_link_v1_e30", "--human", "did:aw:x", "--human-domain", "example.com"}, &stdout, &stderr)
	if exit == 0 || !strings.Contains(stderr.String()+stdout.String(), "unknown command") && !strings.Contains(stderr.String()+stdout.String(), "accepts 0 arg") {
		t.Fatalf("exit %d: %s %s", exit, stdout.String(), stderr.String())
	}
}
