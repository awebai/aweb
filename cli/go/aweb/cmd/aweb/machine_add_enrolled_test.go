package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/creack/pty"
)

// enrolmentSecret is the one-time secret the service placed on the rented
// machine of these tests.
// enrolmentSecret is in the alphabet of a secret and of a refusal code, so a
// service that answers with it as its code would be repeated by a client
// that passes codes on.
const enrolmentSecret = "for_this_machine_only_one_use_0123456789abc"

// machineEnrolmentService stands in for the hosted service that rents a
// machine to a person whose key it holds (aweb-aein.4): it placed a one-time
// secret on the machine, fixes the invitation's recipient at the secret's
// single presentation, and its custody signs the machine's parent certificate
// with nobody approving. Its signing side is heldPersonService's, which is
// aweb's own. The wire is the enrolment service's interface
// (docs/design/oats-machine-identity.md §3.2.1).
type machineEnrolmentService struct {
	held *heldPersonService
	mu   sync.Mutex
	// first is when the machine's first call arrived. presented is each
	// secret a prepare carried, and requests each issue.
	first     time.Time
	presented []string
	requests  [][]byte
	// waits is how many issues answer pending before the custody signs.
	waits int
	// refuse, when it answers true for a path, has written the service's
	// answer for it.
	refuse func(path string, raw []byte, reply func(int, any)) bool
	// recipient, when set, is the key the service's invitation names in
	// place of the machine's.
	recipient string
	// expired makes a pending answer one whose time has run out.
	expired bool
	// stall makes a call refuse takes wait, unanswered, until its caller
	// gives it up.
	stall bool
	// never makes every answer pending, each with a later time than the
	// last.
	never bool
	// slow says the machine asking it waits a minute between its asks.
	slow bool
}

func newMachineEnrolmentService(t *testing.T, w foundedWorld) (*machineEnrolmentService, string) {
	t.Helper()
	// Nobody is signed in on a rented machine.
	selected, err := awconfig.PathInUserState("selected-person", "selected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(selected); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	s := &machineEnrolmentService{held: &heldPersonService{t: t, person: w.person, resolver: w.stack.TXTResolver(),
		invitations: awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "service-invitations")},
		issuance:    awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "service-issuance")}}}
	peer := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(peer.Close)
	s.held.origin = peer.URL
	document, err := json.Marshal(map[string]any{"service_url": peer.URL, "registry_url": w.person.Person.RegistryURL, "secret": enrolmentSecret})
	if err != nil {
		t.Fatal(err)
	}
	return s, string(document)
}

func (s *machineEnrolmentService) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	if s.first.IsZero() {
		s.first = time.Now()
	}
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	if s.refuse != nil && s.refuse(r.URL.Path, raw, reply) {
		if s.stall {
			s.mu.Unlock()
			<-r.Context().Done()
			s.mu.Lock()
		}
		return
	}
	h := s.held
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/machine-enrolments/prepare":
		var body struct {
			Secret string `json:"secret"`
			ID     string `json:"subject_did_aw"`
			Key    string `json:"subject_did_key"`
		}
		_ = json.Unmarshal(raw, &body)
		s.presented = append(s.presented, body.Secret)
		if body.Secret != enrolmentSecret {
			reply(http.StatusForbidden, map[string]any{"code": "enrolment_refused"})
			return
		}
		// The single presentation fixes the recipient.
		if h.key != "" && body.Key != h.key {
			reply(http.StatusConflict, map[string]any{"code": "enrolment_refused"})
			return
		}
		invitation, ok := h.invite(body.ID, body.Key)
		if !ok {
			reply(http.StatusInternalServerError, nil)
			return
		}
		if s.recipient != "" {
			invitation["invitation"].(map[string]any)["recipient"].(map[string]any)["did_key"] = s.recipient
		}
		reply(http.StatusOK, invitation)
	case "POST /api/v1/machine-enrolments/issue":
		var body struct {
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		request, err := base64.RawURLEncoding.DecodeString(body.Request)
		if err != nil {
			reply(http.StatusBadRequest, map[string]any{"code": "malformed"})
			return
		}
		s.requests = append(s.requests, request)
		if !h.receive(request) {
			reply(http.StatusConflict, map[string]any{"code": "invitation_subject_mismatch"})
			return
		}
		if len(s.requests) <= s.waits || s.expired || s.never {
			expires := time.Now().Add(time.Hour)
			if s.expired {
				expires = time.Now().Add(-time.Second)
			}
			reply(http.StatusAccepted, map[string]any{"state": "pending", "expires_at": expires.UTC().Format(time.RFC3339)})
			return
		}
		response, err := h.approve(r.Context())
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

// keptNowhere fails when any file under this user's home holds the secret.
func keptNowhere(t *testing.T) {
	t.Helper()
	err := filepath.WalkDir(os.Getenv("HOME"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		body, err := os.ReadFile(path)
		if err == nil && bytes.Contains(body, []byte(enrolmentSecret)) {
			t.Errorf("%s holds the enrolment secret", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A machine the service rents to a person is added with nobody at its
// terminal: it makes its own key, presents it once with the one-time secret
// the service placed on it, and the service's signature makes it the
// person's. The secret is presented once and kept nowhere, the machine's
// chain reads back to that person, and the machine records the service it
// asks for its owner's acts, so that its wake service has one to ask.
func TestARentedMachineIsAddedWithNobodyAtItsTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	s, document := newMachineEnrolmentService(t, w)
	s.waits = 2

	out, err := executeEnrolledMachineAdd(ctx, strings.NewReader(document), resolver, 10*time.Millisecond, time.Minute)
	if err != nil || out.Status != "added" || out.HumanID != w.person.Person.StableID {
		t.Fatalf("add a rented machine: %+v, %v", out, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != out.ID || who.HumanID == nil || *who.HumanID != w.person.Person.StableID {
		t.Fatalf("the machine is %+v (%v), want its person %s", who, err, w.person.Person.StableID)
	}
	if len(s.presented) != 1 || s.presented[0] != enrolmentSecret || s.held.approvals != 1 {
		t.Fatalf("the secret was presented %d times and the custody signed %d times, want once each", len(s.presented), s.held.approvals)
	}
	// The same request is the poll: the service is given the same bytes each
	// time, and nothing else.
	if len(s.requests) != 3 || !bytes.Equal(s.requests[0], s.requests[1]) || !bytes.Equal(s.requests[1], s.requests[2]) {
		t.Fatalf("the service was given %d requests, want the same one three times", len(s.requests))
	}
	keptNowhere(t)

	// The service that rents the machine is the one it takes its owner's
	// requests from (aweb-aein.5). Nobody has been at it, so it has no
	// organisation's directory yet.
	var fed struct {
		Service string `json:"service_url"`
	}
	if err := json.Unmarshal([]byte(document), &fed); err != nil {
		t.Fatal(err)
	}
	recorded := func(what, directory string) {
		t.Helper()
		record, err := readActService(root)
		if err != nil || record == nil || *record != (actService{Version: 1, ServiceURL: fed.Service, Directory: directory}) {
			t.Fatalf("%s: the act service is %+v, %v; want %s with the directory %q", what, record, err, fed.Service, directory)
		}
	}
	recorded("a machine just added", "")
	if out.ActService != fed.Service || out.ActServiceNote != "" {
		t.Fatalf("the add says its act service is %q (%q), want %s", out.ActService, out.ActServiceNote, fed.Service)
	}

	// A machine already added answers so and presents nothing. A run that
	// was stopped before the record was written writes it then.
	addedAgain := func(what string) {
		t.Helper()
		again, err := executeEnrolledMachineAdd(ctx, strings.NewReader(document), resolver, 10*time.Millisecond, time.Minute)
		if err != nil || again.Status != "already_added" || again.ID != out.ID || again.HumanID != out.HumanID || again.ActService != fed.Service || len(s.presented) != 1 {
			t.Fatalf("%s: add again: %+v, %v (presented %d times)", what, again, err, len(s.presented))
		}
	}
	addedAgain("with its record")
	recorded("added again", "")

	// An installed chain says the machine is somebody's, not that this
	// enrolment made it so. A machine added some other way has no record of
	// the renting service, or its identity is at another registry: it is
	// refused, nothing is sent, and no record is made or changed.
	otherwise := func(what, fed, code string) {
		t.Helper()
		var not *refusal
		again, err := executeEnrolledMachineAdd(ctx, strings.NewReader(fed), resolver, 10*time.Millisecond, time.Minute)
		if !errors.As(err, &not) || not.code != code || len(s.presented) != 1 || len(s.requests) != 3 {
			t.Fatalf("%s: %+v, %v; want the refusal %s and nothing sent (%d, %d)", what, again, err, code, len(s.presented), len(s.requests))
		}
		if strings.Contains(not.message, enrolmentSecret) {
			t.Fatalf("%s: the refusal says the secret: %s", what, not.message)
		}
	}
	otherwise("at another registry", strings.Replace(document, w.person.Person.RegistryURL, "https://registry.elsewhere.example", 1), "machine_registry")
	recorded("fed another registry", "")
	record := standinghome.BesidePath(root, standinghome.ActServiceFile)
	kept, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	otherwise("added some other way", document, "machine_added_otherwise")
	if _, err := os.Lstat(record); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a machine added some other way was given an act service: %v", err)
	}
	if err := os.WriteFile(record, kept, 0o600); err != nil {
		t.Fatal(err)
	}

	// The directory its owner's first start made stays.
	directory, _, err := machineStartDirectory("work:acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writeActService(root, fed.Service, directory, false); err != nil {
		t.Fatal(err)
	}
	addedAgain("with a directory")
	recorded("added again with a directory", directory)

	// A machine set to take its owner's requests from another service is
	// left so, and the add says it.
	// So is one fed, once added, an enrolment that names another service:
	// the document sets the service only where none is set. The refusal
	// names both, and the command its owner would change it with.
	elsewhere := strings.Replace(document, fed.Service, "https://elsewhere.example", 1)
	for _, c := range []struct{ what, document, set, named string }{
		{"with another service recorded", document, "https://elsewhere.example", fed.Service},
		{"fed another service", elsewhere, fed.Service, "https://elsewhere.example"},
	} {
		if _, err := writeActService(root, c.set, "", true); err != nil {
			t.Fatal(err)
		}
		var not *refusal
		again, err := executeEnrolledMachineAdd(ctx, strings.NewReader(c.document), resolver, 10*time.Millisecond, time.Minute)
		if !errors.As(err, &not) || not.code != codeActServiceSet || len(s.presented) != 1 {
			t.Fatalf("%s: %+v, %v (presented %d times)", c.what, again, err, len(s.presented))
		}
		for _, want := range []string{c.set, c.named, "aweb machine act-service " + c.named + " --replace"} {
			if !strings.Contains(not.message, want) {
				t.Fatalf("%s: the refusal does not say %q: %s", c.what, want, not.message)
			}
		}
		if record, err := readActService(root); err != nil || record == nil || record.ServiceURL != c.set {
			t.Fatalf("%s: the record was changed: %+v, %v", c.what, record, err)
		}
	}
	keptNowhere(t)
}

// The enrolment names its service by an https origin and nothing more. Any
// other is refused before the machine's key is made or anything is sent:
// the secret would go where the document says. http is taken for a loopback
// host alone, as for a team's server, which is how these tests' service is
// reached.
func TestAnEnrolmentNamesItsServiceByAnHTTPSOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	s, document := newMachineEnrolmentService(t, w)
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{
		"http://rented.example.test",
		"http://rented.example.test:443",
		"http://127.0.0.1.rented.example.test",
		"http://localhost.rented.example.test",
		"https://rented.example.test/",
		"https://rented.example.test/api",
		"https://rented.example.test:443",
		"https://rented.example.test:",
		"https://owner@rented.example.test",
		"https://owner:word@rented.example.test",
		"https://rented.example.test@elsewhere.example.test",
		"https://rented.example.test?to=elsewhere",
		"https://rented.example.test#elsewhere",
		"https://rented.example.test;elsewhere",
		"https://RENTED.example.test",
		"https://203.0.113.5",
		"https://",
		"//rented.example.test",
		"rented.example.test",
		" https://rented.example.test",
		"",
	} {
		fed, err := json.Marshal(map[string]any{"service_url": service, "registry_url": w.person.Person.RegistryURL, "secret": enrolmentSecret})
		if err != nil {
			t.Fatal(err)
		}
		var not *refusal
		if out, err := executeEnrolledMachineAdd(ctx, bytes.NewReader(fed), w.stack.TXTResolver(), 10*time.Millisecond, time.Minute); !errors.As(err, &not) || not.code != "enrolment_malformed" {
			t.Fatalf("%q: %+v, %v; want enrolment_malformed", service, out, err)
		}
		if strings.Contains(not.message, enrolmentSecret) || (service != "" && strings.Contains(not.message, service)) {
			t.Fatalf("%q: the refusal repeats what was read: %s", service, not.message)
		}
	}
	if _, err := os.Lstat(root); !errors.Is(err, fs.ErrNotExist) || len(s.presented) != 0 || len(s.requests) != 0 {
		t.Fatalf("a refused enrolment made the machine's home (%v) or was sent (%d, %d)", err, len(s.presented), len(s.requests))
	}
	// The same document with the service's own origin is taken.
	if out, err := executeEnrolledMachineAdd(ctx, strings.NewReader(document), w.stack.TXTResolver(), 10*time.Millisecond, time.Minute); err != nil || out.Status != "added" {
		t.Fatalf("the service's own origin: %+v, %v", out, err)
	}
}

// What a run that failed says never holds the secret, whatever the service
// answered, and nothing it wrote does: a refusal that repeats the request, a
// service that cannot be reached, an invitation for another key, a signature
// that does not come in time, and an enrolment that is not the three values.
func TestAFailedEnrolmentNeverShowsOrKeepsTheSecret(t *testing.T) {
	echo := func(path string) func(string, []byte, func(int, any)) bool {
		return func(asked string, raw []byte, reply func(int, any)) bool {
			if asked != path {
				return false
			}
			// A validation refusal that repeats what it was sent.
			reply(http.StatusUnprocessableEntity, map[string]any{"detail": []any{map[string]any{"msg": "refused", "input": string(raw) + enrolmentSecret}}})
			return true
		}
	}
	// A 200 whose body is not the agreed JSON, and holds the secret.
	garbled := func(path string) func(string, []byte, func(int, any)) bool {
		return func(asked string, raw []byte, reply func(int, any)) bool {
			if asked != path {
				return false
			}
			reply(http.StatusOK, enrolmentSecret+` {"state": "`+enrolmentSecret)
			return true
		}
	}
	// A call the service takes and never answers, until the machine gives
	// it up.
	stalled := func(path string) func(string, []byte, func(int, any)) bool {
		return func(asked string, raw []byte, reply func(int, any)) bool {
			return asked == path
		}
	}
	// A refusal whose code is the secret.
	coded := func(path string) func(string, []byte, func(int, any)) bool {
		return func(asked string, raw []byte, reply func(int, any)) bool {
			if asked != path {
				return false
			}
			reply(http.StatusForbidden, map[string]any{"code": enrolmentSecret})
			return true
		}
	}
	otherKey := didOf(newKey(t))
	for _, c := range []struct {
		name, code string
		arrange    func(s *machineEnrolmentService, document string) string
	}{
		{"the service refuses the presentation, repeating it", "enrolment_refused", func(s *machineEnrolmentService, document string) string {
			s.refuse = echo("/api/v1/machine-enrolments/prepare")
			return document
		}},
		{"the service refuses the request, repeating the secret", "enrolment_refused", func(s *machineEnrolmentService, document string) string {
			s.refuse = echo("/api/v1/machine-enrolments/issue")
			return document
		}},
		{"the service answers the presentation with what is not JSON, holding the secret", "enrolment_answer_invalid", func(s *machineEnrolmentService, document string) string {
			s.refuse = garbled("/api/v1/machine-enrolments/prepare")
			return document
		}},
		{"the service answers the request with what is not JSON, holding the secret", "enrolment_answer_invalid", func(s *machineEnrolmentService, document string) string {
			s.refuse = garbled("/api/v1/machine-enrolments/issue")
			return document
		}},
		{"the service refuses the presentation with the secret as its code", "enrolment_refused", func(s *machineEnrolmentService, document string) string {
			s.refuse = coded("/api/v1/machine-enrolments/prepare")
			return document
		}},
		{"the service refuses the request with the secret as its code", "enrolment_refused", func(s *machineEnrolmentService, document string) string {
			s.refuse = coded("/api/v1/machine-enrolments/issue")
			return document
		}},
		{"the service takes the presentation and does not answer", "enrolment_timed_out", func(s *machineEnrolmentService, document string) string {
			s.refuse, s.stall = stalled("/api/v1/machine-enrolments/prepare"), true
			return document
		}},
		{"the service takes the request and does not answer", "enrolment_timed_out", func(s *machineEnrolmentService, document string) string {
			s.refuse, s.stall = stalled("/api/v1/machine-enrolments/issue"), true
			return document
		}},
		{"what answers is not HTTP, and holds the secret", "enrolment_unanswered", func(s *machineEnrolmentService, document string) string {
			// A peer that is not a web server: whatever it is sent, it
			// writes the secret back.
			peer, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { peer.Close() })
			go func() {
				for {
					conn, err := peer.Accept()
					if err != nil {
						return
					}
					_, _ = conn.Write([]byte(enrolmentSecret + " " + enrolmentSecret + "\r\n\r\n"))
					conn.Close()
				}
			}()
			was := s.held.origin
			s.held.origin = "http://" + peer.Addr().String()
			return strings.Replace(document, was, s.held.origin, 1)
		}},
		{"the service names another key", "invitation_binding_invalid", func(s *machineEnrolmentService, document string) string {
			s.recipient = otherKey
			return document
		}},
		{"the service does not sign in time", "request_expired", func(s *machineEnrolmentService, document string) string {
			s.expired = true
			return document
		}},
		{"the service answers pending for ever, each time with a later time", "enrolment_timed_out", func(s *machineEnrolmentService, document string) string {
			s.never = true
			return document
		}},
		{"the service answers pending with less than one wait left before the machine's bound", "enrolment_timed_out", func(s *machineEnrolmentService, document string) string {
			s.never, s.slow = true, true
			return document
		}},
		{"the enrolment has a value more", "enrolment_malformed", func(s *machineEnrolmentService, document string) string {
			return strings.Replace(document, "{", `{"note":"`+enrolmentSecret+`",`, 1)
		}},
		{"the enrolment's secret is a character longer", "enrolment_malformed", func(s *machineEnrolmentService, document string) string {
			return strings.Replace(document, enrolmentSecret, enrolmentSecret+"A", 1)
		}},
		{"the enrolment is not JSON", "enrolment_malformed", func(s *machineEnrolmentService, document string) string {
			return "secret=" + enrolmentSecret
		}},
		{"the enrolment names a service that is not https", "enrolment_malformed", func(s *machineEnrolmentService, document string) string {
			return strings.Replace(document, s.held.origin, "http://rented.example.test", 1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			w := newFoundedWorld(t, ctx)
			s, document := newMachineEnrolmentService(t, w)
			// The machine's own bound on the wait: long, except where the
			// service never signs.
			fed := c.arrange(s, document)
			life := time.Minute
			if c.code == "enrolment_timed_out" {
				life = 100 * time.Millisecond
			}
			if s.never {
				// Long enough to ask many times, however slow the machine.
				life = 2 * time.Second
			}
			// A pending answer that leaves less than one wait before the
			// bound: the machine does not sleep past it.
			poll := 10 * time.Millisecond
			if s.never && s.slow {
				poll, life = time.Minute, 30*time.Second
			}
			out, err := executeEnrolledMachineAdd(ctx, strings.NewReader(fed), w.stack.TXTResolver(), poll, life)
			var not *refusal
			if !errors.As(err, &not) || not.code != c.code {
				t.Fatalf("got %+v, %v; want the refusal %s", out, err, c.code)
			}
			// The machine's own bound runs from its first call, and holds
			// for a call the service holds open, not only between calls. A
			// wait it has no time left for is not begun at all.
			within := 5 * time.Second
			if s.slow {
				within = life
			}
			s.mu.Lock()
			took := time.Since(s.first)
			s.mu.Unlock()
			if c.code == "enrolment_timed_out" && took > within {
				t.Fatalf("the add ended %s after its first call, with a bound of %s", took, life)
			}
			var plain, asJSON, errOut bytes.Buffer
			if err := reportRefusal(&plain, &plain, not, false); err != nil {
				t.Fatal(err)
			}
			if err := reportRefusal(&asJSON, &errOut, not, true); err != nil {
				t.Fatal(err)
			}
			for _, said := range []string{err.Error(), plain.String(), asJSON.String(), errOut.String()} {
				if strings.Contains(said, enrolmentSecret) {
					t.Fatalf("the failed run says the secret: %q", said)
				}
			}
			keptNowhere(t)
			if s.held.approvals != 0 {
				t.Fatalf("the custody signed %d times", s.held.approvals)
			}
			// The service the enrolment names is recorded before the secret
			// is presented: it is what a later run knows this enrolment by.
			root, err := machineHomePath()
			if err != nil {
				t.Fatal(err)
			}
			if record, err := readActService(root); c.code != "enrolment_malformed" && (err != nil || record == nil || record.ServiceURL != s.held.origin) {
				t.Fatalf("the act service after a failed enrolment is %+v, %v; want %s", record, err, s.held.origin)
			} else if c.code == "enrolment_malformed" && record != nil {
				t.Fatalf("a malformed enrolment left the act service %+v", record)
			}
			if s.never && (len(s.requests) < 2) != s.slow {
				t.Fatalf("the machine asked %d times before its own time ran out; want once when it waits longer than its time, and more than once otherwise", len(s.requests))
			}
			if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("a failed enrolment left the machine a chain: %v", err)
			}
		})
	}
}

// aweb machine add --enrolment-stdin is for a machine's first boot: it reads
// the enrolment from standard input, never from a terminal, where a person
// would be typing a secret; and an enrolment that is not the three values is
// refused before anything is made on the machine or sent.
func TestMachineAddTakesAnEnrolmentFromStandardInputThatIsNotATerminal(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	run := func(in io.Reader) (string, error) {
		var out, errOut bytes.Buffer
		root := newRootCommand(&out, &errOut)
		root.SetIn(in)
		root.SetArgs([]string{"machine", "add", "--enrolment-stdin"})
		err := root.Execute()
		return out.String() + errOut.String(), err
	}
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	defer tty.Close()
	if said, err := run(tty); err == nil || !strings.Contains(err.Error(), "which is a terminal here") {
		t.Fatalf("at a terminal: %q, %v", said, err)
	}
	said, err := run(strings.NewReader(`{"secret":"` + enrolmentSecret + `"}`))
	var not *refusal
	if !errors.As(err, &not) || not.code != "enrolment_malformed" || strings.Contains(said+err.Error(), enrolmentSecret) {
		t.Fatalf("an enrolment of one value: %q, %v", said, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused enrolment made the machine's home: %v", err)
	}
}
