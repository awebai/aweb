package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// keyHolder is the repository's real key holder (key-holder/), run as its
// operator runs it: its own state directory, the operator commands, and the
// served routes at a loopback origin. Its registry is the test's real AWID
// stack, pinned with --registry-origin.
type keyHolder struct {
	State    string
	Registry string
	Origin   string
	DIDKey   string
	Domain   string
	// DNSPort is the stack's zone, which the holder resolves from.
	DNSPort   int
	verifiers []string
	served    *exec.Cmd
	port      *fixturePort
}

// Prepare the locked environment once, before any test runs the holder or SDK.
// It may use previously cached packages, and never downloads dependencies here.
var keyHolderProject = sync.OnceValues(func() (string, error) {
	project := filepath.Join(processDirectory, "../../../../../key-holder")
	command := exec.Command("uv", "sync", "--offline", "--frozen", "--project", project)
	// uv needs the developer's home to discover managed Python.
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real)
	if output, err := command.CombinedOutput(); err != nil {
		return "", fmt.Errorf(
			"cannot prepare the key-holder test dependencies offline: %w\n%s\nFrom the repository root, run: make prepare-native-cli-tests",
			err, strings.TrimSpace(string(output)),
		)
	}
	return project, nil
})

func keyHolderPython(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	project, err := keyHolderProject()
	if err != nil {
		t.Fatal(err)
	}
	return exec.Command("uv", append([]string{"run", "--offline", "--no-sync", "--project", project, "python"}, args...)...)
}

// command is one aweb-key-holder command on the holder's state, through
// scripts/test-egress/key_holder_fixture.py, which resolves DNS from the
// stack's zone once DNSPort is known.
func (h *keyHolder) command(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	script, err := filepath.Abs("../../../../../scripts/test-egress/key_holder_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	command := keyHolderPython(t, append([]string{script, "--state", h.State}, args...)...)
	command.Env = os.Environ()
	if h.DNSPort != 0 {
		command.Env = append(command.Env, "AW_COMMAND_DNS_PORT="+strconv.Itoa(h.DNSPort))
	}
	return command
}

// run runs one operator command with in as its standard input, and returns
// its standard output.
func (h *keyHolder) run(t *testing.T, in []byte, args ...string) ([]byte, error) {
	t.Helper()
	command := h.command(t, args...)
	command.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("aweb-key-holder %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.Bytes(), nil
}

func (h *keyHolder) runtime(args ...string) []string {
	out := []string{"--registry-origin", h.Registry, "--origin", h.Origin}
	for _, pin := range h.verifiers {
		out = append(out, "--mailbox-verifier", pin)
	}
	return append(out, args...)
}

// newKeyHolder initialises a holder for domain; its namespace key is the
// controller the stack's _awid record must name.
func newKeyHolder(t *testing.T, domain string) *keyHolder {
	t.Helper()
	h := &keyHolder{State: filepath.Join(t.TempDir(), "state"), Domain: domain}
	out, err := h.run(t, nil, "init", "--organisation", domain)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor struct {
		DIDKey string `json:"did_key"`
	}
	if err := json.Unmarshal(out, &descriptor); err != nil || descriptor.DIDKey == "" {
		t.Fatalf("holder descriptor %q: %v", out, err)
	}
	h.DIDKey = descriptor.DIDKey
	h.port, err = reserveFixturePort()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.port.done)
	h.Origin = "http://" + h.port.Address()
	return h
}

// registerNamespace registers the holder's domain at registry with the
// holder's controller key, through its operator registry command.
func (h *keyHolder) registerNamespace(t *testing.T, registry string) {
	t.Helper()
	h.Registry = registry
	request, err := json.Marshal(map[string]any{"operation": "namespace_register", "domain": h.Domain, "controller_did": h.DIDKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.run(t, request, h.runtime("registry")...); err != nil {
		t.Fatal(err)
	}
}

// provision runs one act of key-holder/tests/organisation_fixture.py on the
// holder's state: it stands in for the offline founding, which publishes the
// organisation record and admits its first people. It returns what the act
// printed.
func (h *keyHolder) provision(t *testing.T, instruction map[string]any) string {
	t.Helper()
	script, err := filepath.Abs("../../../../../key-holder/tests/organisation_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	in, err := json.Marshal(instruction)
	if err != nil {
		t.Fatal(err)
	}
	command := keyHolderPython(t, script, h.State, h.Registry)
	command.Env = os.Environ()
	command.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("provision %s: %v: %s", in, err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// publishOrganisation publishes the domain's organisation record with these
// teams and the operations each holds; the first is the admin team.
func (h *keyHolder) publishOrganisation(t *testing.T, teams ...[]string) {
	t.Helper()
	names, held := []string{}, map[string][]string{}
	for _, team := range teams {
		names, held[team[0]] = append(names, team[0]), team[1:]
	}
	h.provision(t, map[string]any{"teams": names, "operations": held})
}

// admit signs and registers person's certificate of team, and returns its ID.
func (h *keyHolder) admit(t *testing.T, team, person, key, alias string) string {
	t.Helper()
	header := h.provision(t, map[string]any{"admit": map[string]string{"team": team, "person": person, "key": key, "alias": alias}})
	certificate, err := awid.DecodeTeamCertificateHeader(header)
	if err != nil {
		t.Fatalf("the admitted certificate %q: %v", header, err)
	}
	return certificate.CertificateID
}

// trustVerifier pins an email verifier origin and its statement key, as the
// operator's --mailbox-verifier does; it applies from the next serve.
func (h *keyHolder) trustVerifier(origin, didKey string) {
	h.verifiers = append(h.verifiers, origin+"="+didKey)
}

// issuePerson is the operator's issue-person: the holder-issued file.
func (h *keyHolder) issuePerson(t *testing.T, person, identityKey string) []byte {
	t.Helper()
	out, err := h.run(t, nil, h.runtime("issue-person", "--person", person, "--identity-key", identityKey)...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// serve starts the holder's routes at its origin and waits until the holder
// itself answers there.
func (h *keyHolder) serve(t *testing.T) {
	t.Helper()
	command := h.command(t, h.runtime("serve", "--bind", "127.0.0.1", "--port", strconv.Itoa(h.port.Port))...)
	command.Stderr = os.Stderr
	h.port.release()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	h.served = command
	t.Cleanup(func() { h.stop(t) })
	deadline := time.Now().Add(60 * time.Second)
	for {
		response, err := http.Get(h.Origin + "/v1/issuance-invitations/00000000-0000-4000-8000-000000000000")
		if err == nil {
			// The holder refuses this unsigned read of its invitation route
			// as unauthenticated. A server without the route, such as the
			// verifier that once took the holder's port, answers 404.
			var refusal struct {
				Detail string `json:"detail"`
			}
			decodeErr := json.NewDecoder(response.Body).Decode(&refusal)
			response.Body.Close()
			if decodeErr != nil || response.StatusCode != http.StatusUnauthorized || refusal.Detail == "" {
				t.Fatalf("something other than the key holder answers at %s: HTTP %d", h.Origin, response.StatusCode)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the key holder at %s did not answer: %v", h.Origin, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// stop ends a served holder; its state stays for the next serve.
func (h *keyHolder) stop(t *testing.T) {
	t.Helper()
	if h.served == nil {
		return
	}
	command := h.served
	h.served = nil
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("stop the key holder: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = command.Process.Kill()
		<-done
		t.Errorf("the key holder did not stop on SIGTERM")
	}
}

// holderWorld is one holder-signed domain on the real AWID stack.
type holderWorld struct {
	Stack  realStack
	Holder *keyHolder
	Domain string
}

func newHolderWorld(t *testing.T, ctx context.Context) *holderWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	domain := freshDomain(t)
	holder := newKeyHolder(t, domain)
	stack := startRealStack(t, ctx, domain, holder.DIDKey, "")
	holder.DNSPort = stack.DNSPort
	holder.registerNamespace(t, stack.RegistryURL)
	return &holderWorld{Stack: stack, Holder: holder, Domain: domain}
}

// signingFront stands before the key holder as a hosted issuer whose worker
// signs after the route answers: it answers a post to an issuance route 503
// `issuer_pending` with Retry-After while that route's count in Pending
// lasts, and passes every other request to the holder. Unavailable has it
// answer those posts 503 `issuer_unavailable`, with no Retry-After. Asked
// counts the posts to each route.
type signingFront struct {
	mu          sync.Mutex
	Pending     map[string]int
	Unavailable bool
	Asked       map[string]int
}

// set replaces what the front answers, and forgets what it was asked.
func (f *signingFront) set(pending map[string]int, unavailable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Pending, f.Unavailable, f.Asked = pending, unavailable, map[string]int{}
}

func (f *signingFront) asked(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Asked[route]
}

// behindSigningFront puts a signingFront before the holder, whose origin
// becomes the front's. It is called before the holder serves.
func (h *keyHolder) behindSigningFront(t *testing.T) *signingFront {
	t.Helper()
	backend, err := url.Parse("http://" + h.port.Address())
	if err != nil {
		t.Fatal(err)
	}
	front := &signingFront{Asked: map[string]int{}}
	holder := httputil.NewSingleHostReverseProxy(backend)
	// A holder that is not serving answers nothing, as with no front.
	holder.ErrorHandler = func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.URL.Path[strings.LastIndex(r.URL.Path, "/"):]
		if r.Method != http.MethodPost || (route != "/request" && route != "/address") {
			holder.ServeHTTP(w, r)
			return
		}
		front.mu.Lock()
		front.Asked[route]++
		unavailable, pending := front.Unavailable, front.Pending[route] > 0
		if pending && !unavailable {
			front.Pending[route]--
		}
		front.mu.Unlock()
		switch {
		case unavailable:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"issuer_unavailable"}}`))
		case pending:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"issuer_pending"}}`))
		default:
			holder.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(server.Close)
	h.Origin = server.URL
	return front
}
