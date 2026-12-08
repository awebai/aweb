package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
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
}

func keyHolderProject(t *testing.T) string {
	t.Helper()
	project, err := filepath.Abs("../../../../../key-holder")
	if err != nil {
		t.Fatal(err)
	}
	return project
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
	command := exec.Command("uv", append([]string{"run", "--offline", "--frozen", "--project", keyHolderProject(t), "python", script, "--state", h.State}, args...)...)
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
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.Origin = "http://" + listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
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

// serve starts the holder's routes at its origin and waits until they
// answer.
func (h *keyHolder) serve(t *testing.T) {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(h.Origin, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.Atoi(port); err != nil {
		t.Fatal(err)
	}
	command := h.command(t, h.runtime("serve", "--bind", "127.0.0.1", "--port", port)...)
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	h.served = command
	t.Cleanup(func() { h.stop(t) })
	deadline := time.Now().Add(60 * time.Second)
	for {
		response, err := http.Get(h.Origin + "/v1/issuance-invitations/00000000-0000-4000-8000-000000000000")
		if err == nil {
			response.Body.Close()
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
