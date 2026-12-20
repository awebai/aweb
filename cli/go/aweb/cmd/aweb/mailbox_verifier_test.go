package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// inbox is a plain SMTP server on loopback that keeps every message it
// accepts, as the operator's relay would deliver it.
type inbox struct {
	listener net.Listener
	mu       sync.Mutex
	messages []delivered
}

type delivered struct {
	to   []string
	body string
}

func newInbox(t *testing.T) *inbox {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	box := &inbox{listener: listener}
	go box.accept()
	t.Cleanup(func() { _ = listener.Close() })
	return box
}

func (b *inbox) port() string {
	_, port, _ := net.SplitHostPort(b.listener.Addr().String())
	return port
}

func (b *inbox) accept() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		go b.session(conn)
	}
}

func (b *inbox) session(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	reply("220 inbox.test")
	var to []string
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.Fields(line + " x")[0])
		switch verb {
		case "EHLO", "HELO":
			reply("250 inbox.test")
		case "MAIL":
			to = nil
			reply("250 OK")
		case "RCPT":
			address := strings.TrimSpace(line[strings.Index(line, ":")+1:])
			to = append(to, strings.Trim(address, "<>"))
			reply("250 OK")
		case "DATA":
			reply("354 End data with <CR><LF>.<CR><LF>")
			var data bytes.Buffer
			for {
				part, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if part == ".\r\n" {
					break
				}
				data.WriteString(strings.TrimPrefix(part, "."))
			}
			message, err := mail.ReadMessage(&data)
			if err != nil {
				reply("554 unreadable")
				continue
			}
			body, _ := io.ReadAll(message.Body)
			b.mu.Lock()
			b.messages = append(b.messages, delivered{to: to, body: string(body)})
			b.mu.Unlock()
			reply("250 OK")
		case "QUIT":
			reply("221 Bye")
			return
		default:
			reply("250 OK")
		}
	}
}

// to is every message delivered to address.
func (b *inbox) to(address string) []delivered {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []delivered
	for _, message := range b.messages {
		for _, rcpt := range message.to {
			if rcpt == address {
				out = append(out, message)
			}
		}
	}
	return out
}

var mailedCode = regexp.MustCompile(`\bis (\d+)\b`)

// code is the code in the latest message to address.
func (b *inbox) code(t *testing.T, address string) string {
	t.Helper()
	messages := b.to(address)
	if len(messages) == 0 {
		t.Fatalf("no mail reached %s", address)
	}
	found := mailedCode.FindStringSubmatch(messages[len(messages)-1].body)
	if found == nil {
		t.Fatalf("the mail to %s names no code: %q", address, messages[len(messages)-1].body)
	}
	return found[1]
}

// selfHostedVerifier is the self-hosted verifier (mailbox-verifier/) as a real
// process, mailing through an inbox; its base URL has a path prefix. It
// listens at Listen, which is BaseURL's own host unless a front stands
// between them.
type selfHostedVerifier struct {
	State   string
	BaseURL string
	Listen  string
	DIDKey  string
	Inbox   *inbox
	served  *exec.Cmd
	port    *fixturePort
}

func mailboxVerifierProject(t *testing.T) string {
	t.Helper()
	project, err := filepath.Abs("../../../../../mailbox-verifier")
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func (v *selfHostedVerifier) command(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	return exec.Command("uv", append([]string{"run", "--offline", "--frozen", "--project", mailboxVerifierProject(t), "aweb-mailbox-verifier", "--state", v.State}, args...)...)
}

func newMailboxVerifier(t *testing.T) *selfHostedVerifier {
	t.Helper()
	v := &selfHostedVerifier{State: filepath.Join(t.TempDir(), "verifier"), Inbox: newInbox(t)}
	var stderr bytes.Buffer
	command := v.command(t, "init")
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		t.Fatalf("mailbox-verifier init: %v: %s", err, stderr.String())
	}
	var key struct {
		DIDKey string `json:"did_key"`
	}
	if err := json.Unmarshal(out, &key); err != nil || key.DIDKey == "" {
		t.Fatalf("mailbox-verifier init answered %q", out)
	}
	v.DIDKey = key.DIDKey
	v.port, err = reserveFixturePort()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.port.done)
	v.Listen = v.port.Address()
	v.BaseURL = "http://" + v.Listen + mailboxVerifierPrefix
	t.Cleanup(func() { v.stop(t) })
	return v
}

// mailboxVerifierPrefix is the path prefix of the test verifier's base URL.
const mailboxVerifierPrefix = "/verify"

// serve starts the verifier and waits until it answers at its own address.
func (v *selfHostedVerifier) serve(t *testing.T) {
	t.Helper()
	v.launch(t)
	deadline := time.Now().Add(60 * time.Second)
	for {
		response, err := http.Post("http://"+v.Listen+mailboxVerifierPrefix+mailboxChallenges, "application/json", strings.NewReader("{}"))
		if err == nil {
			// The verifier refuses an empty challenge with its own error
			// body; any other answer is another server on its port.
			var refusal struct {
				Code string `json:"code"`
			}
			decodeErr := json.NewDecoder(response.Body).Decode(&refusal)
			response.Body.Close()
			if decodeErr != nil || refusal.Code == "" {
				t.Fatalf("something other than the mailbox verifier answers at %s: HTTP %d", v.BaseURL, response.StatusCode)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the mailbox verifier at %s did not answer: %v", v.BaseURL, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// launch starts the verifier without waiting for it to answer.
func (v *selfHostedVerifier) launch(t *testing.T) {
	t.Helper()
	host, port, err := net.SplitHostPort(v.Listen)
	if err != nil {
		t.Fatal(err)
	}
	command := v.command(t, "serve", "--base-url", v.BaseURL, "--bind", host, "--port", port,
		"--smtp-host", "127.0.0.1", "--smtp-port", v.Inbox.port(), "--mail-from", "verify@verifier.test")
	command.Stderr = os.Stderr
	v.port.release()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	v.served = command
}

// stop ends a served verifier; its store stays for the next serve.
func (v *selfHostedVerifier) stop(t *testing.T) {
	t.Helper()
	if v.served == nil {
		return
	}
	command := v.served
	v.served = nil
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Errorf("stop the mailbox verifier: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = command.Process.Kill()
		<-done
		t.Errorf("the mailbox verifier did not stop on SIGTERM")
	}
}

// behindFront puts a reverse proxy in front of the verifier, as an operator's
// TLS front does: its base URL becomes the front's, with the same path, and a
// stopped verifier then answers through the front with a gateway error.
func (v *selfHostedVerifier) behindFront(t *testing.T) {
	t.Helper()
	backend, err := url.Parse("http://" + v.Listen)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(httputil.NewSingleHostReverseProxy(backend))
	t.Cleanup(front.Close)
	v.BaseURL = front.URL + mailboxVerifierPrefix
}

// forget deletes every challenge from the verifier's store, as its retention
// cleanup does once their statements have expired.
func (v *selfHostedVerifier) forget(t *testing.T) {
	t.Helper()
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", mailboxVerifierProject(t), "python", "-I", "-c",
		"import sqlite3, sys\nwith sqlite3.connect(sys.argv[1]) as db: db.execute('DELETE FROM challenges')",
		filepath.Join(v.State, "verifier.sqlite"))
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("forget the verifier's challenges: %v: %s", err, out)
	}
}
