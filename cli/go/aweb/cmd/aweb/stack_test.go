package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// realStack is the real AWID registry and aweb server on disposable host
// PostgreSQL, with an authoritative DNS zone for one domain
// (scripts/test-egress/aweb_fixture.py).
type realStack struct {
	RegistryURL string `json:"registry_url"`
	// TeamRegistryURL is the second registry serving
	// AW_COMMAND_TEAM_REGISTRY_DOMAIN, when the stack runs one.
	TeamRegistryURL   string `json:"team_registry_url"`
	ServerURL         string `json:"server_url"`
	ServerListenerURL string `json:"server_listener_url"`
	DNSPort           int    `json:"dns_port"`
	RegistryCAFile    string `json:"registry_ca_file"`
	// Database is the PostgreSQL database the stack created, and drops when
	// it stops.
	Database string `json:"database"`
}

var registryTLSOnce sync.Once
var registryTLSDirectory string
var registryTLSError error

// One test process has one CA: Go reads system roots once. The fixtures share
// that test-only certificate across listeners and retain it until TestMain's
// cleanup, rather than replacing process trust between tests.
func testRegistryTLSDirectory(t *testing.T) string {
	t.Helper()
	registryTLSOnce.Do(func() { registryTLSDirectory, registryTLSError = os.MkdirTemp("", "aweb-registry-tls-") })
	if registryTLSError != nil {
		t.Fatal(registryTLSError)
	}
	return registryTLSDirectory
}

func TestMain(m *testing.M) {
	if zone := os.Getenv(clientZoneEnv); zone != "" {
		os.Exit(runAsClient(zone))
	}
	proxy, err := startLoopbackProxy()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Set before any client reads it: Go reads the proxy environment once.
	if err := os.Setenv("HTTPS_PROXY", proxy); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Tests isolate HOME, but their offline uv runs must keep the parent's
	// populated cache: a project without a prepared environment builds from it.
	cache, err := exec.Command("uv", "cache", "dir").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve parent uv cache: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("UV_CACHE_DIR", strings.TrimSpace(string(cache))); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	status := m.Run()
	if registryTLSDirectory != "" {
		if err := os.RemoveAll(registryTLSDirectory); err != nil {
			fmt.Fprintln(os.Stderr, err)
			status = 1
		}
	}
	os.Exit(status)
}

// RegistryHTTPClient trusts only the throwaway CA selected by this fixture.
func (s realStack) RegistryHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	if s.RegistryCAFile == "" {
		return nil
	}
	pem, err := os.ReadFile(s.RegistryCAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("fixture CA is not PEM")
	}
	transport := awid.NewAPITransport()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport, Timeout: awid.APITimeout()}
}

// teamRegistryHost is aweb_fixture.py's TEAM_REGISTRY_HOST.
const teamRegistryHost = "team-registry.test"

// startLoopbackProxy is the HTTPS proxy of this test process and the binaries
// it runs, so the command's own registry clients (awid.NewAPITransport, which
// honours HTTPS_PROXY) reach the fixture's second registry: a CONNECT to
// teamRegistryHost reaches the same port on loopback, and any other host is
// dialed as named. Go never proxies a loopback request.
func startLoopbackProxy() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go proxyConnect(conn)
		}
	}()
	return "http://" + listener.Addr().String(), nil
}

func proxyConnect(client net.Conn) {
	defer client.Close()
	request, err := http.ReadRequest(bufio.NewReader(client))
	if err != nil {
		return
	}
	address := request.Host
	if request.Method != http.MethodConnect {
		fmt.Fprint(client, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	if host, port, err := net.SplitHostPort(address); err == nil && host == teamRegistryHost {
		address = net.JoinHostPort("127.0.0.1", port)
	}
	upstream, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err != nil {
		fmt.Fprint(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer upstream.Close()
	fmt.Fprint(client, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
}

// TXTResolver resolves the stack's zone over real DNS packets.
func (s realStack) TXTResolver() awid.TXTResolver {
	return &awid.NetTXTResolver{Resolver: zoneResolver(s.zoneAddress())}
}

func (s realStack) zoneAddress() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.DNSPort))
}

// zoneResolver asks the DNS server at address.
func zoneResolver(address string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "udp", address)
		},
	}
}

// clientZoneEnv makes a run of this test binary the aweb client itself, in
// its own process, whose DNS is the stack's server at the address it holds.
const clientZoneEnv = "AWEB_TEST_CLIENT_ZONE"

func runAsClient(zone string) int {
	net.DefaultResolver = zoneResolver(zone)
	return run()
}

// privateRedis starts a redis-server of this test's own, with no
// persistence, and stops it when the test ends.
func privateRedis(t *testing.T, ctx context.Context) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	server := exec.Command("redis-server", "--port", strconv.Itoa(port), "--bind", "127.0.0.1",
		"--save", "", "--appendonly", "no", "--dir", t.TempDir())
	if err := server.Start(); err != nil {
		t.Fatalf("start redis-server: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return "redis://" + address + "/0"
		}
		if time.Now().After(deadline) {
			t.Fatalf("redis-server did not listen on %s: %v", address, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// fixtureCommand runs aweb_fixture.py in the server project's environment.
func fixtureCommand(t *testing.T) *exec.Cmd {
	t.Helper()
	script, err := filepath.Abs("../../../../../scripts/test-egress/aweb_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	project, err := filepath.Abs("../../../../../server")
	if err != nil {
		t.Fatal(err)
	}
	return exec.Command("uv", "run", "--offline", "--frozen", "--project", project, "python", script)
}

// startRealStack runs the fixture for domain, whose _awid record names
// controller and, when dnsRegistry is set, that explicit registry. env adds
// fixture settings, such as AW_COMMAND_SERVER_HOST and AW_COMMAND_SERVER_MOUNT.
// It returns the readiness line. It needs PGHOST for the host PostgreSQL,
// where it creates and drops its own database.
func startRealStack(t *testing.T, ctx context.Context, domain, controller, dnsRegistry string, env ...string) realStack {
	t.Helper()
	if os.Getenv("PGHOST") == "" {
		t.Fatal("PGHOST must name the host PostgreSQL for the real AWID stack")
	}
	// The stack stops when its input closes, in cleanup; it must outlive the
	// test's own context, which is cancelled first.
	command := fixtureCommand(t)
	command.Env = append(os.Environ(),
		"REDIS_URL="+privateRedis(t, ctx),
		"AW_COMMAND_DOMAIN="+domain,
		"AW_COMMAND_CONTROLLER="+controller,
		"AW_COMMAND_DNS_REGISTRY="+dnsRegistry,
		"AW_COMMAND_TLS_DIR="+testRegistryTLSDirectory(t),
	)
	command.Env = append(command.Env, env...)
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatalf("start the real stack: %v", err)
	}
	t.Cleanup(func() {
		if err := input.Close(); err != nil {
			t.Errorf("close the real stack's input: %v", err)
		}
		if err := command.Wait(); err != nil {
			t.Errorf("real stack: %v", err)
		}
	})
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() {
		t.Fatal("the real stack exited before publishing readiness")
	}
	var stack realStack
	if err := json.Unmarshal(scanner.Bytes(), &stack); err != nil {
		t.Fatalf("real stack readiness %q: %v", scanner.Bytes(), err)
	}
	if stack.RegistryURL == "" || stack.DNSPort == 0 {
		t.Fatalf("real stack readiness %q lacks the registry or the DNS zone", scanner.Bytes())
	}
	return stack
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func didOf(key ed25519.PrivateKey) string {
	return awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
}

func freshDomain(t *testing.T) string {
	t.Helper()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("who-%s.test", hex.EncodeToString(suffix))
}

// With AW_COMMAND_DNS_ZONE_DIR the fixture also writes each of its domains'
// records as <dir>/<domain>.zone, for a resolver that serves zone files
// (CoreDNS's file plugin): the zone's own TXT records under a serial above
// any earlier file's, so a reloading server takes the new one.
func TestRealStackWritesItsZoneFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	directory := t.TempDir()
	domain := freshDomain(t)
	serials := make([]int, 0, 2)
	for i := 0; i < 2; i++ {
		controller := didOf(newKey(t))
		stack := startRealStack(t, ctx, domain, controller, "", "AW_COMMAND_DNS_ZONE_DIR="+directory)
		records, err := stack.TXTResolver().LookupTXT(ctx, "_awid."+domain)
		if err != nil {
			t.Fatal(err)
		}
		zone, err := os.ReadFile(filepath.Join(directory, domain+".zone"))
		if err != nil {
			t.Fatalf("stack %d wrote no zone file: %v", i+1, err)
		}
		text := string(zone)
		want := fmt.Sprintf("_awid.%s. 1 IN TXT %q\n", domain, strings.Join(records, ""))
		if !strings.HasPrefix(text, "$ORIGIN "+domain+".\n") || !strings.Contains(text, want) || !strings.Contains(text, "controller="+controller) {
			t.Fatalf("stack %d zone file:\n%s\nwant origin %s. and %s", i+1, text, domain, want)
		}
		var serial int
		fields := strings.Fields(text[strings.Index(text, "(")+1:])
		if serial, err = strconv.Atoi(fields[0]); err != nil {
			t.Fatalf("stack %d zone serial %q: %v", i+1, fields[0], err)
		}
		serials = append(serials, serial)
	}
	if serials[1] <= serials[0] {
		t.Fatalf("serials %v; a rewrite must raise the serial", serials)
	}
}

// A live record file's answers change as its test publishes, and zone files
// hold the records written at start, so the fixture refuses the two together
// before it reads its PostgreSQL or Redis settings: with neither set, the
// refusal names both selectors, nothing is ready and no zone file is written.
func TestRealStackRefusesALiveRecordWithZoneFiles(t *testing.T) {
	directory := t.TempDir()
	command := fixtureCommand(t)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "PGHOST=") && !strings.HasPrefix(entry, "REDIS_URL=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env,
		"AW_COMMAND_DNS_RECORD_FILE="+filepath.Join(t.TempDir(), "record"),
		"AW_COMMAND_DNS_ZONE_DIR="+directory,
	)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err == nil {
		t.Fatalf("the fixture started with both selectors; stdout %s", stdout.Bytes())
	}
	if stdout.Len() != 0 {
		t.Fatalf("the refused fixture published %q", stdout.Bytes())
	}
	refusal := stderr.String()
	if !strings.Contains(refusal, "AW_COMMAND_DNS_RECORD_FILE and AW_COMMAND_DNS_ZONE_DIR cannot be set together") {
		t.Fatalf("the fixture's refusal %q", refusal)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Fatalf("the refused fixture wrote %v (%v)", entries, err)
	}
}
