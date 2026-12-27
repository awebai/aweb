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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/testhome"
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
	PeerServerURL     string `json:"peer_server_url"`
	DNSPort           int    `json:"dns_port"`
	RegistryCAFile    string `json:"registry_ca_file"`
	// RevocationWindowSeconds is the longest a revocation may take to reach
	// the server through its cached revocation list.
	RevocationWindowSeconds int `json:"revocation_window_seconds"`
	// Database is the PostgreSQL database the stack created, and drops when
	// it stops.
	Database string `json:"database"`
	// TeamDatabase is the second registry's, when the stack runs one.
	TeamDatabase string `json:"team_database"`
	// redis is the address of the stack's private Redis.
	redis string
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

// The environment and directory this test process started with: what it
// shares between tests is built and run in them, whatever the test that first
// needs it has changed.
var processEnviron []string
var processDirectory string

func TestMain(m *testing.M) {
	if zone := os.Getenv(clientZoneEnv); zone != "" {
		os.Exit(runAsClient(zone))
	}
	// The test runner can itself be an agent. Clear its markers before tests
	// run in-process or start clients. The client path above keeps markers
	// that a fixture deliberately passes to test a refusal.
	for _, name := range slices.Concat(agentRuntimeMarkers, []string{"OATS_HOME"}) {
		if err := os.Unsetenv(name); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	proxy, err := startLoopbackProxy()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Set before any client reads it: Go reads the proxy environment once. The
	// Python helpers take the small letters first, which the egress guard sets.
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
		if err := os.Setenv(name, proxy); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	// The egress guard (scripts/test-egress/native.py) keeps .test from its own
	// proxy. This one is the way to teamRegistryHost, and where networkDown is:
	// a computer whose hosts file has that name would go past both.
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		if direct, set := os.LookupEnv(name); set {
			hosts := slices.DeleteFunc(strings.Split(direct, ","), func(host string) bool { return strings.TrimSpace(host) == ".test" })
			if err := os.Setenv(name, strings.Join(hosts, ",")); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	}
	// Tests isolate HOME, but their offline uv runs must keep the parent's
	// populated cache: a project without a prepared environment builds from it.
	cacheDir := exec.Command("uv", "cache", "dir")
	cacheDir.Env = append(os.Environ(), "HOME="+testhome.Real)
	cache, err := cacheDir.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve parent uv cache: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("UV_CACHE_DIR", strings.TrimSpace(string(cache))); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if processDirectory, err = os.Getwd(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	processEnviron = os.Environ()
	status := m.Run()
	for _, err := range []error{stopSharedStacks(), removeSharedBinary()} {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			status = 1
		}
	}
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

// networkDown makes every registry named through the proxy unreachable.
var networkDown atomic.Bool

func proxyConnect(client net.Conn) {
	defer client.Close()
	if networkDown.Load() {
		return
	}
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

// clientFrameworkEnv gives that client the test's framework: the JSON of a
// frameworkbundle.Framework, as useFramework does in this process.
const clientFrameworkEnv = "AWEB_TEST_CLIENT_FRAMEWORK"

func runAsClient(zone string) int {
	net.DefaultResolver = zoneResolver(zone)
	if given := os.Getenv(clientFrameworkEnv); given != "" {
		var framework frameworkbundle.Framework
		if err := json.Unmarshal([]byte(given), &framework); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		foregroundFramework = func() (frameworkbundle.Framework, error) { return framework, nil }
	}
	return run()
}

// privateRedis starts a redis-server of this test's own, with no
// persistence, and stops it when the test ends.
func privateRedis(t *testing.T) string {
	t.Helper()
	url, stop, err := startRedis()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return url
}

// startRedis starts a private redis-server, with no persistence, and returns
// its URL and what stops it.
func startRedis() (string, func(), error) {
	reserved, err := reserveFixturePort()
	if err != nil {
		return "", nil, err
	}
	return startRedisAt(reserved.Port, reserved.release, reserved.done)
}

// startRedisAt starts redis-server on port, calling release just before it
// binds and done once it is stopped.
func startRedisAt(port int, release, done func()) (string, func(), error) {
	directory, err := os.MkdirTemp("", "aweb-redis-")
	if err != nil {
		done()
		return "", nil, err
	}
	server := exec.Command("redis-server", "--port", strconv.Itoa(port), "--bind", "127.0.0.1",
		"--save", "", "--appendonly", "no", "--dir", directory)
	release()
	if err := server.Start(); err != nil {
		done()
		_ = os.RemoveAll(directory)
		return "", nil, fmt.Errorf("start redis-server: %w", err)
	}
	stop := func() {
		_ = server.Process.Kill()
		_ = server.Wait()
		_ = os.RemoveAll(directory)
		done()
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if err := awaitRedis(address, 10*time.Second); err != nil {
		stop()
		return "", nil, err
	}
	return "redis://" + address + "/0", stop, nil
}

// awaitRedis waits until the server on address answers PING with +PONG. A
// listener alone is not Redis: when redis-server cannot bind its port,
// whatever else holds it accepts (aweb-adzj.37). Any other answer is a
// foreign server and fails at once; Redis's -LOADING, no answer yet or no
// listener yet is waited out until timeout.
func awaitRedis(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	last := errors.New("no answer yet")
	for time.Now().Before(deadline) {
		answer, err := pingRedis(address)
		switch {
		case err != nil:
			last = err
		case answer == "+PONG\r\n":
			return nil
		case strings.HasPrefix(answer, "-LOADING"):
			last = fmt.Errorf("still loading: %q", answer)
		default:
			return fmt.Errorf("a foreign server answered on the Redis fixture's port %s: PING got %q, not +PONG", address, answer)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("redis-server did not answer PING with +PONG on %s: %w", address, last)
}

// pingRedis sends one PING and reads the first answer line.
func pingRedis(address string) (string, error) {
	conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}

// fixtureCommand runs aweb_fixture.py in the server project's environment.
func fixtureCommand() *exec.Cmd {
	repository := filepath.Join(processDirectory, "../../../../..")
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", filepath.Join(repository, "server"),
		"python", filepath.Join(repository, "scripts/test-egress/aweb_fixture.py"))
	command.Dir = processDirectory
	return command
}

// stackRun is a running aweb_fixture.py.
type stackRun struct {
	realStack
	command *exec.Cmd
	input   io.WriteCloser
	output  *bufio.Scanner
	redis   func()
	// leased is set while a test holds this stack as its own.
	leased   bool
	lastUsed time.Time
}

// A fixture can open four two-connection pools (registry, team registry,
// server and peer server) plus one reserved teardown connection. Startup
// uses at most two administrative connections, before the pools open.
// Three live stacks per test process budget at most 27 connections.
// Most stacks have two pools.
// Count both leased and private stacks, and reclaim idle stacks first.
const maxLiveStackRuns = 3

var liveStackRuns atomic.Int32

func reserveStackRun() error {
	if liveStackRuns.Load() >= maxLiveStackRuns {
		var idleKey string
		var oldest *stackRun
		for key, run := range sharedStacks {
			if !run.leased && (oldest == nil || run.lastUsed.Before(oldest.lastUsed)) {
				oldest, idleKey = run, key
			}
		}
		if oldest == nil {
			return fmt.Errorf("real-stack fixture limit (%d) reached: all stacks are in use", maxLiveStackRuns)
		}
		delete(sharedStacks, idleKey)
		if err := oldest.stop(); err != nil {
			return fmt.Errorf("stop idle real-stack fixture: %w", err)
		}
	}
	liveStackRuns.Add(1)
	return nil
}

// runStack starts the fixture on environ with settings and waits until it is
// ready. It needs PGHOST for the host PostgreSQL, where the fixture creates
// and drops its own database.
func runStack(environ []string, settings map[string]string) (_ *stackRun, err error) {
	if os.Getenv("PGHOST") == "" {
		return nil, errors.New("PGHOST must name the host PostgreSQL for the real AWID stack")
	}
	if err := reserveStackRun(); err != nil {
		return nil, err
	}
	redisURL, stopRedis, err := startRedis()
	if err != nil {
		liveStackRuns.Add(-1)
		return nil, err
	}
	run := &stackRun{command: fixtureCommand(), redis: stopRedis}
	defer func() {
		if err != nil {
			err = errors.Join(err, run.stop())
		}
	}()
	run.command.Env = slices.Clone(environ)
	for name, value := range settings {
		run.command.Env = append(run.command.Env, name+"="+value)
	}
	// A fixture always uses the Redis process it owns, even when a caller
	// has a different REDIS_URL in its environment or settings.
	run.command.Env = append(run.command.Env, "REDIS_URL="+redisURL)
	run.command.Stderr = os.Stderr
	if run.input, err = run.command.StdinPipe(); err != nil {
		return nil, err
	}
	output, err := run.command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	run.output = bufio.NewScanner(output)
	if err := run.command.Start(); err != nil {
		return nil, fmt.Errorf("start the real stack: %w", err)
	}
	if !run.output.Scan() {
		return nil, errors.New("the real stack exited before publishing readiness")
	}
	if err := json.Unmarshal(run.output.Bytes(), &run.realStack); err != nil {
		return nil, fmt.Errorf("real stack readiness %q: %w", run.output.Bytes(), err)
	}
	run.realStack.redis = strings.TrimSuffix(strings.TrimPrefix(redisURL, "redis://"), "/0")
	if run.RegistryURL == "" || run.DNSPort == 0 {
		return nil, fmt.Errorf("real stack readiness %q lacks the registry or the DNS zone", run.output.Bytes())
	}
	return run, nil
}

// stop closes the fixture's input, at which it drops its database and exits.
func (r *stackRun) stop() error {
	defer liveStackRuns.Add(-1)
	defer r.redis()
	if r.command.Process == nil {
		return nil
	}
	if err := r.input.Close(); err != nil {
		return fmt.Errorf("close the real stack's input: %w", err)
	}
	if err := r.command.Wait(); err != nil {
		return fmt.Errorf("real stack: %w", err)
	}
	return nil
}

// lease gives the stack one test's settings, in place of the last test's:
// its domains in the DNS zone, its request receipts, its evidence windows,
// and a rate limit allowance nothing has used.
func (r *stackRun) lease(settings map[string]string) error {
	line, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	if _, err := r.input.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("lease the real stack: %w", err)
	}
	if !r.output.Scan() {
		return errors.New("the real stack exited before answering a lease")
	}
	var answer struct {
		Leased                  string `json:"leased"`
		RevocationWindowSeconds int    `json:"revocation_window_seconds"`
	}
	if err := json.Unmarshal(r.output.Bytes(), &answer); err != nil || answer.Leased != settings["AW_COMMAND_DOMAIN"] {
		return fmt.Errorf("the real stack answered the lease of %q with %q (%v)", settings["AW_COMMAND_DOMAIN"], r.output.Bytes(), err)
	}
	r.RevocationWindowSeconds = answer.RevocationWindowSeconds
	return nil
}

// leasedSettings are the settings that belong to one test on a shared stack
// (aweb_fixture.py's LEASED).
var leasedSettings = []string{
	"AW_COMMAND_DOMAIN", "AW_COMMAND_CONTROLLER", "AW_COMMAND_DNS_REGISTRY", "AW_COMMAND_DNS_RECORD_FILE",
	"AW_COMMAND_TEAM_REGISTRY_DOMAIN", "AW_COMMAND_TEAM_REGISTRY_CONTROLLER", "AW_COMMAND_HTTP_RECEIPTS",
	"AW_COMMAND_EVIDENCE_SECONDS",
}

// shortEvidence, with shortEvidenceSetting among a test's settings, is how
// long its services use what they read of a revocation or of an ID's status
// before they read it again, for a test that waits for that. The product's 60
// seconds are held by awid/tests/test_registry_client.py.
const shortEvidence = 5 * time.Second

var shortEvidenceSetting = fmt.Sprintf("AW_COMMAND_EVIDENCE_SECONDS=%d", int(shortEvidence.Seconds()))

// slowMachine is what a wait for evidence adds for commands on a loaded
// machine. With shortEvidence it stays below the product's 60 seconds.
const slowMachine = 30 * time.Second

// sharedSettings are the settings of a stack that tests share: those that
// ask for the same ones share a stack.
var sharedSettings = []string{
	"AW_COMMAND_STANDING", "AW_COMMAND_SERVER_HOST", "AW_COMMAND_SERVER_MOUNT",
	"AW_COMMAND_SERVER_PUBLIC_ORIGIN", "AW_COMMAND_SERVER_REGISTRY",
	"AW_COMMAND_TLS_DIR", "AWEB_MEMBER_STANDING",
}

// sharedStacks are this process's, by what sharedStackKey tells apart.
var sharedStacks = map[string]*stackRun{}

// sharedStackKey names the shared stack that serves settings. A test whose
// settings change how the services behave, or that has any in its
// environment, where a lease does not look, has a stack of its own.
func sharedStackKey(settings map[string]string) (string, bool) {
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "AW_COMMAND_") || slices.Contains(sharedSettings, name) {
			return "", false
		}
	}
	var key []string
	for name, value := range settings {
		switch {
		case slices.Contains(sharedSettings, name):
			key = append(key, name+"="+value)
		case !slices.Contains(leasedSettings, name):
			return "", false
		}
	}
	// The second registry and the receipts are part of the stack; which
	// domain and which file they serve is the lease's.
	for _, name := range []string{"AW_COMMAND_TEAM_REGISTRY_DOMAIN", "AW_COMMAND_HTTP_RECEIPTS"} {
		if settings[name] != "" {
			key = append(key, name)
		}
	}
	slices.Sort(key)
	return strings.Join(key, " "), true
}

func stopSharedStacks() error {
	var stopping sync.WaitGroup
	errs := make(chan error, len(sharedStacks))
	for _, run := range sharedStacks {
		stopping.Go(func() { errs <- run.stop() })
	}
	stopping.Wait()
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	return errors.Join(all...)
}

// startRealStack gives t the real stack for domain, whose _awid record names
// controller and, when dnsRegistry is set, that explicit registry. env adds
// fixture settings, such as AW_COMMAND_SERVER_HOST and
// AW_COMMAND_SERVER_MOUNT. Tests that ask for the same settings take turns on
// one stack; one whose settings cannot be shared, or that holds that stack
// already, has its own.
func startRealStack(t *testing.T, ctx context.Context, domain, controller, dnsRegistry string, env ...string) realStack {
	t.Helper()
	settings := map[string]string{
		"AW_COMMAND_TLS_DIR":      testRegistryTLSDirectory(t),
		"AW_COMMAND_DOMAIN":       domain,
		"AW_COMMAND_CONTROLLER":   controller,
		"AW_COMMAND_DNS_REGISTRY": dnsRegistry,
	}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		settings[name] = value
	}
	key, shareable := sharedStackKey(settings)
	run := sharedStacks[key]
	if !shareable || (run != nil && run.leased) {
		// The stack must outlive the test's own context, which is cancelled
		// before cleanup stops it.
		own, err := runStack(os.Environ(), settings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := own.stop(); err != nil {
				t.Error(err)
			}
		})
		return own.realStack
	}
	if run == nil {
		var err error
		if run, err = runStack(processEnviron, settings); err != nil {
			t.Fatal(err)
		}
		sharedStacks[key] = run
	}
	lease := map[string]string{}
	for _, name := range leasedSettings {
		lease[name] = settings[name]
	}
	if err := run.lease(lease); err != nil {
		t.Fatal(err)
	}
	run.leased = true
	t.Cleanup(func() {
		run.leased = false
		run.lastUsed = time.Now()
		if err := run.lease(map[string]string{}); err != nil {
			t.Error(err)
		}
	})
	return run.realStack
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

func TestRealStackReclaimsIdleTopologies(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// Each mount has its own stack configuration. Finished tests return
	// their leases, so creating another topology can reclaim an idle one.
	for _, mount := range []string{"/budget-one", "/budget-two", "/budget-three", "/budget-four"} {
		t.Run(mount, func(t *testing.T) {
			startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "", "AW_COMMAND_SERVER_MOUNT="+mount)
			if n := len(sharedStacks); n > 3 {
				t.Fatalf("%d cached stacks, want at most three", n)
			}
		})
	}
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
	command := fixtureCommand()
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
