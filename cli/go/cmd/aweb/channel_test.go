package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

// Without a standing home there is nothing to deliver to: refused before node
// is started.
func TestChannelStdioRefusesWithoutAStandingHome(t *testing.T) {
	w := newWakeWorld(t)
	r := w.run("", "channel", "stdio", "--identity-home", w.frozenHome("frozen-seat"))
	if r.exit == 0 || r.stdout == "" && r.stderr == "" {
		t.Fatalf("a frozen home was accepted: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "[aweb-channel]") {
		t.Fatalf("node ran for a refused home: %q", r.stderr)
	}
}

// The channel's stores live at aweb's own config location, keyed by home:
// never in the standing home, whose table names every file it may hold, and
// never under ~/.config/aw.
func TestChannelStdioInitKeepsItsStoresInAwebsConfig(t *testing.T) {
	init, err := channelStdioInit("/u/home", "/seats/one", "/bin/aweb")
	if err != nil {
		t.Fatal(err)
	}
	if init.IdentityHome != "/seats/one" || init.AwCommand != "/bin/aweb" {
		t.Fatalf("init %+v", init)
	}
	if init.PinStorePath != filepath.Join("/u/home", ".config", "aweb-standing", "known_agents.yaml") {
		t.Fatalf("pin store %s", init.PinStorePath)
	}
	for _, path := range []string{init.DeliveryStorePath, init.UndeliveredLogPath} {
		if !strings.HasPrefix(path, filepath.Join("/u/home", ".config", "aweb-standing", "channel")+string(filepath.Separator)) || strings.HasPrefix(path, "/seats/one") {
			t.Fatalf("store %s is outside aweb's channel directory", path)
		}
	}
	other, _ := channelStdioInit("/u/home", "/seats/two", "/bin/aweb")
	if other.DeliveryStorePath == init.DeliveryStorePath {
		t.Fatalf("two homes share a delivery store: %s", init.DeliveryStorePath)
	}
}

// The embedded bundle runs under node with the init aweb passes, and fails
// closed on a standing home with no service binding, writing nothing into
// the home or the frozen client's config.
func TestChannelStdioRunsTheEmbeddedBundleAndFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("node is required for the channel stdio bundle")
	}
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	before := homeEntries(t, seat)
	r := w.run("", "channel", "stdio", "--identity-home", seat)
	// channel-core's own config resolution refuses a home with no service
	// binding (workspace.yaml).
	if r.exit == 0 || !strings.Contains(r.stderr, "[aweb-channel] fatal") || !strings.Contains(r.stderr, "not initialized") {
		t.Fatalf("the bundle did not run and fail closed: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	if after := homeEntries(t, seat); !slices.Equal(before, after) {
		t.Fatalf("the standing home was written: %v -> %v", before, after)
	}
	if _, err := os.Stat(filepath.Join(w.home, ".config", "aw")); !os.IsNotExist(err) {
		t.Fatalf("the frozen client's config was touched: %v", err)
	}
}

func homeEntries(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

const channelTeam = "backend:awebai.org"

// boundSeat writes a standing home the way aw writes a connected one: a
// signing key and identity pinned to the registry, a team membership with its
// certificate naming the service, and workspace.yaml bound to base.
func (w *wakeWorld) boundSeat(name, base, teamService string) string {
	w.t.Helper()
	root := w.standingHome(name)
	pub, priv, err := awid.GenerateKeypair()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), priv); err != nil {
		w.t.Fatal(err)
	}
	did := awid.ComputeDIDKey(pub)
	writeIdentity(w.t, root, awconfig.WorktreeIdentity{DID: did, RegistryURL: "https://api.awdid.org"})
	_, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: channelTeam, MemberDIDKey: did, Alias: "seat", IdentityScope: awid.IdentityModeLocal})
	if err != nil {
		w.t.Fatal(err)
	}
	certPath, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(root, channelTeam, cert)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := awconfig.SaveTeamStateToIdentityHome(root, &awconfig.TeamState{ActiveTeam: channelTeam, Memberships: []awconfig.TeamMembership{{
		TeamID: channelTeam, Alias: "seat", CertPath: certPath, RegistryURL: "https://api.awdid.org", AwebURL: teamService,
	}}}); err != nil {
		w.t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(root, "workspace.yaml"), &awconfig.WorktreeWorkspace{
		AwebURL: base, Memberships: []awconfig.WorktreeMembership{{TeamID: channelTeam, Alias: "seat", CertPath: certPath}},
	}); err != nil {
		w.t.Fatal(err)
	}
	return root
}

// recordingService records the paths of the requests it is sent.
type recordingService struct {
	URL   string
	mu    sync.Mutex
	paths []string
}

func newRecordingService(t *testing.T) *recordingService {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &recordingService{URL: "http://" + listener.Addr().String()}
	server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		service.mu.Lock()
		service.paths = append(service.paths, r.URL.Path)
		service.mu.Unlock()
		rw.WriteHeader(http.StatusServiceUnavailable)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return service
}

func (s *recordingService) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

// startChannel runs `aweb channel stdio` for a home, with the frozen client's
// selectors in its environment pointing at frozen, and stops it after wait.
func (w *wakeWorld) startChannel(home string, frozen *recordingService, wait time.Duration) (int, string) {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, awebBinary(w.t), "channel", "stdio", "--identity-home", home)
	cmd.Dir = w.instance
	// Stop it as an integration would: an interrupt, then the pipes close.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH"),
		"AWEB_URL=" + frozen.URL, "AWID_REGISTRY_URL=" + frozen.URL, "AWEB_IDENTITY_HOME=" + w.frozen, "AW_BIN=/nonexistent/aw"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	defer stdin.Close()
	exit := 0
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exit = exitErr.ExitCode()
		} else {
			w.t.Fatal(err)
		}
	}
	return exit, stderr.String()
}

// A crossed binding, a team naming another service than workspace.yaml, is
// refused before node starts: nothing is sent to either service.
func TestChannelStdioRefusesAnUnverifiedBindingBeforeAnyRequest(t *testing.T) {
	w := newWakeWorld(t)
	bound, other, frozen := newRecordingService(t), newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", other.URL+"/mount")
	exit, stderr := w.startChannel(seat, frozen, 10*time.Second)
	if exit == 0 || strings.Contains(stderr, "[aweb-channel]") || !strings.Contains(stderr, "crossed") {
		t.Fatalf("a crossed binding was not refused before node: exit %d stderr %q", exit, stderr)
	}
	for name, service := range map[string]*recordingService{"bound": bound, "other": other, "frozen": frozen} {
		if paths := service.seen(); len(paths) != 0 {
			t.Fatalf("the %s service was sent %v", name, paths)
		}
	}
}

// A verified binding with a mount: every signed request goes to that exact
// mount, and none to the frozen selectors present in the environment.
func TestChannelStdioSendsOnlyToTheVerifiedMount(t *testing.T) {
	w := newWakeWorld(t)
	bound, frozen := newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", bound.URL+"/mount")
	_, stderr := w.startChannel(seat, frozen, 8*time.Second)
	paths := bound.seen()
	if len(paths) == 0 {
		t.Fatalf("the verified service was sent nothing; stderr %q", stderr)
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, "/mount/v1/") {
			t.Fatalf("a request missed the mount: %s (all %v)", path, paths)
		}
	}
	if seen := frozen.seen(); len(seen) != 0 {
		t.Fatalf("the frozen selectors were used: %v", seen)
	}
}
