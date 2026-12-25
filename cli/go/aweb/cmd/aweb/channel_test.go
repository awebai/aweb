package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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

// A standing home with no service binding is refused before node starts,
// and nothing is written into the home or the frozen client's config.
func TestChannelStdioRefusesAHomeWithNoServiceBinding(t *testing.T) {
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	before := homeEntries(t, seat)
	r := w.run("", "channel", "stdio", "--identity-home", seat)
	if r.exit == 0 || strings.Contains(r.stderr+r.stdout, "[aweb-channel]") || !strings.Contains(r.stderr+r.stdout, "service binding") {
		t.Fatalf("an unbound home was not refused before node: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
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
	// The channel's requests carry the statement the home keeps, so a test
	// channel asks no registry for one.
	if base == teamService {
		keepStanding(w.t, resolvedHome(w.t, root), channelTeam)
	}
	return root
}

// Every team request of the channel carries the home's member standing in
// its signed payload (docs/team-auth-envelope-v2.md): the stream and the
// presence heartbeat.
func TestChannelStdioRequestsCarryTheirMemberStanding(t *testing.T) {
	w := newWakeWorld(t)
	bound, frozen := newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", bound.URL+"/mount")
	_, stderr := w.startChannel(seat, frozen, bound.asked)
	signed, err := standinghome.LoadSignedService(resolvedHome(t, seat), channelTeam)
	if err != nil {
		t.Fatal(err)
	}
	var kept any
	if err := json.Unmarshal([]byte(signed.Membership.Standing.Statement), &kept); err != nil {
		t.Fatal(err)
	}
	paths := bound.seen()
	for _, want := range []string{"/mount/v1/events/stream", "/mount/v1/agents/heartbeat"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("no request to %s: %v (stderr %q)", want, paths, stderr)
		}
	}
	for i, carried := range bound.standing() {
		if !reflect.DeepEqual(carried, []any{kept}) {
			t.Fatalf("%s carried standing %v, not the home's %v", paths[i], carried, kept)
		}
	}
	bound.wantSentAs(t, userAgent("aweb-channel"))
}

// recordingService records the paths of the requests it is sent, the team
// each signed request's certificate names, the standing it carries, and what
// it was sent as (User-Agent).
type recordingService struct {
	URL   string
	mu    sync.Mutex
	paths []string
	teams []string
	// agents are the requests' User-Agents.
	agents []string
	// payloads are the requests' signed payloads.
	payloads []map[string]any
}

func newRecordingService(t *testing.T) *recordingService {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &recordingService{URL: "http://" + listener.Addr().String()}
	server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		team := ""
		if header := r.Header.Get("X-AWID-Team-Certificate"); header != "" {
			var cert struct {
				Team string `json:"team_id"`
			}
			if data, err := base64.StdEncoding.DecodeString(header); err == nil && json.Unmarshal(data, &cert) == nil {
				team = cert.Team
			}
		}
		var payload map[string]any
		if data, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload")); err == nil {
			_ = json.Unmarshal(data, &payload)
		}
		service.mu.Lock()
		service.payloads = append(service.payloads, payload)
		service.paths = append(service.paths, r.URL.Path)
		service.teams = append(service.teams, team)
		service.agents = append(service.agents, r.Header.Get("User-Agent"))
		service.mu.Unlock()
		rw.WriteHeader(http.StatusServiceUnavailable)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return service
}

// asked is true when the service was sent each kind of request that a channel
// makes of a service that refuses them: the presence heartbeat, the event
// stream, and the stream again after its first wait.
func (s *recordingService) asked() bool {
	return s.sent("/mount/v1/events/stream") >= 2 && s.sent("/mount/v1/agents/heartbeat") >= 1
}

// sent is how many requests to path the service was sent.
func (s *recordingService) sent(path string) int {
	count := 0
	for _, seen := range s.seen() {
		if seen == path {
			count++
		}
	}
	return count
}

// wantSentAs fails unless the service was sent requests, all of them as want.
func (s *recordingService) wantSentAs(t *testing.T, want string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.agents) == 0 {
		t.Fatal("the service was sent no request")
	}
	for i, agent := range s.agents {
		if agent != want {
			t.Errorf("%s was sent as %q, want %q", s.paths[i], agent, want)
		}
	}
}

func (s *recordingService) signedAs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.teams...)
}

func (s *recordingService) standing() []any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{}
	for _, payload := range s.payloads {
		out = append(out, payload["standing"])
	}
	return out
}

func (s *recordingService) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

// channelLimit ends a channel in which the event that its test waits for never
// comes. The test then fails.
const channelLimit = 2 * time.Minute

// startChannel runs `aweb channel stdio` for a home, with the frozen client's
// selectors in its environment pointing at frozen, until seen is true, and
// then stops it. With no seen, the channel must end by itself. A test waits
// for the event that it is about, never for a time: how long node takes to
// start depends on the load of the machine.
func (w *wakeWorld) startChannel(home string, frozen *recordingService, seen func() bool) (int, string) {
	w.t.Helper()
	return w.startChannelWithPath(home, frozen, seen, os.Getenv("PATH"))
}

func (w *wakeWorld) startChannelWithPath(home string, frozen *recordingService, seen func() bool, path string) (int, string) {
	w.t.Helper()
	var event func(_, _ string) bool
	if seen != nil {
		event = func(_, _ string) bool { return seen() }
	}
	exit, _, stderr := w.runChannel(home, frozen, event, path)
	return exit, stderr
}

// runChannel is startChannelWithPath that also answers what the channel wrote
// on stdout, and whose seen reads what the channel wrote until now.
func (w *wakeWorld) runChannel(home string, frozen *recordingService, seen func(stdout, stderr string) bool, path string, env ...string) (int, string, string) {
	w.t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), channelLimit)
	defer stop()
	cmd := exec.CommandContext(ctx, awebBinary(w.t), "channel", "stdio", "--identity-home", home)
	cmd.Dir = w.instance
	cmd.Env = []string{"HOME=" + w.home, "PATH=" + path,
		"AWEB_URL=" + frozen.URL, "AWID_REGISTRY_URL=" + frozen.URL, "AWEB_IDENTITY_HOME=" + w.frozen, "AW_BIN=/nonexistent/aw"}
	cmd.Env = append(cmd.Env, env...)
	// Files, because the test reads them while the channel writes them.
	logs := w.t.TempDir()
	for name, stream := range map[string]*io.Writer{"stdout": &cmd.Stdout, "stderr": &cmd.Stderr} {
		file, err := os.Create(filepath.Join(logs, name))
		if err != nil {
			w.t.Fatal(err)
		}
		defer file.Close()
		*stream = file
	}
	wrote := func(name string) string {
		data, err := os.ReadFile(filepath.Join(logs, name))
		if err != nil {
			w.t.Fatal(err)
		}
		return string(data)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	// Stop it as an integration would: an interrupt, then its input closes.
	// The channel's node reads its input, and ends when that does.
	cmd.Cancel = func() error { return errors.Join(cmd.Process.Signal(os.Interrupt), stdin.Close()) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		// Wait's error is no fault of a channel that was stopped. When node
		// sees its input close before aweb sees the interrupt, aweb ends with
		// 0, and Wait answers the context's error for that.
		_ = cmd.Wait()
		close(ended)
	}()
	came, running := false, true
	for running && !came {
		select {
		case <-ended:
			running = false
		case <-time.After(20 * time.Millisecond):
		}
		came = seen != nil && seen(wrote("stdout"), wrote("stderr"))
	}
	late := ctx.Err() != nil
	stop()
	<-ended
	exit, stdout, stderr := cmd.ProcessState.ExitCode(), wrote("stdout"), wrote("stderr")
	switch {
	case seen == nil && late:
		w.t.Errorf("the channel did not end by itself in %s: stdout %q, stderr %q", channelLimit, stdout, stderr)
	case seen != nil && !came:
		w.t.Errorf("the channel ended with %d, and what the test waits for did not come (limit %s): stdout %q, stderr %q", exit, channelLimit, stdout, stderr)
	}
	return exit, stdout, stderr
}

// Each change of the stream's state is a typed line on stdout, beside the
// awakenings (packages/channel-core/src/stdio_wire.ts): a service that answers
// 503 leaves the stream disconnected, and the reader is told so in a line it
// can never take for an awakening.
func TestChannelStdioWritesTheStreamStateAsATypedLine(t *testing.T) {
	w := newWakeWorld(t)
	bound, frozen := newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", bound.URL+"/mount")
	// The third request comes only after the channel wrote all that it writes
	// about the first failure and about a later one.
	_, stdout, stderr := w.runChannel(seat, frozen, func(_, _ string) bool {
		return bound.sent("/mount/v1/events/stream") >= 3
	}, os.Getenv("PATH"))
	var states []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("stdout line is not JSON: %q (stdout %q, stderr %q)", line, stdout, stderr)
		}
		if record["type"] != "stream_state" {
			t.Fatalf("a failing stream wrote a line that is not its state: %q", line)
		}
		states = append(states, record)
	}
	if len(states) == 0 || states[0]["state"] != "disconnected" {
		t.Fatalf("no disconnected state line on stdout: %q (stderr %q)", stdout, stderr)
	}
	retry, ok := states[0]["retry_in_ms"].(float64)
	if !ok || retry <= 0 || retry != float64(int64(retry)) {
		t.Fatalf("the disconnected line carries no retry in whole milliseconds: %v", states[0])
	}
	if !strings.Contains(stderr, "aweb: event stream disconnected") {
		t.Fatalf("stderr lost its text diagnostic: %q", stderr)
	}
}

// mailService serves one mail to a standing seat: the event stream announces
// it, the roster names its sender, and the inbox returns it with a signature
// that does not verify, so the channel withholds its content.
func newMailService(t *testing.T) string {
	t.Helper()
	sender := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	senderDID := awid.ComputeDIDKey(sender.Public().(ed25519.PublicKey))
	// Copied from internal/wake/signed_message_test.go (signedMessageFrom),
	// with a zero signature: a message that claims bob and does not verify.
	payload := map[string]any{"type": "mail", "subject": "", "body": "withheld body", "from": "bob", "from_did": senderDID,
		"message_id": "mail-1", "conversation_id": "conv-1", "timestamp": "2026-01-01T00:00:00Z"}
	canonical, err := awid.CanonicalJSONValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	message := map[string]any{"message_id": "mail-1", "conversation_id": "conv-1", "from_alias": "bob", "body": "withheld body",
		"created_at": "2026-01-01T00:00:00Z", "from_did": senderDID, "signed_payload": canonical,
		"signature": base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/events/stream":
			rw.Header().Set("Content-Type", "text/event-stream")
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte("event: connected\ndata: {\"agent_id\":\"a-1\",\"team_id\":\"" + channelTeam + "\"}\n\n" +
				"event: actionable_mail\ndata: {\"message_id\":\"mail-1\",\"conversation_id\":\"conv-1\",\"from_alias\":\"bob\",\"wake_mode\":\"prompt\"}\n\n"))
			rw.(http.Flusher).Flush()
			<-r.Context().Done()
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/agents":
			_ = json.NewEncoder(rw).Encode(map[string]any{"team_id": channelTeam, "agents": []map[string]any{{
				"alias": "bob", "did_key": senderDID, "identity_scope": "local"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/messages/inbox":
			_ = json.NewEncoder(rw).Encode(map[string]any{"messages": []map[string]any{message}})
		default:
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + listener.Addr().String()
}

// A standing seat reads its mail with its own client and home: the withheld
// notice teaches the aweb binary that runs the channel, with the seat's home,
// quoted, and never aw.
func TestChannelStdioTeachesTheBoundClientInAWithheldNotice(t *testing.T) {
	w := newWakeWorld(t)
	base, frozen := newMailService(t), newRecordingService(t)
	seat := w.boundSeat("seat", base+"/mount", base+"/mount")
	_, stdout, stderr := w.runChannel(seat, frozen, func(stdout, _ string) bool {
		return strings.Contains(stdout, `"content_withheld":"true"`)
	}, os.Getenv("PATH"))
	var notice string
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var record struct {
			Kind    string            `json:"kind"`
			Content string            `json:"content"`
			Meta    map[string]string `json:"meta"`
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Kind == "mail" && record.Meta["content_withheld"] == "true" {
			notice = record.Content
		}
	}
	if notice == "" {
		t.Fatalf("no withheld mail awakening on stdout: %q (stderr %q)", stdout, stderr)
	}
	quote := func(path string) string { return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'" }
	want := "To read it deliberately, use " + quote(awebBinary(t)) + " --identity-home " + quote(seat) + " mail "
	if !strings.Contains(notice, want) || strings.Contains(notice, "use aw ") || strings.Contains(notice, "withheld body") {
		t.Fatalf("withheld notice does not teach the bound client and home:\n%s\nwant it to contain %q", notice, want)
	}
}

// newChatService serves two unread messages of one chat to a standing seat, and
// records the requests that mark the chat read.
func newChatService(t *testing.T) (string, func() []string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var read []string
	server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/events/stream":
			rw.Header().Set("Content-Type", "text/event-stream")
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte("event: connected\ndata: {\"agent_id\":\"a-1\",\"team_id\":\"" + channelTeam + "\"}\n\n" +
				"event: actionable_chat\ndata: {\"message_id\":\"chat-1\",\"session_id\":\"sess-1\",\"from_alias\":\"bob\",\"wake_mode\":\"prompt\"}\n\n" +
				"event: actionable_chat\ndata: {\"message_id\":\"chat-2\",\"session_id\":\"sess-1\",\"from_alias\":\"bob\",\"wake_mode\":\"prompt\"}\n\n"))
			rw.(http.Flusher).Flush()
			<-r.Context().Done()
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/agents":
			_ = json.NewEncoder(rw).Encode(map[string]any{"team_id": channelTeam, "agents": []map[string]any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/mount/v1/chat/sessions/sess-1/messages":
			_ = json.NewEncoder(rw).Encode(map[string]any{"messages": []map[string]any{{"message_id": r.URL.Query().Get("message_id"), "conversation_id": "sess-1",
				"from_agent": "bob", "body": "hello", "timestamp": "2026-01-01T00:00:00Z", "sender_leaving": false}}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/mount/v1/chat/"):
			mu.Lock()
			read = append(read, r.URL.Path)
			mu.Unlock()
			_, _ = rw.Write([]byte("{}"))
		default:
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), read...)
	}
}

// The channel marks a chat read when it writes it out, unless its reader says
// it marks chat read itself. It takes the messages of one chat one after the
// other: when the second is written out, the first is marked, or never will be.
func TestChannelStdioLeavesChatUnreadForAReaderThatMarksIt(t *testing.T) {
	for _, c := range []struct {
		env  []string
		want []string
	}{
		{nil, []string{"/mount/v1/chat/sessions/sess-1/read", "/mount/v1/chat/sessions/sess-1/read"}},
		{[]string{"AWEB_CHANNEL_CHAT_READ=manual"}, nil},
	} {
		w := newWakeWorld(t)
		base, read := newChatService(t)
		seat := w.boundSeat("seat", base+"/mount", base+"/mount")
		_, stdout, stderr := w.runChannel(seat, newRecordingService(t), func(stdout, _ string) bool {
			return strings.Contains(stdout, `"message_id":"chat-2"`) && len(read()) >= len(c.want)
		}, os.Getenv("PATH"), c.env...)
		if !strings.Contains(stdout, `"kind":"chat"`) || !strings.Contains(stdout, `"message_id":"chat-2"`) {
			t.Fatalf("env %v: no chat awakening on stdout: %q (stderr %q)", c.env, stdout, stderr)
		}
		if got := read(); !slices.Equal(got, c.want) {
			t.Fatalf("env %v: the channel marked chat read with %v, want %v", c.env, got, c.want)
		}
	}
}

// A crossed binding, a team naming another service than workspace.yaml, is
// refused before node starts: nothing is sent to either service.
func TestChannelStdioRefusesAnUnverifiedBindingBeforeAnyRequest(t *testing.T) {
	w := newWakeWorld(t)
	bound, other, frozen := newRecordingService(t), newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", other.URL+"/mount")
	exit, stderr := w.startChannel(seat, frozen, nil)
	if exit == 0 || strings.Contains(stderr, "[aweb-channel]") || !strings.Contains(stderr, "service binding") {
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
	_, stderr := w.startChannel(seat, frozen, bound.asked)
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

// addTeam gives a bound seat a second membership, with its own certificate,
// recording service as its server.
func (w *wakeWorld) addTeam(seat, team, service string) {
	w.t.Helper()
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seat, "identity.yaml"))
	if err != nil {
		w.t.Fatal(err)
	}
	_, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: team, MemberDIDKey: identity.DID, Alias: "seat", IdentityScope: awid.IdentityModeLocal})
	if err != nil {
		w.t.Fatal(err)
	}
	certPath, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(seat, team, cert)
	if err != nil {
		w.t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(seat)
	if err != nil {
		w.t.Fatal(err)
	}
	state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: team, Alias: "seat", CertPath: certPath, RegistryURL: "https://api.awdid.org", AwebURL: service})
	if err := awconfig.SaveTeamStateToIdentityHome(seat, state); err != nil {
		w.t.Fatal(err)
	}
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(seat, "workspace.yaml"))
	if err != nil {
		w.t.Fatal(err)
	}
	workspace.Memberships = append(workspace.Memberships, awconfig.WorktreeMembership{TeamID: team, Alias: "seat", CertPath: certPath})
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(seat, "workspace.yaml"), workspace); err != nil {
		w.t.Fatal(err)
	}
}

// The team aweb verified is the team node signs as: when the active team
// changes between aweb's check and node's start, node still signs as the
// verified team A to A's service, and never sends team B's certificate.
func TestChannelStdioSignsOnlyAsTheVerifiedTeam(t *testing.T) {
	w := newWakeWorld(t)
	serviceA, serviceB, frozen := newRecordingService(t), newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", serviceA.URL+"/mount", serviceA.URL+"/mount")
	const teamB = "other:awebai.org"
	w.addTeam(seat, teamB, serviceB.URL+"/mount")
	path := nodeShim(t, filepath.Join(seat, "teams.yaml"), "s/^active_team: .*/active_team: "+teamB+"/")
	_, stderr := w.startChannelWithPath(seat, frozen, serviceA.asked, path)
	state, err := awconfig.LoadTeamStateFromIdentityHome(seat)
	if err != nil || state.ActiveTeam != teamB {
		t.Fatalf("fixture: the shim did not switch the active team (%v): %+v", err, state)
	}
	for name, service := range map[string]*recordingService{"B": serviceB, "frozen": frozen} {
		if paths := service.seen(); len(paths) != 0 {
			t.Fatalf("service %s was sent %v; stderr %q", name, paths, stderr)
		}
	}
	teams := serviceA.signedAs()
	if len(teams) == 0 {
		t.Fatalf("the verified service was sent nothing; stderr %q", stderr)
	}
	for _, team := range teams {
		if team != channelTeam {
			t.Fatalf("service A was sent a request signed as %q (all %v)", team, teams)
		}
	}
}

// nodeShim is a PATH whose node first applies a sed expression to file, then
// runs the real node: a change made after aweb's check and before node's
// load.
func nodeShim(t *testing.T, file, expression string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node is required for the channel stdio bundle")
	}
	shim := t.TempDir()
	script := "#!/bin/sh\n" +
		"sed -i.bak '" + expression + "' '" + file + "'\n" +
		"rm -f '" + file + ".bak'\n" +
		"exec '" + node + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shim, "node"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return shim + string(os.PathListSeparator) + os.Getenv("PATH")
}

// A change to the selected membership's recorded service or registry after
// aweb's check stops node's load: nothing is signed or sent anywhere.
func TestChannelStdioRefusesAMembershipChangedAfterTheCheck(t *testing.T) {
	for name, expression := range map[string]string{
		"service":  "s|aweb_url: .*|aweb_url: http://127.0.0.1:1/elsewhere|",
		"registry": "s|registry_url: .*|registry_url: https://registry.elsewhere.example|",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWakeWorld(t)
			bound, frozen := newRecordingService(t), newRecordingService(t)
			seat := w.boundSeat("seat", bound.URL+"/mount", bound.URL+"/mount")
			_, stderr := w.startChannelWithPath(seat, frozen, nil, nodeShim(t, filepath.Join(seat, "teams.yaml"), expression))
			for label, service := range map[string]*recordingService{"bound": bound, "frozen": frozen} {
				if paths := service.seen(); len(paths) != 0 {
					t.Fatalf("the %s service was sent %v after the %s changed; stderr %q", label, paths, name, stderr)
				}
			}
			if !strings.Contains(stderr, "service binding changed") || strings.Contains(stderr, "elsewhere") {
				t.Fatalf("the change was not refused, or the refusal echoed the changed URL; stderr %q", stderr)
			}
		})
	}
}

// A workspace aweb_url replaced after aweb's check by a padded, quoted value
// of the same base, which the shared reader refuses as not stored exactly,
// stops node's load too: nothing is sent.
func TestChannelStdioRefusesAPaddedWorkspaceBaseAfterTheCheck(t *testing.T) {
	w := newWakeWorld(t)
	bound, frozen := newRecordingService(t), newRecordingService(t)
	base := bound.URL + "/mount"
	seat := w.boundSeat("seat", base, base)
	_, stderr := w.startChannelWithPath(seat, frozen, nil, nodeShim(t, filepath.Join(seat, "workspace.yaml"), `s|^aweb_url: .*|aweb_url: "  `+base+`  "|`))
	for label, service := range map[string]*recordingService{"bound": bound, "frozen": frozen} {
		if paths := service.seen(); len(paths) != 0 {
			t.Fatalf("the %s service was sent %v after aweb_url was padded; stderr %q", label, paths, stderr)
		}
	}
	if !strings.Contains(stderr, "service binding changed") {
		t.Fatalf("the padded base was not refused; stderr %q", stderr)
	}
}

// An unchanged home whose identity spells the registry differently from its
// membership (the same origin) keeps working.
func TestChannelStdioKeepsAnEquivalentRegistrySpelling(t *testing.T) {
	w := newWakeWorld(t)
	bound, frozen := newRecordingService(t), newRecordingService(t)
	seat := w.boundSeat("seat", bound.URL+"/mount", bound.URL+"/mount")
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seat, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	identity.RegistryURL = "HTTPS://API.AWDID.ORG"
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(seat, "identity.yaml"), identity); err != nil {
		t.Fatal(err)
	}
	_, stderr := w.startChannel(seat, frozen, bound.asked)
	if paths := bound.seen(); len(paths) == 0 {
		t.Fatalf("an equivalent registry spelling was refused; stderr %q", stderr)
	}
}
