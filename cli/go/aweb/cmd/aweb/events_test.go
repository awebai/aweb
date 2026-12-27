package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Copied from aw's events stream tests (cmd/aw/events_test.go,
// events_reconnect_test.go), run against a standing home bound to the test
// service under a mount.

const eventsConnected = "event: connected\ndata: {\"agent_id\":\"a-1\",\"team_id\":\"backend:awebai.org\"}\n\n"

func eventsMail(messageID, subject string) string {
	return fmt.Sprintf("event: actionable_mail\ndata: {\"message_id\":%q,\"from_alias\":\"alice\",\"from_stable_id\":\"did:aw:alice\",\"from_address\":\"acme.com/alice\",\"subject\":%q,\"wake_mode\":\"prompt\",\"unread_count\":2}\n\n", messageID, subject)
}

// eventsAbruptClose writes an SSE prologue and then kills the connection
// without a terminating chunk, which reaches the client as "unexpected EOF".
func eventsAbruptClose(t *testing.T, w http.ResponseWriter, events ...string) {
	t.Helper()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("test server does not support hijacking")
	}
	conn, buf, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("hijack: %v", err)
	}
	fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
	for _, ev := range events {
		fmt.Fprintf(buf, "%x\r\n%s\r\n", len(ev), ev)
	}
	_ = buf.Flush()
	_ = conn.Close()
}

// eventsServe writes events on an open stream and then ends it cleanly.
func eventsServe(t *testing.T, w http.ResponseWriter, events ...string) {
	t.Helper()
	flusher, ok := w.(http.Flusher)
	if !ok {
		t.Fatal("no flusher")
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	for _, ev := range events {
		fmt.Fprint(w, ev)
		flusher.Flush()
	}
}

// eventsFixture has real registry evidence and a real, enforcing server.
// Its proxy applies the test's stream bytes only after that server has
// authenticated the actual signed request. Frame/cut corruption is a transport
// fault; it never supplies membership or bypasses admission.
type eventsFixture struct {
	home    standinghome.Home
	userDir string
}

// eventsProxy is one address for every test here, so that they share the
// stack whose public origin it is. eventsHandler is the current test's.
var (
	eventsProxyOnce sync.Once
	eventsProxy     *httptest.Server
	eventsHandler   atomic.Pointer[http.HandlerFunc]
)

// eventsProxyServing serves handler at the proxy until the test ends, and
// ends only after handler has answered every request.
func eventsProxyServing(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	eventsProxyOnce.Do(func() {
		eventsProxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current := eventsHandler.Load()
			if current == nil {
				http.Error(w, "no test is serving", http.StatusServiceUnavailable)
				return
			}
			(*current)(w, r)
		}))
	})
	var serving sync.RWMutex
	ended := false
	tracked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serving.RLock()
		defer serving.RUnlock()
		if ended {
			http.Error(w, "the test has ended", http.StatusServiceUnavailable)
			return
		}
		handler(w, r)
	})
	eventsHandler.Store(&tracked)
	t.Cleanup(func() {
		eventsHandler.CompareAndSwap(&tracked, nil)
		eventsProxy.CloseClientConnections()
		serving.Lock()
		ended = true
		serving.Unlock()
	})
	return eventsProxy.URL
}

// eventsBefore stands before the server at *backend, mounted at mount: it
// passes every request on, and answers with stream in the place of each
// event stream the server grants.
func eventsBefore(t *testing.T, backend *string, mount string, stream func(open int64, w http.ResponseWriter, r *http.Request)) (*atomic.Int64, string) {
	t.Helper()
	var opens atomic.Int64
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		target := *backend + r.URL.RequestURI()
		request, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusOK && r.URL.Path == mount+"/v1/events/stream" {
			stream(opens.Add(1), w, r)
			return
		}
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	})
	return &opens, origin
}

func eventsService(t *testing.T, stream func(open int64, w http.ResponseWriter, r *http.Request)) (*atomic.Int64, *eventsFixture) {
	t.Helper()
	opens, members := eventsServiceMembers(t, []string{"seat"}, stream)
	return opens, members[0]
}

// eventsServiceMembers is eventsService for several members of one team,
// each with its own bound home.
func eventsServiceMembers(t *testing.T, aliases []string, stream func(open int64, w http.ResponseWriter, r *http.Request)) (*atomic.Int64, []*eventsFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	var backend string
	opens, origin := eventsBefore(t, &backend, "/mount", stream)
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", "AW_COMMAND_SERVER_MOUNT=/mount", "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+origin)
	backend = strings.TrimSuffix(world.stack.ServerListenerURL, "/mount")
	var members []*eventsFixture
	for _, alias := range aliases {
		key := newKey(t)
		cert := world.admit(t, ctx, alias, key)
		connectMember(t, ctx, world.stack.ServerURL, key, cert)
		home := boundMember(t, world, alias, key, cert, world.stack.ServerURL)
		selected, err := standinghome.LoadSignedService(home, world.teamID)
		if err != nil {
			t.Fatal(err)
		}
		source := &teamStandingSource{home: home, signed: selected, cached: selected.Membership.Standing, registry: world.registry}
		if _, err := source.Statements(ctx); err != nil {
			t.Fatalf("acquire actual registry evidence: %v", err)
		}
		members = append(members, &eventsFixture{home: home, userDir: canonicalDir(t)})
	}
	return opens, members
}

// runEvents runs `aweb events stream` for a home bound to base.
func runEvents(t *testing.T, base *eventsFixture, timeoutSeconds int, extra ...string) (string, error) {
	t.Helper()
	stdout, stderr, err := runEventsSplit(t, base, timeoutSeconds, extra...)
	return stdout + stderr, err
}

// runEventsSplit runs `aweb events stream` and keeps stdout and stderr apart.
func runEventsSplit(t *testing.T, base *eventsFixture, timeoutSeconds int, extra ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds+60)*time.Second)
	defer cancel()
	args := append([]string{"--identity-home", base.home.Root, "events", "stream", "--timeout", fmt.Sprint(timeoutSeconds)}, extra...)
	cmd := exec.CommandContext(ctx, awebBinary(t), args...)
	cmd.Dir = base.userDir
	cmd.Env = []string{"HOME=" + base.userDir, "PATH=/usr/bin:/bin"}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func eventLines(output string) []map[string]any {
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ev); err == nil {
			events = append(events, ev)
		}
	}
	return events
}

func TestEventsStreamPrintsEventsAsJSON(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"))
	})
	output, err := runEvents(t, base, 3, "--json")
	if err != nil {
		t.Fatalf("events stream: %v\n%s", err, output)
	}
	events := eventLines(output)
	var mail map[string]any
	for _, ev := range events {
		if ev["message_id"] == "m-1" {
			mail = ev
		}
	}
	if mail == nil || mail["type"] != "actionable_mail" || mail["subject"] != "hello" {
		t.Fatalf("the mail event was not printed as JSON:\n%s", output)
	}
}

func TestEventsStreamPrintsEventsAsText(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"))
	})
	output, err := runEvents(t, base, 3)
	if err != nil {
		t.Fatalf("events stream: %v\n%s", err, output)
	}
	if !strings.Contains(output, "[connected] agent_id=a-1 team_id=backend:awebai.org") ||
		!strings.Contains(output, `[actionable_mail] from=acme.com/alice wake_mode=prompt unread=2 message_id=m-1 subject="hello"`) {
		t.Fatalf("text output:\n%s", output)
	}
}

// A stream cut mid-chunk is a reconnect, and the next stream delivers what
// the cut one never carried, printed once.
func TestEventsStreamReconnectsAfterAStreamIsCut(t *testing.T) {
	opens, base := eventsService(t, func(open int64, w http.ResponseWriter, _ *http.Request) {
		if open == 1 {
			eventsAbruptClose(t, w, eventsConnected)
			return
		}
		eventsServe(t, w, eventsConnected, eventsMail("m-after-cut", "survived"))
	})
	output, err := runEvents(t, base, 4, "--json")
	if err != nil {
		t.Fatalf("events stream exited non-zero after a cut stream (%v):\n%s", err, output)
	}
	if opens.Load() < 2 {
		t.Fatalf("the client opened %d stream(s); it must reconnect after a cut", opens.Load())
	}
	n := 0
	for _, ev := range eventLines(output) {
		if ev["message_id"] == "m-after-cut" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the reconnected stream's event was printed %d times:\n%s", n, output)
	}
}

func TestEventsStreamStopsWhenTheServerRefusesTheStream(t *testing.T) {
	opens, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"detail":"certificate revoked"}`)
	})
	output, err := runEvents(t, base, 4, "--json")
	if err == nil {
		t.Fatalf("events stream exited zero after a refused stream:\n%s", output)
	}
	if opens.Load() != 1 {
		t.Fatalf("the client opened %d stream(s) against a refusal; it must stop after the first", opens.Load())
	}
}

func TestEventsStreamStopsAndNamesAMalformedFrame(t *testing.T) {
	opens, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, "event: actionable_mail\ndata: {not json\n\n")
	})
	output, err := runEvents(t, base, 4, "--json")
	if err == nil || !strings.Contains(output, "invalid character") {
		t.Fatalf("a malformed frame: err %v\n%s", err, output)
	}
	if opens.Load() != 1 {
		t.Fatalf("the client opened %d streams after a malformed frame", opens.Load())
	}
}

// A home with no verified binding is refused before any request.
func TestEventsStreamRefusesAHomeWithoutABinding(t *testing.T) {
	w := newWakeWorld(t)
	r := w.run("", "--identity-home", w.verifiedHome("seat"), "events", "stream", "--timeout", "2")
	if r.exit == 0 {
		t.Fatalf("an unbound home streamed: stdout %q stderr %q", r.stdout, r.stderr)
	}
}

// onlyEventLines checks that stdout holds exactly the stream's events, each a
// JSON event object, and no error document.
func onlyEventLines(t *testing.T, stdout string, types ...string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != len(types) {
		t.Fatalf("stdout holds %d lines, want the %d events %v:\n%s", len(lines), len(types), types, stdout)
	}
	for i, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil || ev["type"] != types[i] || ev["error"] != nil {
			t.Fatalf("stdout line %d is not the %s event: %q", i, types[i], line)
		}
	}
}

// Once events are printed, a terminal failure keeps stdout to the events and
// reports the cause on stderr with a nonzero exit, as aw does.
func TestEventsStreamKeepsStdoutToEventsWhenTheStreamEnds(t *testing.T) {
	for name, frame := range map[string]string{
		"membership no longer current": "event: team_membership_not_current\ndata: {\"detail\":\"membership ended\"}\n\n",
		"malformed frame":              "event: actionable_mail\ndata: {not json\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			opens, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
				eventsServe(t, w, eventsConnected, eventsMail("m-1", "hello"), frame)
			})
			stdout, stderr, err := runEventsSplit(t, base, 4, "--json")
			if err == nil {
				t.Fatalf("exit zero after a terminal %s; stdout %q stderr %q", name, stdout, stderr)
			}
			onlyEventLines(t, stdout, "connected", "actionable_mail")
			if strings.TrimSpace(stderr) == "" {
				t.Fatalf("no diagnostic on stderr after a terminal %s", name)
			}
			if opens.Load() != 1 {
				t.Fatalf("the client opened %d streams; it must stop at the first", opens.Load())
			}
		})
	}
}

// A coded refusal before any output is reported with aw's structured
// envelope: http_error, the status, the detail and the server's reason.
func TestEventsStreamReportsARefusalWithItsStructuredFields(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"detail":{"code":"certificate_revoked","message":"the team certificate was revoked"}}`)
	})
	stdout, stderr, err := runEventsSplit(t, base, 4, "--json")
	if err == nil {
		t.Fatalf("exit zero after a refusal")
	}
	var envelope struct {
		Error struct {
			Code       string `json:"code"`
			HTTPStatus int    `json:"http_status"`
			Detail     string `json:"detail"`
			Reason     string `json:"reason"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &envelope); err != nil {
		t.Fatalf("stdout is not one error envelope: %v: %q", err, stdout)
	}
	if envelope.Error.Code != "http_error" || envelope.Error.HTTPStatus != 401 || envelope.Error.Reason != "certificate_revoked" || envelope.Error.Detail == "" {
		t.Fatalf("envelope %+v", envelope.Error)
	}
	if strings.TrimSpace(stderr) == "" {
		t.Fatalf("no diagnostic on stderr")
	}
}

// A terminal frame's server detail is printed to stderr with terminal
// controls escaped, as aw prints it (termtext.Body).
func TestEventsStreamEscapesTheServersDetailOnStderr(t *testing.T) {
	_, base := eventsService(t, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		eventsServe(t, w, eventsConnected, "event: team_membership_not_current\ndata: {\"detail\":\"membership \\u001b[31mended\"}\n\n")
	})
	stdout, stderr, err := runEventsSplit(t, base, 4, "--json")
	if err == nil {
		t.Fatalf("exit zero after a terminal frame")
	}
	onlyEventLines(t, stdout, "connected")
	if strings.Contains(stderr, "\x1b") || !strings.Contains(stderr, `\x1b[31mended`) {
		t.Fatalf("stderr does not escape the control: %q", stderr)
	}
}

// eventsUnavailable answers an open the server granted with 503 and
// Retry-After, as a service under load does.
func eventsUnavailable(w http.ResponseWriter, retryAfter string) {
	w.Header().Set("Retry-After", retryAfter)
	w.WriteHeader(http.StatusServiceUnavailable)
	fmt.Fprint(w, `{"detail":"service unavailable"}`)
}

// TestEventsStreamWaitsOutRetryAfterPlusTheJitteredDelay is aweb-aegq.4.25:
// a stream refused with 503 and Retry-After is opened again only after that
// wait plus the transient delay of docs/event-stream-client-policy.md §3,
// drawn between half of it and all of it (1 s, then 2 s).
func TestEventsStreamWaitsOutRetryAfterPlusTheJitteredDelay(t *testing.T) {
	var mu sync.Mutex
	var opened []time.Time
	_, base := eventsService(t, func(open int64, w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		opened = append(opened, time.Now())
		mu.Unlock()
		if open <= 2 {
			eventsUnavailable(w, "1")
			return
		}
		eventsServe(t, w, eventsConnected, eventsMail("m-after-503", "back"))
	})
	output, err := runEvents(t, base, 9, "--json")
	if err != nil {
		t.Fatalf("events stream exited non-zero after 503s (%v):\n%s", err, output)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) < 3 {
		t.Fatalf("the client opened %d stream(s); it must retry after a 503:\n%s", len(opened), output)
	}
	// The open's own round trip is added to each gap, so only the lower
	// bounds are exact; the upper bounds allow it a second.
	for i, window := range [][2]time.Duration{{1500 * time.Millisecond, 2 * time.Second}, {2 * time.Second, 3 * time.Second}} {
		gap := opened[i+1].Sub(opened[i])
		if gap < window[0] || gap > window[1]+time.Second {
			t.Fatalf("retry %d came %s after the 503, want Retry-After 1 s plus a delay drawn in [%s, %s]", i+1, gap, window[0]-time.Second, window[1]-time.Second)
		}
	}
	if !strings.Contains(output, "m-after-503") {
		t.Fatalf("the stream that opened after the 503s did not deliver:\n%s", output)
	}
}

// eventsCaller names the member that signed r: the did:key of its
// Authorization header.
func eventsCaller(r *http.Request) string {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// TestEventsStreamsThatFailedTogetherDoNotRetryTogether is aweb-aegq.4.25:
// two members whose streams the service refuses together, with the same
// Retry-After, each wait out that Retry-After and then their own draw of the
// transient delay, so their retries do not land in step.
func TestEventsStreamsThatFailedTogetherDoNotRetryTogether(t *testing.T) {
	const refusals = 3
	var mu sync.Mutex
	opened := map[string][]time.Time{}
	_, members := eventsServiceMembers(t, []string{"amber", "bravo"}, func(_ int64, w http.ResponseWriter, r *http.Request) {
		caller := eventsCaller(r)
		mu.Lock()
		opened[caller] = append(opened[caller], time.Now())
		n := len(opened[caller])
		mu.Unlock()
		if n <= refusals {
			eventsUnavailable(w, "1")
			return
		}
		eventsServe(t, w, eventsConnected)
	})
	var wg sync.WaitGroup
	outputs := make([]string, len(members))
	errs := make([]error, len(members))
	for i, member := range members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outputs[i], errs[i] = runEvents(t, member, 14, "--json")
		}()
	}
	wg.Wait()
	for i := range members {
		if errs[i] != nil {
			t.Fatalf("member %d: events stream exited non-zero (%v):\n%s", i, errs[i], outputs[i])
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 2 {
		t.Fatalf("opens from %d callers, want 2", len(opened))
	}
	var gaps [][]time.Duration
	for caller, times := range opened {
		if len(times) <= refusals {
			t.Fatalf("%s opened %d stream(s); it must retry past %d refusals", caller, len(times), refusals)
		}
		var own []time.Duration
		for i := 0; i < refusals; i++ {
			gap := times[i+1].Sub(times[i])
			// Retry-After 1 s, then the transient delay of 1, 2 and 4 s drawn
			// between half of it and all of it.
			if least := time.Second + (time.Second<<i)/2; gap < least {
				t.Fatalf("%s retry %d came %s after the 503, want at least %s", caller, i+1, gap, least)
			}
			own = append(own, gap)
		}
		gaps = append(gaps, own)
	}
	// Without jitter both members wait the same fixed delays, give or take the
	// round trip. With it, each draw is uniform over 0.5, 1 and 2 s, so all
	// three pairs of waits falling within 50 ms of each other has a chance of
	// about one in a thousand.
	for i := range gaps[0] {
		if d := gaps[0][i] - gaps[1][i]; d > 50*time.Millisecond || d < -50*time.Millisecond {
			return
		}
	}
	t.Fatalf("the two members retried in step: %v and %v", gaps[0], gaps[1])
}
