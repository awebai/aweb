//go:build !windows

package founderauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func testOptions(t *testing.T, origin string) Options {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Options{Origin: origin, Address: "alice@example.test", Home: filepath.Join(home, "login"), IssuerDomain: "aweb.ai"}
}

func TestIssuanceRefusalsExplainTheCustodyLimit(t *testing.T) {
	for code, action := range map[string]string{
		"subject_mismatch":          "original protected sign-in home",
		"issued_to_another_key":     "cannot issue a replacement identity",
		"address_issued_by_sign_in": "existing identity and custody",
		"request_conflict":          "original protected sign-in home and request",
	} {
		message := (&Error{Status: 409, Code: code}).Error()
		if !strings.HasPrefix(message, code+": ") || !strings.Contains(message, action) {
			t.Errorf("%s lacks its distinct recovery limit/action: %s", code, message)
		}
	}
}
func checkSigned(t *testing.T, r *http.Request, origin string) []byte {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	pieces := strings.Fields(r.Header.Get("Authorization"))
	if len(pieces) != 3 || pieces[0] != "DIDKey" {
		t.Fatalf("missing signer: %s", r.Header.Get("Authorization"))
	}
	public, err := awid.ExtractPublicKey(pieces[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawStdEncoding.DecodeString(pieces[2])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public, payload, sig) {
		t.Fatal("request signature does not verify")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if claims["v"] != float64(2) || claims["aud"] != origin || claims["method"] != r.Method || claims["path"] != r.URL.RequestURI() || claims["body_sha256"] != hex.EncodeToString(sum[:]) || claims["did_aw"] != "" || r.Header.Get(awid.HeaderIdentityID) != "" {
		t.Fatalf("crossed request binding: %s", payload)
	}
	return raw
}
func answer(origin string) sessionAnswer {
	return sessionAnswer{Session: Session{ID: "session_abcdefghijklmnopQRSTUV012", AccountID: "c520bcc9-7fdb-4407-ab8e-465cb2b07058", Audience: origin, Scopes: append([]string(nil), strings.Fields(DefaultScope)...), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), IdleExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}}
}

// These are signed-HTTP component controls. The joined acceptance must run
// the real Cloud attempt/session/issuer owners, not this response peer.
func TestEmailSessionRecoversLostAnswerWithoutRetainingCode(t *testing.T) {
	const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	const code = "68195342"
	complete, start, recover, deletes := 0, 0, 0, 0
	completed, revoked := false, false
	var origin string
	var original sessionAnswer
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			start++
			var body struct {
				Address string   `json:"address"`
				Scopes  []string `json:"scopes"`
			}
			json.Unmarshal(raw, &body)
			if body.Address != "alice@example.test" || !sameScopes(body.Scopes, strings.Fields(DefaultScope)) {
				t.Error("start lost original address/scopes")
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"})
		case "POST /api/v1/cli/sign-in/complete":
			complete++
			var body map[string]string
			json.Unmarshal(raw, &body)
			if body["attempt_id"] != attempt || body["code"] != code {
				t.Error("complete crossed original attempt")
			}
			completed = true
			original = answer(origin)
			// The real request is received and verified; suppress its answer once.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			recover++
			if !completed || revoked {
				t.Fatal("unexpected recovery state")
			}
			json.NewEncoder(w).Encode(map[string]any{"state": "completed", "session": original.Session, "person": nil})
		case "DELETE /api/v1/cli/sessions/" + "session_abcdefghijklmnopQRSTUV012":
			deletes++
			revoked = true
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	id, key := p.ID(), p.Key()
	err = p.LoginSession(t.Context(), func(context.Context) (string, error) { return code, nil })
	if err == nil {
		t.Fatal("lost answer became successful login")
	}
	p.Close()
	raw, err := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), code) {
		t.Fatal("single-use code retained on disk")
	}
	p, err = Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.LoginSession(t.Context(), func(context.Context) (string, error) { t.Fatal("recovery prompted for another code"); return "", nil }); err != nil {
		t.Fatal(err)
	}
	if start != 1 || complete != 1 || recover != 1 || p.SessionID() != original.Session.ID || p.ID() != id || p.Key() != key {
		t.Fatalf("recovery replaced original: starts=%d completes=%d recoveries=%d", start, complete, recover)
	}
	if p.state.Registered {
		t.Fatal("email session claimed registered human status")
	}
	if err := p.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletes != 1 || p.SessionID() != "" {
		t.Fatal("logout did not revoke selected session")
	}
	if _, err := os.Stat(filepath.Join(o.Home, "signing.key")); err != nil {
		t.Fatal("logout destroyed the person's retained subject key")
	}
}
func TestEmailSessionRefusesCrossedAudienceAndIdentity(t *testing.T) {
	for _, kind := range []string{"audience", "scope", "person"} {
		t.Run(kind, func(t *testing.T) {
			var origin string
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				if strings.HasSuffix(r.URL.Path, "/start") {
					w.WriteHeader(202)
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"})
					return
				}
				got := answer(origin)
				switch kind {
				case "audience":
					got.Session.Audience = "https://other.example"
				case "scope":
					got.Session.Scopes = []string{"cli.org_create"}
				case "person":
					got.Person = &Person{ID: "did:aw:foreign", Key: "did:key:foreign"}
				}
				json.NewEncoder(w).Encode(got)
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client = peer.Client()
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.LoginSession(t.Context(), func(context.Context) (string, error) { return "12345678", nil }); err == nil {
				t.Fatalf("accepted crossed %s", kind)
			}
			if p.SessionID() != "" || p.state.Registered {
				t.Fatal("refusal retained an authorised replacement")
			}
		})
	}
}

func TestLogoutSettlesAnAlreadyEndedSession(t *testing.T) {
	for _, code := range []string{"session_gone", "consumed", "scope_missing"} {
		t.Run(code, func(t *testing.T) {
			var origin string
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				if r.Method != "DELETE" {
					t.Errorf("logout made %s", r.Method)
				}
				w.WriteHeader(404)
				json.NewEncoder(w).Encode(map[string]string{"code": code})
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client = peer.Client()
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.accept(answer(origin)); err != nil {
				t.Fatal(err)
			}
			expectedSuccess := code != "scope_missing"
			if err := p.Logout(t.Context()); (err == nil) != expectedSuccess {
				t.Fatalf("logout %s: %v", code, err)
			}
			p.Close()
			reopened, err := OpenExisting(o)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if (reopened.state.Session == nil) != expectedSuccess {
				t.Fatalf("ended session retained or denied session discarded: %s", code)
			}
			if expectedSuccess {
				switched := answer(origin)
				switched.Session.AccountID = "10000000-0000-4000-8000-000000000001"
				if err := reopened.accept(switched); !isCode(err, "account_binding_conflict") {
					t.Fatalf("logout discarded original account: %v", err)
				}
				if err := reopened.accept(answer(origin)); err != nil {
					t.Fatalf("same-account reauthorisation: %v", err)
				}
			}
		})
	}
}

// A profile opened for team join retains the join scope beside the founder
// scopes. Reopening it for status, logout or a selected-person action names
// no scopes and uses the retained set; naming another set still refuses.
func TestReopenUsesTheRetainedScopeSelection(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()

	reopen := o
	reopen.Scopes = nil
	p, err = OpenExisting(reopen)
	if err != nil {
		t.Fatalf("reopening with no scope request refused the retained selection: %v", err)
	}
	if !sameScopes(p.state.Scopes, o.Scopes) {
		t.Fatalf("reopen changed the retained scopes to %v", p.state.Scopes)
	}
	p.Close()

	other := o
	other.Scopes = strings.Fields(DefaultScope)
	if p, err := OpenExisting(other); err == nil {
		p.Close()
		t.Fatal("an explicit request for another scope set reopened the retained sign-in")
	}
}

// Only a sign-in lock that another call holds is another invocation's. A
// lock file that cannot be opened is its own error, naming the lock's path
// once, and never says that another invocation owns the sign-in.
func TestSignInLockErrorsSayTheirCause(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(p.options.Home, "login.lock")

	_, err = Open(o)
	if !errors.Is(err, awconfig.ErrLockUnavailable) || !strings.Contains(fmt.Sprint(err), "another invocation owns this retained sign-in") {
		t.Fatalf("a sign-in lock another call holds gave %v; want another invocation's", err)
	}
	p.Close()

	if os.Geteuid() == 0 {
		t.Skip("root opens a read-only file for writing")
	}
	if err := os.Chmod(lockPath, 0400); err != nil {
		t.Fatal(err)
	}
	_, err = Open(o)
	text := fmt.Sprint(err)
	if !errors.Is(err, os.ErrPermission) || errors.Is(err, awconfig.ErrLockUnavailable) || strings.Contains(text, "another invocation") ||
		!strings.Contains(text, "hosted founder lock") || strings.Count(text, lockPath) != 1 {
		t.Fatalf("a sign-in lock that cannot be opened gave %v; want its own permission error, naming the lock's path once", err)
	}
}

func TestTeamAcceptIsAnAdditiveScopeNotADefault(t *testing.T) {
	if strings.Contains(DefaultScope, "cli.team_accept") {
		t.Fatal("the founder default scopes request team acceptance")
	}
	o := testOptions(t, "https://cloud.example.test")
	o.Scopes = []string{"cli.team_accept", "cli.team_accept"}
	if p, err := Open(o); err == nil {
		p.Close()
		t.Fatal("a repeated scope was accepted")
	}
}

// A new sign-in learns the issuer domain, where the service issues people's
// IDs, from the service's start answer, before the code is asked for, and
// keeps it for the person's later commands. A service that names none, or
// something that is no domain name, is refused before any code is asked for.
func TestSignInLearnsTheIssuerDomainFromTheService(t *testing.T) {
	for _, tc := range []struct {
		named   any
		refused string
	}{
		{"pilot.example", ""},
		{nil, "issuer_domain_unavailable"},
		{"", "issuer_domain_unavailable"},
		{"pilot.example\x1b[31m", "issuer_domain_invalid"},
		{"pilot.example:80", "issuer_domain_invalid"},
		{"Pilot.example", "issuer_domain_invalid"},
		{"pilot", "issuer_domain_invalid"},
	} {
		named := tc.named
		t.Run(fmt.Sprintf("%q", named), func(t *testing.T) {
			var origin string
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v1/cli/sign-in/start":
					w.WriteHeader(202)
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": named})
				case "POST /api/v1/cli/sign-in/complete":
					json.NewEncoder(w).Encode(answer(origin))
				default:
					t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
					w.WriteHeader(500)
				}
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client = peer.Client()
			o.IssuerDomain = ""
			var shown bytes.Buffer
			o.Show = &shown
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			asked := false
			// The domain is shown before the code is asked for.
			err = p.LoginSession(t.Context(), func(context.Context) (string, error) {
				asked = true
				if !strings.Contains(shown.String(), "under pilot.example") {
					t.Errorf("the code was asked for before the issuer domain was shown: %q", shown.String())
				}
				return "68195342", nil
			})
			p.Close()
			if tc.refused != "" {
				if !isCode(err, tc.refused) || asked || shown.Len() != 0 {
					t.Fatalf("a service naming %q: %v, code asked %v, shown %q; want %s before both", named, err, asked, shown.String(), tc.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			again, err := OpenExisting(o)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Close()
			if again.Domain() != named {
				t.Fatalf("the person's issuer domain is %q, want the service's %q", again.Domain(), named)
			}
		})
	}
}

// A sign-in keeps the issuer domain it started with. When its attempt has
// expired and the service's new start names another, it refuses before any
// code is asked for, and the original is kept.
func TestResumedSignInKeepsItsOriginalIssuerDomain(t *testing.T) {
	const first, second = "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "BbCdefghijklmnop_QRSTUVWXYZ0123-4"
	var origin string
	starts := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			starts++
			attempt, domain := first, "pilot.example"
			if starts > 1 {
				attempt, domain = second, "other.example"
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": domain})
		case "GET /api/v1/cli/sign-in/attempts/" + first:
			w.WriteHeader(410)
			json.NewEncoder(w).Encode(map[string]any{"code": "expired"})
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	o.IssuerDomain = ""
	o.Show = io.Discard
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("the person stopped before the code")
	if err := p.LoginSession(t.Context(), func(context.Context) (string, error) { return "", interrupted }); !errors.Is(err, interrupted) {
		t.Fatalf("the interrupted sign-in: %v", err)
	}
	p.Close()

	p, err = OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	err = p.LoginSession(t.Context(), func(context.Context) (string, error) {
		t.Error("the code was asked for under another issuer domain")
		return "", interrupted
	})
	p.Close()
	if !isCode(err, "issuer_domain_changed") || starts != 2 {
		t.Fatalf("a new start naming another issuer domain: %v after %d starts", err, starts)
	}
	again, err := OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.Domain() != "pilot.example" {
		t.Fatalf("the sign-in's issuer domain became %q", again.Domain())
	}
}

// A code entered after the command stopped waiting is said to be late, not
// blamed on the connection (aweb-adyx.11.19, item 5, from the customer
// walk), and nothing is sent with it: a rerun resumes the retained attempt,
// which takes the emailed code while it is valid, or asks for a new one. A
// reader that fails after the wait keeps its own answer.
func TestACodeEnteredAfterTheWaitSaysSo(t *testing.T) {
	const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	completes := 0
	var origin string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending"})
		case "POST /api/v1/cli/sign-in/complete":
			completes++
			w.WriteHeader(500)
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	pending := &Error{Status: 202, Code: "sign_in_pending", Message: "The code we emailed is still to be entered; run this again and enter it."}
	for _, c := range []struct {
		name string
		code string
		err  error
		want string
	}{
		{"a code typed late", "68195342", nil, "sign_in_out_of_time"},
		{"input closed late", "", pending, "sign_in_pending"},
	} {
		p, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		// The wait runs out while the person is at the prompt, and only then.
		ctx := &expiring{Context: t.Context(), done: make(chan struct{})}
		err = p.LoginSession(ctx, func(context.Context) (string, error) {
			close(ctx.done)
			return c.code, c.err
		})
		p.Close()
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != c.want || strings.Contains(err.Error(), "can't reach") {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.want == "sign_in_out_of_time" && !strings.Contains(err.Error(), "Run this again") {
			t.Fatalf("%s says no rerun: %v", c.name, err)
		}
	}
	if completes != 0 {
		t.Fatalf("a late code was sent %d times", completes)
	}
}

// expiring is a context whose deadline passes when done is closed.
type expiring struct {
	context.Context
	done chan struct{}
}

func (e *expiring) Done() <-chan struct{} { return e.done }
func (e *expiring) Err() error {
	select {
	case <-e.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// A sign-in run again while its emailed code is still valid sends no new
// email and asks for that code: the person is told so before the prompt
// (aweb-adyx.11.19, item 6, from the customer walk's repeated team join).
func TestAResumedSignInSaysTheEarlierCodeStillWorks(t *testing.T) {
	const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	starts := 0
	var origin string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			starts++
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending", "expires_at": time.Now().Add(9 * time.Minute).UTC().Format(time.RFC3339)})
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	var shown bytes.Buffer
	o.Show = &shown
	stopped := errors.New("stopped at the prompt")
	for run := 1; run <= 2; run++ {
		p, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		var before string
		err = p.LoginSession(t.Context(), func(context.Context) (string, error) {
			before = shown.String()
			return "", stopped
		})
		p.Close()
		if !errors.Is(err, stopped) {
			t.Fatalf("run %d: %v", run, err)
		}
		told := strings.Contains(before, "still works")
		if run == 1 && told || run == 2 && !(told && strings.Contains(before, "alice@example.test") && strings.Contains(before, "no new email")) {
			t.Fatalf("run %d was told before the prompt: %q", run, before)
		}
		shown.Reset()
	}
	if starts != 1 {
		t.Fatalf("the second run started %d sign-ins", starts)
	}
}
