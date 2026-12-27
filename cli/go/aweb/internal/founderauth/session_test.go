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

// The service's refusals say what the person can do, grouped by it, with
// their own email in the command, and never the code (the first-run
// analysis, J8, J9, J10 and rule 7). An ID whose key is kept elsewhere
// says so, and that this cannot be changed from here yet (D3).
func TestServiceRefusalsSayWhatToDo(t *testing.T) {
	const (
		ended     = "This sign-in has ended. Run this to start a new one:\n\n  aweb auth login alice@example.test"
		otherKey  = "This sign-in was started with another key on this machine, and only that key can finish it, so this aweb cannot. Finish it where you started it."
		elsewhere = "This email address already has an ID whose key is kept somewhere else: on another machine, or by the sign-in in your browser. Use it there; signing in here cannot make a second ID for the same address, and this cannot be changed from here yet."
	)
	for code, want := range map[string]string{
		"code_wrong":                    "That code was not accepted. A code expires after a few minutes, and a newer email replaces it. Run this, and enter the code from the newest email:\n\n  aweb auth login alice@example.test",
		"expired":                       ended,
		"consumed":                      ended,
		"session_gone":                  ended,
		"no_bound_person":               ended,
		"scope_unknown":                 "This version of aweb and the service do not match. Update aweb and sign in again. If aweb is up to date, the service is older than it.",
		"scope_missing":                 "This sign-in does not allow this step. It allows only what was asked for when it was started, and signing in again keeps that, so this cannot be done with it from here yet.",
		"wrong_key":                     otherKey,
		"subject_mismatch":              otherKey,
		"throttled":                     "There have been too many sign-in attempts for this address. Wait a minute, then run this:\n\n  aweb auth login alice@example.test",
		"account_holds_an_id":           elsewhere,
		"already_creating":              "You are making this organization already, under another name of yours in it, or in your browser. Finish it where you began it, or run the same command with the --member-name you gave first.",
		"founding_another_organisation": "Your ID is being issued by an organization you began on another machine or in the browser. Finish that one first, then run the same command again.",
		"request_conflict":              "You are already joining another organization or team, which gives you your ID. Finish that first, then run the same command again.",
		"id_bound_other":                "This ID belongs to another account. Sign in with that account's email address, in place of EMAIL:\n\n  aweb auth login EMAIL",
		"something_new":                 "aweb's service refused this request (HTTP 409, something_new). This is not something you caused or can fix here. Run the same command again in a minute; if it is refused again, report that line.",
	} {
		if got := (&Error{Status: 409, Code: code, Login: "aweb auth login alice@example.test"}).Error(); got != want {
			t.Errorf("%s says %q, want %q", code, got, want)
		}
	}
	if got := (&Error{Status: 409, Code: "code_wrong"}).Error(); !strings.HasSuffix(got, "\n\n  aweb auth login EMAIL") {
		t.Errorf("with no address known: %q", got)
	}
	// Inside a command that signs in on its way (a join), the way on is that
	// command again, not aweb auth login, which cannot resume it.
	const again = "the same aweb join command again, with the same invitation and flags"
	for code, want := range map[string]string{
		"code_wrong": "That code was not accepted. A code expires after a few minutes, and a newer email replaces it. Run " + again + ", and enter the code from the newest email.",
		"expired":    "This sign-in has ended. Run " + again + " to start a new one.",
		"throttled":  "There have been too many sign-in attempts for this address. Wait a minute, then run " + again + ".",
	} {
		if got := (&Error{Status: 409, Code: code, Login: "aweb auth login alice@example.test", Again: again}).Error(); got != want {
			t.Errorf("in a join, %s says %q, want %q", code, got, want)
		}
	}
	if got := (&Error{Status: 202, Code: "sign_in_pending", Message: "said"}).Error(); got != "said" {
		t.Errorf("a pending refusal says its code: %q", got)
	}
}

// A sign-in's own refusals say what happened and the command to type with
// the person's email (the first-run analysis, J6, J7, J8, T4b): a code that
// is not 8 digits, a code the service did not accept, no terminal to type
// it at, the command's own wait running out, and a service that does not
// answer, which is the connection's and says so with its detail.
func TestSignInRefusalsInWords(t *testing.T) {
	const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	var origin string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
		case "POST /api/v1/cli/sign-in/complete":
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"code": "code_wrong"})
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	// The sign-in's own service and home are not what aweb auth login
	// assumes, so its command names both, quoted (aweb-expert-reviewer's
	// return of PR 564, item 1).
	command := "aweb auth login --service " + origin + " --auth-home " + o.Home + " alice@example.test"
	login := func(ctx context.Context, read func(context.Context) (string, error)) error {
		t.Helper()
		p, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		return p.LoginSession(ctx, read)
	}
	typed := func(code string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return code, nil }
	}
	for name, c := range map[string]struct {
		read func(context.Context) (string, error)
		code string
		want string
	}{
		"J7, not 8 digits": {typed("1234"), "sign_in_code_malformed", "That is not an 8-digit code. Check the email, then run this:\n\n  " + command},
		"J8, not accepted": {typed("68195342"), "code_wrong", "That code was not accepted. A code expires after a few minutes, and a newer email replaces it. Run this, and enter the code from the newest email:\n\n  " + command},
		"J6, no terminal":  {nil, "sign_in_pending", "aweb needs you to type the emailed code at a terminal. Open a terminal and run this:\n\n  " + command},
		"J6, no terminal to read from": {func(context.Context) (string, error) { return "", ErrNoTerminal }, "sign_in_pending",
			"aweb needs you to type the emailed code at a terminal. Open a terminal and run this:\n\n  " + command},
	} {
		err := login(t.Context(), c.read)
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != c.code || err.Error() != c.want {
			t.Errorf("%s: %v, want %s: %q", name, err, c.code, c.want)
		}
	}

	// The late code (PR 535) names the command too.
	ctx := &expiring{Context: t.Context(), done: make(chan struct{})}
	err := login(ctx, func(context.Context) (string, error) { close(ctx.done); return "68195342", nil })
	if want := "The code was entered after this command stopped waiting, so it was not sent. Signing in again asks for the code from the email again while that code is valid, or sends a new one. Run this:\n\n  " + command; err == nil || err.Error() != want {
		t.Errorf("a late code: %v", err)
	}

	// The command's own wait has run out before the service answered.
	gone := &expiring{Context: t.Context(), done: make(chan struct{})}
	close(gone.done)
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	err = p.do(gone, http.MethodGet, "/api/v1/cli/sign-in/attempts/"+attempt, nil, false, nil)
	p.Close()
	if want := "This command stopped waiting before aweb answered (its --timeout ran out), so it did not finish. Run the same command again."; err == nil || err.Error() != want || !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the command's wait ran out: %v", err)
	}

	// A service that does not answer at all.
	peer.Close()
	p, err = Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	err = p.do(t.Context(), http.MethodGet, "/api/v1/cli/sign-in/attempts/"+attempt, nil, false, nil)
	if want := "aweb could not reach " + origin + ". Check your connection, then run the same command again.\nDetail: "; err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "can't reach") {
		t.Errorf("an unreachable service: %v, want it to start %q", err, want)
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
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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

func TestARepeatedScopeIsRefused(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	o.Scopes = []string{"cli.team_accept", "cli.team_accept"}
	if p, err := Open(o); err == nil {
		p.Close()
		t.Fatal("a repeated scope was accepted")
	}
}

// What a sign-in allows is said in the service's own words, before the code
// is asked for, on a new sign-in and on one taken up again. A sign-in that
// asks to read the person's teams, to add agents to them or, as a join does,
// to accept a team invitation is refused when the service says nothing; one
// that asks for none of these goes on. A line that is not one line of plain
// text is always refused.
func TestSignInShowsWhatTheServiceSaysItAllows(t *testing.T) {
	join := []string{"cli.person_bind", "cli.team_accept"}
	see, add := "This code lets the computer that asked see who is in your teams.", "This code lets the computer that asked add your agents to your teams."
	for _, tc := range []struct {
		name    string
		scopes  []string
		answer  any // nil leaves the field out
		refused string
		shown   string
	}{
		{"both", nil, []string{see, add}, "", see + "\n" + add + "\n"},
		{"unsaid", nil, nil, "permissions_unsaid", ""},
		{"an empty list", nil, []string{}, "permissions_unsaid", ""},
		{"a join, unsaid", join, nil, "permissions_unsaid", ""},
		{"a join, an empty list", join, []string{}, "permissions_unsaid", ""},
		{"only teams read, unsaid", []string{"cli.team_read"}, nil, "permissions_unsaid", ""},
		{"only agents added, unsaid", []string{"cli.agent_invite"}, nil, "permissions_unsaid", ""},
		{"nothing to say, unsaid", []string{"cli.machine_add", "cli.person_bind"}, nil, "", ""},
		{"nothing to say, an empty list", []string{"cli.machine_add", "cli.person_bind"}, []string{}, "", ""},
		{"a join, said", join, []string{see}, "", see + "\n"},
		{"two lines", nil, []string{add + "\nType it now."}, "permissions_invalid", ""},
		{"a control character", join, []string{"\x1b[2J" + add}, "permissions_invalid", ""},
		{"text that turns around", nil, []string{"\u202e" + add}, "permissions_invalid", ""},
		{"too long", nil, []string{strings.Repeat("a", 201)}, "permissions_invalid", ""},
		{"an empty line", nil, []string{" "}, "permissions_invalid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
			var origin string
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				answer := map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"}
				if r.Method == http.MethodGet {
					answer = map[string]any{"state": "pending", "expires_at": answer["expires_at"]}
				} else {
					w.WriteHeader(202)
				}
				if tc.answer != nil {
					answer["permissions"] = tc.answer
				}
				json.NewEncoder(w).Encode(answer)
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client, o.Scopes = peer.Client(), tc.scopes
			var shown bytes.Buffer
			o.Show = &shown
			stopped := errors.New("stopped at the prompt")
			// The second run takes up the first one's attempt.
			for run := 1; run <= 2; run++ {
				shown.Reset()
				p, err := Open(o)
				if err != nil {
					t.Fatal(err)
				}
				asked := false
				err = p.LoginSession(t.Context(), func(context.Context) (string, error) { asked = true; return "", stopped })
				p.Close()
				if tc.refused != "" {
					// What the computer is called is said before the service is asked.
					said := shown.String()
					if strings.HasPrefix(said, "This computer will be called ") {
						_, said, _ = strings.Cut(said, "\n")
					}
					if !isCode(err, tc.refused) || asked || said != "" {
						t.Fatalf("run %d: %v, code asked %v, shown %q; want %s before both", run, err, asked, said, tc.refused)
					}
					continue
				}
				_, said, _ := strings.Cut(shown.String(), "aweb.ai.\n")
				if run == 2 {
					said, _, _ = strings.Cut(said, "We emailed a code")
				}
				if !errors.Is(err, stopped) || said != tc.shown {
					t.Fatalf("run %d: %v; before the code the person read %q, want %q", run, err, said, tc.shown)
				}
			}
		})
	}
}

// A new sign-in learns the issuer domain, the one the service makes
// organisations under, from the service's start answer, before the code is asked for, and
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
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": named, "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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
				if !isCode(err, tc.refused) || asked || strings.Contains(shown.String(), "your ID is under") {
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
			// The service's domain is where organisations made there are; the
			// sign-in itself has no ID, so no domain of its own.
			if again.state.IssuerDomain != named || again.Domain() != "" {
				t.Fatalf("the sign-in's issuer domain is %q and its person's %q, want the service's %q and none", again.state.IssuerDomain, again.Domain(), named)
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
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": domain, "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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
	if again.state.IssuerDomain != "pilot.example" {
		t.Fatalf("the sign-in's issuer domain became %q", again.state.IssuerDomain)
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
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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
		{"no code before the deadline", "", context.DeadlineExceeded, "sign_in_out_of_time"},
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
		if c.want == "sign_in_out_of_time" && !strings.Contains(err.Error(), "Run this:\n\n  aweb auth login ") {
			t.Fatalf("%s says no rerun: %v", c.name, err)
		}
		// Each says which happened: a code that came late, or none at all.
		late, none := strings.Contains(err.Error(), "The code was entered after"), strings.Contains(err.Error(), "No code was entered before")
		if c.want == "sign_in_out_of_time" && late == none || none != (c.err == context.DeadlineExceeded) {
			t.Fatalf("%s says %v", c.name, err)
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
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending", "expires_at": time.Now().Add(9 * time.Minute).UTC().Format(time.RFC3339), "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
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
