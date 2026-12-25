//go:build !windows

package founderauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// testSubject is an existing person whose key stays with the test: the
// profile reaches it only through Sign, counting each signature.
func testSubject(t *testing.T) (Subject, *int) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := awid.ComputeDIDKey(public)
	signed := 0
	return Subject{
		// A rotated identity keeps its original stable ID: the subject's ID is
		// not derived from its current key.
		ID:     "did:aw:existingPersonNotDerivedFromKey",
		Key:    did,
		Domain: "bob-issuer.test",
		Sign: func(payload []byte, description string) (string, []byte, error) {
			signed++
			if strings.TrimSpace(description) == "" {
				t.Error("a session signature carried no description")
			}
			return did, ed25519.Sign(key, payload), nil
		},
	}, &signed
}

func TestSubjectProfileMintsNoKeyAndKeepsItsSubject(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	subject, _ := testSubject(t)
	p, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID() != subject.ID || p.Key() != subject.Key {
		t.Fatalf("the profile names %s/%s, not the selected subject", p.ID(), p.Key())
	}
	p.Close()
	if _, err := os.Lstat(filepath.Join(o.Home, "signing.key")); !os.IsNotExist(err) {
		t.Fatalf("an existing-subject profile minted a key: %v", err)
	}

	again, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatalf("the same subject did not reopen its profile: %v", err)
	}
	again.Close()

	changed, _ := testSubject(t)
	changed.ID = subject.ID
	if p, err := OpenSubject(o, changed); !isCode(err, "join_subject_changed") {
		if p != nil {
			p.Close()
		}
		t.Fatalf("a changed key reopened the subject's profile: %v", err)
	}
	if p, err := Open(o); err == nil {
		p.Close()
		t.Fatal("the owned-key opener accepted an existing-subject profile")
	}
}

func TestSubjectProfileRefusesAnOwnedKeyProfile(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	owned, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	owned.Close()
	subject, _ := testSubject(t)
	if p, err := OpenSubject(o, subject); err == nil {
		p.Close()
		t.Fatal("an existing subject took over an owned-key sign-in")
	}
}

func TestSubjectProfileSignsThroughTheSubjectAndRefusesOwnedKeyWork(t *testing.T) {
	subject, signed := testSubject(t)
	var origin string
	starts := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pieces := strings.Fields(r.Header.Get("Authorization"))
		if len(pieces) != 3 || pieces[1] != subject.Key {
			t.Errorf("the request was not signed by the subject: %q", r.Header.Get("Authorization"))
		}
		checkSigned(t, r, origin)
		if r.Method+" "+r.URL.Path != "POST /api/v1/cli/sign-in/start" {
			t.Errorf("unexpected operation %s %s", r.Method, r.URL.Path)
		}
		starts++
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"attempt_id": "AbCdefghijklmnop_QRSTUVWXYZ0123-4", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "permissions": []string{"This code lets the computer that asked add your agents to your teams."}, "code_digits": 8})
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	p, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The code reader ends the attempt after start: only the signature matters.
	_ = p.LoginSession(ctx, func(context.Context) (string, error) { return "", context.Canceled })
	if starts != 1 || *signed != 1 {
		t.Fatalf("start reached the service %d times with %d subject signatures; want 1 and 1", starts, *signed)
	}
	// Work that needs a key of the sign-in's own does not run for a subject
	// who signs elsewhere: it founds no organisation and registers no ID.
	if _, err := p.CreateOrganisation(ctx, "acme", t.TempDir(), "", false); !isCode(err, "subject_profile") {
		t.Fatalf("an organisation was made in an existing-subject profile: %v", err)
	}
	if err := p.registerFounder(ctx, nil); !isCode(err, "subject_profile") {
		t.Fatalf("an ID was registered in an existing-subject profile: %v", err)
	}
}

func TestSubjectBindSendsTheSubjectAndRefusesAnotherPerson(t *testing.T) {
	subject, _ := testSubject(t)
	const session = "session_abcdefghijklmnopQRSTUV012"
	returned := Person{ID: subject.ID, Key: subject.Key}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path != "POST /api/v1/cli/sessions/"+session+"/person/bind" {
			t.Errorf("unexpected operation %s %s", r.Method, r.URL.Path)
		}
		// The chain header is do()'s existing behaviour for a retained chain;
		// this subject carries none.
		if r.Header.Get(awid.HeaderIdentityID) != subject.ID {
			t.Errorf("bind did not carry the subject's ID")
		}
		payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
		var claims map[string]any
		json.Unmarshal(payload, &claims)
		if claims["did_aw"] != subject.ID {
			t.Errorf("bind's signed claim names %v, not the subject", claims["did_aw"])
		}
		json.NewEncoder(w).Encode(map[string]any{"person": returned})
	}))
	defer peer.Close()
	o := testOptions(t, peer.URL)
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	p, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.state.Session = &Session{ID: session}
	ctx := context.Background()
	if err := p.BindSubject(ctx); err != nil {
		t.Fatalf("bind of the subject refused: %v", err)
	}
	if p.state.Person == nil || p.state.Person.ID != subject.ID {
		t.Fatal("the bound person was not retained")
	}
	returned = Person{ID: "did:aw:someoneElse", Key: subject.Key}
	if err := p.BindSubject(ctx); !isCode(err, "person_binding_conflict") {
		t.Fatalf("a bind naming another person was accepted: %v", err)
	}
}

func TestSubjectProfileReopensWithItsRetainedScopes(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	subject, _ := testSubject(t)
	p, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	reopen := o
	reopen.Scopes = nil
	p, err = OpenSubject(reopen, subject)
	if err != nil {
		t.Fatalf("a no-request reopen refused the retained scopes: %v", err)
	}
	if !sameScopes(p.state.Scopes, o.Scopes) {
		t.Fatalf("reopen changed the scopes to %v", p.state.Scopes)
	}
	p.Close()
	other := o
	other.Scopes = []string{"cli.person_bind"}
	if p, err := OpenSubject(other, subject); err == nil {
		p.Close()
		t.Fatal("an explicit request for another scope set reopened the subject's sign-in")
	}
}
