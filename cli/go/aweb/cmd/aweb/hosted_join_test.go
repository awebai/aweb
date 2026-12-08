package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hostedToken(t *testing.T, base string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinFixtureBearer", "a": base})
	return "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(raw)
}

func runJoin(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(append([]string{"team", "join"}, args...))
	err := root.Execute()
	return out.String() + errOut.String(), err
}

func TestHostedJoinFlagsApplyOnlyWithHosted(t *testing.T) {
	for _, args := range [][]string{{"--address", "bob@example.com"}, {"--name", "bob"}} {
		_, err := runJoin(t, "", append(args, "--human", "did:aw:bob", "--human-domain", "bob-issuer.test")...)
		if err == nil || !strings.Contains(err.Error(), "only with --hosted") {
			t.Errorf("%v without --hosted: %v", args, err)
		}
	}
}

func TestHostedJoinRefusesBeforeAnyServiceCall(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cases := map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"no invitation":   {"", []string{"--hosted", "--address", "bob@example.com"}, "invitation"},
		"not a token":     {"hello\n", []string{"--hosted", "--address", "bob@example.com"}, ""},
		"no api mount":    {hostedToken(t, "https://app.example.test/other") + "\n", []string{"--hosted", "--address", "bob@example.com"}, "API base"},
		"no address":      {hostedToken(t, "https://app.example.test/api") + "\n", []string{"--hosted"}, "--address"},
		"only the domain": {hostedToken(t, "https://app.example.test/api") + "\n", []string{"--hosted", "--address", "b@x", "--human-domain", "bob-issuer.test"}, ""},
	}
	for name, c := range cases {
		out, err := runJoin(t, c.stdin, c.args...)
		if err == nil {
			t.Errorf("%s: joined: %s", name, out)
			continue
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %v, want it to name %q", name, err, c.want)
		}
		if strings.Contains(out+err.Error(), "aw_inv_hostedJoinFixtureBearer") {
			t.Errorf("%s: the invitation's bearer was printed", name)
		}
	}
}

// A new-ID join that resumes reopens its pinned person's sign-in and never
// makes another: with that sign-in gone it refuses, and no replacement
// person or key is created.
func TestHostedJoinResumeNeverReplacesThePinnedNewPerson(t *testing.T) {
	home := hostedJoinHome(t)
	token := hostedToken(t, "https://app.example.test/api")
	gone := filepath.Join(home, "gone-sign-in")
	join, err := openHostedJoin(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := join.Pin(hostedJoinContext{Origin: "https://app.example.test", Address: "bob@example.com", Branch: "new",
		Subject: &hostedJoinSubject{ID: "did:aw:bobOriginal", Key: "did:key:z6MkbobOriginal", Domain: "aweb.ai", Custody: gone}}); err != nil {
		t.Fatal(err)
	}
	join.Close()

	if out, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com"); err == nil {
		t.Fatalf("a resume with its sign-in gone joined: %s", out)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatalf("the resume recreated the pinned sign-in: %v", err)
	}
	signIns, _ := filepath.Glob(filepath.Join(home, ".config", "aw", "founder-auth", "*", "signing.key"))
	if len(signIns) != 0 {
		t.Fatalf("the resume created a replacement person: %v", signIns)
	}
}

func TestHostedInviteFlagsAndTheEmailRefusal(t *testing.T) {
	invite := func(args ...string) error {
		var out, errOut bytes.Buffer
		root := newRootCommand(&out, &errOut)
		root.SetArgs(append([]string{"team", "invite"}, args...))
		return root.Execute()
	}
	// Without --hosted an email recipient is still refused, before any home.
	if err := invite("bob@example.com", "--team", "builders:acme.aweb.ai"); err == nil || !strings.Contains(err.Error(), "email_invitation_unavailable") && !refusedAs(t, err, "email_invitation_unavailable") {
		t.Errorf("an email invite without --hosted: %v", err)
	}
	for _, args := range [][]string{
		{"did:aw:bob", "--human", "did:aw:alice", "--human-domain", "acme.aweb.ai"},
		{"did:aw:bob", "--service", "https://app.aweb.ai/api"},
		{"did:aw:bob", "--admission-team", "admin:acme.aweb.ai"},
	} {
		if err := invite(args...); err == nil || !strings.Contains(err.Error(), "only with --hosted") {
			t.Errorf("%v without --hosted: %v", args, err)
		}
	}
	if err := invite("bob@example.com", "--hosted", "--team", "builders:acme.aweb.ai", "--service", "https://app.aweb.ai/api"); err == nil || !strings.Contains(err.Error(), "--human") {
		t.Errorf("--hosted without the inviting person: %v", err)
	}
	if err := invite("bob@example.com", "--hosted", "--founder-home", "/tmp/x", "--human", "did:aw:alice", "--human-domain", "acme.aweb.ai"); err == nil || !strings.Contains(err.Error(), "--founder-home") {
		t.Errorf("--hosted beside --founder-home: %v", err)
	}
}

// The hosted flags a driver passes: --service must be the invitation's own
// service; --registry and --auth-home choose the new ID's registry and
// sign-in home, and apply only to a new ID.
func TestHostedJoinServiceRegistryAndAuthHome(t *testing.T) {
	home := hostedJoinHome(t)
	token := hostedToken(t, "http://localhost:1/api")
	if _, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com", "--service", "https://other.example.test"); err == nil || !strings.Contains(err.Error(), "--service") {
		t.Errorf("a --service other than the invitation's: %v", err)
	}
	for _, flag := range []string{"--registry", "--auth-home"} {
		if _, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com", "--human", "did:aw:bob", "--human-domain", "bob-issuer.test", flag, "x"); err == nil || !strings.Contains(err.Error(), "new ID") {
			t.Errorf("%s beside --human: %v", flag, err)
		}
	}
	// A new ID's sign-in is made at --auth-home with --registry pinned, before
	// the (here unreachable) service is asked anything.
	authHome := filepath.Join(home, "homes", "hosted")
	if _, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com", "--service", "http://localhost:1", "--registry", "https://registry.example.test", "--auth-home", authHome); err == nil {
		t.Fatal("a join against an unreachable service succeeded")
	}
	raw, err := os.ReadFile(filepath.Join(authHome, "login.json"))
	if err != nil {
		t.Fatalf("the new ID's sign-in was not made at --auth-home: %v", err)
	}
	if !strings.Contains(string(raw), `"registry":"https://registry.example.test"`) {
		t.Fatalf("the sign-in does not pin --registry: %s", raw)
	}
}

func TestHostedInviteFixedNameIsTheRequestedOne(t *testing.T) {
	hint := func(s string) *string { return &s }
	for _, c := range []struct {
		requested string
		hint      *string
		want      bool
	}{
		{"bob", hint("bob"), true},
		{"Bob", hint("bob"), true}, // the global name both become
		{"bob", hint("mallory"), false},
		{"bob", nil, false},          // dropped
		{"", nil, true},              // none fixed, none returned
		{"", hint("mallory"), false}, // one the inviter did not fix
		{"", hint(""), false},        // an empty fixed name the join cannot accept
		{"", hint("  "), false},
		{"S", hint("s"), true},
		{"s", hint("ſ"), false}, // folds to s, but is not a valid global name
		{"bob", hint(" bob "), true},
	} {
		if got := sameFixedName(c.requested, c.hint); got != c.want {
			t.Errorf("requested %q, hint %v: %v, want %v", c.requested, c.hint, got, c.want)
		}
	}
}
