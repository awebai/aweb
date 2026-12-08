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
