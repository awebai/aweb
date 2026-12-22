package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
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
		_, err := runJoin(t, "an-ordinary-invitation\n", args...)
		if err == nil || !strings.Contains(err.Error(), "only with --hosted") {
			t.Errorf("%v without --hosted: %v", args, err)
		}
	}
}

func TestHostedJoinRefusesBeforeAnyServiceCall(t *testing.T) {
	hostedJoinHome(t)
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
		Subject: &hostedJoinSubject{ID: "did:aw:bobOriginal", Key: "did:key:z6MkbobOriginal", Custody: gone}}); err != nil {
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
	hostedJoinHome(t)
	noHomeSelected(t)
	// An email address is invited by a person, not from a home.
	if err := invite("bob@example.com", "--team", "builders:acme.aweb.ai", "--identity-home", filepath.Join(hostedJoinHome(t), "none")); err == nil || !strings.Contains(err.Error(), "email_invitation_unavailable") && !refusedAs(t, err, "email_invitation_unavailable") {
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
	// With no flag at all it is the person signed in here, at the terminal.
	if err := invite("bob@example.com", "--team", "builders:acme.aweb.ai"); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Errorf("an email invite with nobody signed in: %v", err)
	}
	signedIn(t, "alice@example.com")
	refused := errors.New("no person is at the terminal")
	atTerminal(t, refused)
	if err := invite("bob@example.com", "--team", "builders:acme.aweb.ai"); !errors.Is(err, refused) {
		t.Errorf("an email invite by an agent on their machine: %v", err)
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

// noHomeSelected clears the environment's home selectors: one set but empty
// is refused, not ignored.
func noHomeSelected(t *testing.T) {
	t.Helper()
	for _, name := range []string{standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
}

// signedIn selects a person on this machine as a hosted sign-in does.
func signedIn(t *testing.T, address string) personlocal.Selection {
	t.Helper()
	selection := personlocal.Selection{Version: 1, Kind: "hosted", Home: filepath.Join(hostedJoinHome(t), "sign-in"), Domain: "issuer.test",
		Origin: "https://app.example.test", Address: address, Registry: "https://registry.example.test", ID: "did:aw:bob"}
	if err := personlocal.Select(selection); err != nil {
		t.Fatal(err)
	}
	noHomeSelected(t)
	atTerminal(t, nil)
	return selection
}

// atTerminal makes every selected person's terminal check answer err.
func atTerminal(t *testing.T, err error) {
	t.Helper()
	previous := personAt
	personAt = func(p *personSelection) { p.Terminal = func() error { return err } }
	t.Cleanup(func() { personAt = previous })
}

// Somebody signed in who pastes a hosted invitation joins as that person, at
// their own address, and gives no flag; another address, or a sign-in of its
// own, is a new ID's join.
func TestHostedJoinIsTheSignedInPersons(t *testing.T) {
	for name, c := range map[string]struct {
		address string
		flags   hostedJoinFlags
		person  bool
		want    string
	}{
		"nothing given":         {"", hostedJoinFlags{}, true, "bob@example.com"},
		"their own address":     {"Bob@Example.com", hostedJoinFlags{}, true, "Bob@Example.com"},
		"another address":       {"carol@example.com", hostedJoinFlags{}, false, "carol@example.com"},
		"a sign-in of its own":  {"bob@example.com", hostedJoinFlags{AuthHome: "x"}, false, "bob@example.com"},
		"a registry of its own": {"bob@example.com", hostedJoinFlags{Registry: "x"}, false, "bob@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			selection := signedIn(t, "bob@example.com")
			person, address, err := hostedJoiner(&cobra.Command{}, c.address, c.flags, nil)
			if err != nil {
				t.Fatal(err)
			}
			if (person != nil) != c.person || address != c.want {
				t.Fatalf("the joiner is %+v at %q", person, address)
			}
			if person != nil && (person.ID != selection.ID || person.Domain != selection.Domain) {
				t.Fatalf("the joiner is %s at %s", person.ID, person.Domain)
			}
		})
	}

	t.Run("a join begun as a new ID resumes as it", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		person, address, err := hostedJoiner(&cobra.Command{}, "", hostedJoinFlags{}, &hostedJoinContext{Branch: "new", Address: "bob@example.com"})
		if err != nil || person != nil || address != "bob@example.com" {
			t.Fatalf("the joiner is %+v at %q: %v", person, address, err)
		}
	})
	t.Run("an agent on their machine is not them", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		refused := errors.New("no person is at the terminal")
		atTerminal(t, refused)
		if person, _, err := hostedJoiner(&cobra.Command{}, "", hostedJoinFlags{}, nil); !errors.Is(err, refused) || person != nil {
			t.Fatalf("the joiner is %+v: %v", person, err)
		}
		if _, err := runJoin(t, "an-ordinary-invitation\n"); !errors.Is(err, refused) {
			t.Fatalf("an ordinary invitation: %v", err)
		}
	})
	t.Run("a directory with an agent's home is not theirs", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		t.Chdir(t.TempDir())
		if err := os.MkdirAll(standinghome.DefaultDirName, 0o700); err != nil {
			t.Fatal(err)
		}
		if person, _, err := hostedJoiner(&cobra.Command{}, "", hostedJoinFlags{}, nil); err != nil || person == nil {
			t.Fatalf("an empty directory selected a home: %+v, %v", person, err)
		}
		if err := standinghome.WriteMarker(standinghome.DefaultDirName); err != nil {
			t.Fatal(err)
		}
		if person, _, err := hostedJoiner(&cobra.Command{}, "", hostedJoinFlags{}, nil); err == nil || person != nil {
			t.Fatalf("beside a standing home the joiner is the person %+v", person)
		}
		// Nor is an email invitation theirs there.
		if emailed, err := emailedInvite(&cobra.Command{}, "carol@example.com"); emailed || err != nil {
			t.Fatalf("an email invitation beside a standing home was a person's: %v, %v", emailed, err)
		}
	})
	t.Run("nobody is signed in", func(t *testing.T) {
		hostedJoinHome(t)
		person, _, err := hostedJoiner(&cobra.Command{}, "bob@example.com", hostedJoinFlags{}, nil)
		if err != nil || person != nil {
			t.Fatalf("the joiner is %+v: %v", person, err)
		}
	})
}

// A hosted invitation says what it is: join needs no --hosted, and finds
// its person before it asks for anything else.
func TestJoinTakesAHostedInvitationWithoutTheFlag(t *testing.T) {
	signedIn(t, "bob@example.com")
	if _, err := runJoin(t, hostedToken(t, "https://app.example.test/other")+"\n"); err == nil || !strings.Contains(err.Error(), "API base") {
		t.Fatalf("a hosted invitation without --hosted: %v", err)
	}
}

// A person who gives no name joins as the part of their address before the
// @, or as they began.
func TestAPersonJoinsUnderTheirOwnName(t *testing.T) {
	for _, c := range []struct {
		started       *hostedJoinContext
		address, want string
	}{
		{nil, "bob@example.com", "bob"},
		{nil, "Bob.Smith+work@example.com", "bob-smith-work"},
		{&hostedJoinContext{}, "bob@example.com", "bob"},
		{&hostedJoinContext{Target: &hostedJoinTarget{Name: "robert"}}, "bob@example.com", "robert"},
		{nil, "\u00e9\u00e9@example.com", ""},
	} {
		if got := joinName(c.started, c.address); got != c.want {
			t.Errorf("%s joins as %q, want %q", c.address, got, c.want)
		}
	}
}
