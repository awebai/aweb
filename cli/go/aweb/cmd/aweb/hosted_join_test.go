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

// --service, which a driver passes, must be the invitation's own service.
// A join makes no ID, so it takes no registry and no sign-in home of its own.
func TestHostedJoinServiceIsTheInvitationsOwn(t *testing.T) {
	signedIn(t, "bob@example.com")
	token := hostedToken(t, "http://localhost:1/api")
	if _, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com", "--service", "https://other.example.test"); err == nil || !strings.Contains(err.Error(), "--service") {
		t.Errorf("a --service other than the invitation's: %v", err)
	}
	// The sign-in's flags are for somebody with no ID, not a named person.
	for _, flag := range []string{"--registry", "--auth-home"} {
		if _, err := runJoin(t, token+"\n", "--hosted", "--address", "bob@example.com", flag, "x", "--human", "did:aw:bob", "--human-domain", "issuer.test"); err == nil || !strings.Contains(err.Error(), "without --human") {
			t.Errorf("%s beside --human: %v", flag, err)
		}
	}
}

func TestHostedInviteProposedNameIsTheRequestedOne(t *testing.T) {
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
		{"", nil, true},              // none proposed, none returned
		{"", hint("mallory"), false}, // one the inviter did not propose
		{"", hint(""), false},        // an empty name
		{"", hint("  "), false},
		{"S", hint("s"), true},
		{"s", hint("ſ"), false}, // folds to s, but is not a valid global name
		{"bob", hint(" bob "), true},
	} {
		if got := sameProposedName(c.requested, c.hint); got != c.want {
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
// their own address unless they give one, and gives no flag. With nobody
// signed in, or a sign-in that has no ID yet, the join is a sign-in's, whose
// ID the invitation gives.
func TestHostedJoinIsTheSignedInPersons(t *testing.T) {
	for name, c := range map[string]struct{ address, want string }{
		"nothing given":     {"", "bob@example.com"},
		"their own address": {"Bob@Example.com", "Bob@Example.com"},
		"another address":   {"carol@example.com", "carol@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			selection := signedIn(t, "bob@example.com")
			person, signIn, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", hostedSignIn{Address: c.address}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if person == nil || signIn.Address != c.want {
				t.Fatalf("the joiner is %+v at %q", person, signIn.Address)
			}
			if person.ID != selection.ID || person.Domain != selection.Domain {
				t.Fatalf("the joiner is %s at %s", person.ID, person.Domain)
			}
		})
	}

	t.Run("a join begun at an address resumes at it", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		person, signIn, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", hostedSignIn{}, &hostedJoinContext{Address: "robert@example.com", Branch: hostedJoinExisting, Subject: &hostedJoinSubject{Custody: "record"}})
		if err != nil || person == nil || signIn.Address != "robert@example.com" {
			t.Fatalf("the joiner is %+v at %q: %v", person, signIn.Address, err)
		}
	})
	t.Run("an agent on their machine is not them", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		refused := errors.New("no person is at the terminal")
		atTerminal(t, refused)
		if person, _, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", hostedSignIn{}, nil); !errors.Is(err, refused) || person != nil {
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
		if person, _, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", hostedSignIn{}, nil); err != nil || person == nil {
			t.Fatalf("an empty directory selected a home: %+v, %v", person, err)
		}
		if err := standinghome.WriteMarker(standinghome.DefaultDirName); err != nil {
			t.Fatal(err)
		}
		if person, _, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", hostedSignIn{}, nil); err == nil || person != nil {
			t.Fatalf("beside a standing home the joiner is the person %+v", person)
		}
		// Nor is an email invitation theirs there.
		if emailed, err := emailedInvite(&cobra.Command{}, "carol@example.com"); emailed || err != nil {
			t.Fatalf("an email invitation beside a standing home was a person's: %v, %v", emailed, err)
		}
	})
	for name, c := range map[string]struct {
		account *personlocal.Selection
		given   hostedSignIn
		pinned  *hostedJoinContext
		want    hostedSignIn
	}{
		"nobody is signed in": {nil, hostedSignIn{Address: "bob@example.com"}, nil, hostedSignIn{Address: "bob@example.com"}},
		"a sign-in with no ID yet": {&personlocal.Selection{Origin: "https://app.example.test", Address: "bob@example.com"}, hostedSignIn{}, nil,
			hostedSignIn{Address: "bob@example.com", Home: "sign-in", Registry: "https://registry.example.test"}},
		"a sign-in at another service": {&personlocal.Selection{Origin: "https://other.example.test", Address: "bob@example.com"}, hostedSignIn{}, nil,
			hostedSignIn{Address: "bob@example.com"}},
		"a sign-in at another address": {&personlocal.Selection{Origin: "https://app.example.test", Address: "bob@example.com"}, hostedSignIn{Address: "carol@example.com"}, nil,
			hostedSignIn{Address: "carol@example.com"}},
		"a person here, and flags that name a sign-in": {&personlocal.Selection{ID: "did:aw:bob", Domain: "issuer.test", Origin: "https://app.example.test", Address: "bob@example.com"},
			hostedSignIn{Address: "carol@example.com", Home: "hers"}, nil, hostedSignIn{Address: "carol@example.com", Home: "hers"}},
		"a join begun by a sign-in, now a person": {&personlocal.Selection{ID: "did:aw:bob", Domain: "issuer.test", Origin: "https://app.example.test", Address: "bob@example.com"}, hostedSignIn{},
			&hostedJoinContext{Address: "bob@example.com", Branch: hostedJoinNew, Subject: &hostedJoinSubject{Custody: "begun"}}, hostedSignIn{Address: "bob@example.com", Home: "begun"}},
	} {
		t.Run(name, func(t *testing.T) {
			home := filepath.Join(hostedJoinHome(t), "sign-in")
			if c.want.Home == "sign-in" {
				c.want.Home = home
			}
			if c.account != nil {
				c.account.Version, c.account.Kind, c.account.Home, c.account.Registry = 1, "hosted", home, "https://registry.example.test"
				if err := personlocal.Select(*c.account); err != nil {
					t.Fatal(err)
				}
			}
			noHomeSelected(t)
			person, signIn, err := hostedJoiner(&cobra.Command{}, "https://app.example.test", c.given, c.pinned)
			if err != nil || person != nil || signIn != c.want {
				t.Fatalf("the joiner is %+v, %+v, want the sign-in %+v: %v", person, signIn, c.want, err)
			}
		})
	}
	keepsTheStandard(t, joinNeedsAnID)
	// What every other command that needs a person says to somebody signed in
	// with no ID yet.
	keepsTheStandard(t, (&personlocal.NoIDError{Address: "bob@example.com"}).Error())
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
	proposed := "bobby"
	for _, c := range []struct {
		started       *hostedJoinContext
		proposed      *string
		address, want string
	}{
		{nil, nil, "bob@example.com", "bob"},
		{nil, nil, "Bob.Smith+work@example.com", "bob-smith-work"},
		{&hostedJoinContext{}, nil, "bob@example.com", "bob"},
		{&hostedJoinContext{Target: &hostedJoinTarget{Name: "robert"}}, &proposed, "bob@example.com", "robert"},
		{nil, &proposed, "bob@example.com", "bobby"},
		{nil, nil, "\u00e9\u00e9@example.com", ""},
	} {
		if got := joinName(c.started, c.proposed, c.address); got != c.want {
			t.Errorf("%s joins as %q, want %q", c.address, got, c.want)
		}
	}
}
