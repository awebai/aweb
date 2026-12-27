package founderauth

import (
	"strings"
	"testing"
)

// What needs the session of a sign-in that has none gives the command that
// makes one, never a word to fill in.
func TestSignedOutNamesTheCommand(t *testing.T) {
	p, err := Open(testOptions(t, "https://app.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	said := func(want string) {
		t.Helper()
		if _, err := p.sessionPath(""); err == nil || err.Error() != want+p.login() || !isCode(err, "signed_out") {
			t.Fatalf("said %q, want %q", err, want+p.login())
		}
	}
	said("You're signed out. To sign in again, run:\n\n  ")
	p.state.Address = ""
	said("You're signed out. Replace EMAIL with your email address and run:\n\n  ")
	if !strings.HasSuffix(p.login(), " EMAIL") {
		t.Fatalf("with no address known: %q", p.login())
	}
}
