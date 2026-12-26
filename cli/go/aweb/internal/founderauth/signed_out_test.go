package founderauth

import "testing"

// What needs the session of a sign-in that has none gives the command that
// makes one, never a word to fill in.
func TestSignedOutNamesTheCommand(t *testing.T) {
	p, err := Open(testOptions(t, "https://app.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_, err = p.sessionPath("")
	if want := "You're signed out. Run this to sign in again:\n\n  " + p.login(); err == nil || err.Error() != want || !isCode(err, "signed_out") {
		t.Fatalf("said %q, want %q", err, want)
	}
}
