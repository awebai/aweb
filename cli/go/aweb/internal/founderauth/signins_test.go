package founderauth

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// HoldsSession reports a local session only when the service could accept
// it: a valid session ID and both deadlines parseable and ahead. Anything
// else is signed out, so status suggests signing in again, never an action
// that needs a session (aweb-adyx.11.20, review 1790bea0).
func TestHoldsSessionOnlyForAUsableSession(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ahead := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	const id = `"session_id":"session_abcdefghijklmnopQRSTUV012"`
	for name, c := range map[string]struct {
		session string
		held    bool
	}{
		"a usable session":      {`{` + id + `,"expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, true},
		"no session":            {`null`, false},
		"an empty session":      {`{}`, false},
		"no session ID":         {`{"expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, false},
		"an invalid ID":         {`{"session_id":"x y","expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, false},
		"no idle deadline":      {`{` + id + `,"expires_at":"` + ahead + `"}`, false},
		"no deadline":           {`{` + id + `,"idle_expires_at":"` + ahead + `"}`, false},
		"an unreadable one":     {`{` + id + `,"expires_at":"soon","idle_expires_at":"` + ahead + `"}`, false},
		"an expired session":    {`{` + id + `,"expires_at":"` + past + `","idle_expires_at":"` + ahead + `"}`, false},
		"an idle-ended session": {`{` + id + `,"expires_at":"` + ahead + `","idle_expires_at":"` + past + `"}`, false},
	} {
		home := filepath.Join(root, filepath.Base(t.Name())+"-"+name)
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		body := `{"v":1,"origin":"https://app.example.test","address":"pat@example.test","session":` + c.session + `}`
		if err := os.WriteFile(filepath.Join(home, "login.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := HoldsSession(home); got != c.held {
			t.Errorf("%s: HoldsSession = %v, want %v", name, got, c.held)
		}
	}
}
