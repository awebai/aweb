package founderauth

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// SessionStateOf says what a sign-in's retained session lets its person do,
// read offline. held: a valid session ID with both deadlines parseable and
// ahead, which the service could accept. signed_out: no session, or one
// aweb auth login takes up again (a valid ID and the saved account), so
// signing in again recovers it. damaged: a session record that login
// refuses to touch, an invalid ID or another account, which only restoring
// the original state recovers, as is a profile login cannot decode, such as
// one with a member it does not know (aweb-adyx.11.20, reviews 1790bea0,
// 9c0be952, b8873727).
func TestSessionStateOfSaysWhatTheRetainedSessionAllows(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ahead := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	const (
		account = "0b6f2a4e-3c1d-4e5f-8a9b-1c2d3e4f5a6b"
		other   = "1c7a3b5f-4d2e-4f6a-9b0c-2d3e4f5a6b7c"
		id      = `"session_id":"session_abcdefghijklmnopQRSTUV012","account_id":"` + account + `"`
	)
	for name, c := range map[string]struct {
		saved, session, want string
	}{
		"a usable session":      {account, `{` + id + `,"expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, "held"},
		"no session":            {account, `null`, "signed_out"},
		"no idle deadline":      {account, `{` + id + `,"expires_at":"` + ahead + `"}`, "signed_out"},
		"no deadline":           {account, `{` + id + `,"idle_expires_at":"` + ahead + `"}`, "signed_out"},
		"an unreadable one":     {account, `{` + id + `,"expires_at":"soon","idle_expires_at":"` + ahead + `"}`, "signed_out"},
		"an expired session":    {account, `{` + id + `,"expires_at":"` + past + `","idle_expires_at":"` + ahead + `"}`, "signed_out"},
		"an idle-ended session": {account, `{` + id + `,"expires_at":"` + ahead + `","idle_expires_at":"` + past + `"}`, "signed_out"},
		"no saved account yet":  {"", `{` + id + `,"expires_at":"` + past + `","idle_expires_at":"` + past + `"}`, "signed_out"},
		"an empty session":      {account, `{}`, "damaged"},
		"no session ID":         {account, `{"account_id":"` + account + `","expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, "damaged"},
		"an invalid ID":         {account, `{"session_id":"x y","account_id":"` + account + `","expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, "damaged"},
		"an unknown member":     {account, `null,"unexpected":true`, "damaged"},
		"another account":       {other, `{` + id + `,"expires_at":"` + ahead + `","idle_expires_at":"` + ahead + `"}`, "damaged"},
	} {
		home := filepath.Join(root, name)
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		body := `{"v":1,"origin":"https://app.example.test","address":"pat@example.test","account_id":"` + c.saved + `","session":` + c.session + `}`
		if err := os.WriteFile(filepath.Join(home, "login.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := SessionStateOf(home); got != c.want {
			t.Errorf("%s: SessionStateOf = %q, want %q", name, got, c.want)
		}
	}
}
