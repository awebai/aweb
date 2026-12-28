package founderauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestComputerNameIsOneBoundedLine(t *testing.T) {
	for host, want := range map[string]string{
		"juans-mac.local":              "juans-mac",
		"build.example.test":           "build.example.test",
		"":                             "",
		".local":                       "",
		" \t\n":                        "",
		"\x1b[31mred\nline\u202e":      "[31mredline",
		"bad\xffbyte":                  "badbyte",
		"Zoë’s laptop":                 "Zoë’s laptop",
		strings.Repeat("é", 70):        strings.Repeat("é", 64),
		strings.Repeat("a", 63) + " b": strings.Repeat("a", 63),
	} {
		if got := computerName(host); got != want {
			t.Errorf("%q is named %q, want %q", host, got, want)
		}
	}
}

// A sign-in sends this computer's name, and has told the person so, by that
// name, when the request arrives. The next run, which asks for the same
// code, starts nothing and says nothing of it.
func TestSignInSendsTheComputersNameAndSaysSo(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	name := computerName(host)
	if name == "" {
		t.Fatalf("this computer's host name %q gives no name to test with", host)
	}
	line := "This computer will be called " + name + " in your account.\n"
	const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	allows := []string{"This code lets the computer that asked add your agents to your teams."}
	var origin string
	var shown bytes.Buffer
	starts := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			starts++
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Error(err)
			}
			if body["computer_name"] != name {
				t.Errorf("the sign-in names the computer %v, want %q", body["computer_name"], name)
			}
			if shown.String() != line {
				t.Errorf("before the name was sent the person read %q, want %q", shown.String(), line)
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai", "permissions": allows})
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			json.NewEncoder(w).Encode(map[string]any{"state": "pending", "permissions": allows})
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client, o.Show = peer.Client(), &shown
	for range 2 {
		p, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		err = p.LoginSession(t.Context(), func(context.Context) (string, error) { return "", ErrNoTerminal })
		p.Close()
		if !isCode(err, "sign_in_pending") {
			t.Fatalf("the sign-in ended with %v, want sign_in_pending", err)
		}
	}
	if starts != 1 || strings.Count(shown.String(), line) != 1 {
		t.Errorf("%d starts, and the person read %q", starts, shown.String())
	}
}
