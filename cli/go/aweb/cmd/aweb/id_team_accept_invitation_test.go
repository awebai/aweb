package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The installed seat uses an explicit hosted invitation and the effect binding,
// never a fallback to the released unbound invite command or local team key.
func TestHostedAcceptCommandSurface(t *testing.T) {
	group := newIDTeamCommand()
	command, _, err := group.Find([]string{"accept-invitation"})
	if err != nil || command == nil || command.Name() != "accept-invitation" {
		t.Fatalf("hosted acceptance entry is absent: %v", err)
	}
	for _, name := range []string{"invitation-file", "team", "namespace", "name", "service", "expected-binding-file", "subject-id"} {
		if command.Flags().Lookup(name) == nil {
			t.Errorf("hosted acceptance lacks explicit --%s", name)
		}
	}
	for _, name := range []string{"team-key", "as-controller", "bootstrap", "force"} {
		if command.Flags().Lookup(name) != nil {
			t.Errorf("hosted acceptance must not borrow --%s authority", name)
		}
	}
}

func hostedAcceptToken(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_" + strings.Repeat("a", 43), "a": "https://child.example/api"})
	if err != nil {
		t.Fatal(err)
	}
	return "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestHostedAcceptInvitationFile(t *testing.T) {
	token := hostedAcceptToken(t)
	file := filepath.Join(t.TempDir(), "invitation")
	if err := os.WriteFile(file, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readHostedSeatInvitation(file)
	if err != nil || got.Encoded() != token {
		t.Fatalf("private token file: %v", err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readHostedSeatInvitation(file); err == nil {
		t.Fatal("a publicly readable bearer was accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readHostedSeatInvitation(link); err == nil {
		t.Fatal("a linked bearer file was accepted")
	}
	if _, err := readHostedSeatInvitation("relative-invitation"); err == nil {
		t.Fatal("a relative bearer file was accepted")
	}
	const secret = "invalid-secret-canary"
	if err := os.WriteFile(file, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readHostedSeatInvitation(file); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("malformed token diagnostic: %v", err)
	}
}

func TestHostedAcceptBindingRoute(t *testing.T) {
	for _, c := range []struct {
		name, route string
		home        any
		good        bool
	}{
		{"released controller", "", "/controller", true},
		{"explicit controller", "controller", "/controller", true},
		{"hosted has no controller", "hosted", nil, true},
		{"controller home absent", "controller", nil, false},
		{"hosted cannot borrow a controller", "hosted", "/controller", false},
		{"unknown route", "other", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			value := seatBindingTestBinding(t)
			value["client"].(map[string]any)["integration_contract"] = int64(1)
			team := value["team"].(map[string]any)
			team["admission_home"] = c.home
			if c.route != "" {
				team["admission"] = c.route
			}
			_, err := seatBindingFrom(value, "binding", false)
			if c.good && err != nil {
				t.Fatal(err)
			}
			if !c.good {
				requireSeatBindingInputRefusal(t, err)
			}
		})
	}
}

func TestHostedAcceptEffectShape(t *testing.T) {
	b := seatBindingTestBinding(t)
	team := b["team"].(map[string]any)
	team["admission"] = "hosted"
	team["admission_home"] = nil
	key, _ := seatBindingTestDIDKey(t)
	value := map[string]any{"surface": seatBindingTestSurface(), "mode": "effect", "binding": b, "seat": map[string]any{"did_key": key}, "call": map[string]any{"operation": "accept", "attempt_key": "e1f2a3b4-c5d6-4e7f-8091-a2b3c4d5e6f7", "arguments": map[string]any{"team": team["name"], "namespace": team["namespace"], "name": "seat-agent", "api_base": team["api_base"], "invitation_file": "/private/invitation"}}, "prior": nil, "membership": map[string]any{"path": "/proof/person-membership.json", "sha256": strings.Repeat("b", 64)}}
	if _, err := readSeatBindingEffect(writeSeatBindingJSON(t, value), "accept"); err != nil {
		t.Fatal(err)
	}
	value["membership"] = nil
	if _, err := readSeatBindingEffect(writeSeatBindingJSON(t, value), "accept"); err == nil {
		t.Fatal("accept omitted the person's G5 proof")
	}
}
