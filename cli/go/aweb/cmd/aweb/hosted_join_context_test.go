package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hostedJoinHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return home
}

func refusedAs(t *testing.T, err error, code string) bool {
	t.Helper()
	var typed *refusal
	return errors.As(err, &typed) && typed.code == code
}

const hostedJoinTestToken = "aw_inv_v1_secretbearerbytes"

func existingIntent() hostedJoinContext {
	return hostedJoinContext{Origin: "https://app.aweb.ai", Address: "bob@example.com", Branch: "existing",
		Subject: &hostedJoinSubject{ID: "did:aw:bob", Key: "did:key:z6Mkbob", Domain: "bob-issuer.test", Custody: "/records/bob"}}
}

func TestHostedJoinContextPinsTheFirstIntentPerInvitation(t *testing.T) {
	home := hostedJoinHome(t)
	existing := existingIntent()
	join, err := openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	if join.Pinned() != nil {
		t.Fatal("a fresh invitation has a pinned intent")
	}
	if err := join.Pin(existing); err != nil {
		t.Fatalf("the first intent was not pinned: %v", err)
	}
	join.Close()

	join, err = openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	if pinned := join.Pinned(); pinned == nil || pinned.Subject.Key != "did:key:z6Mkbob" {
		t.Fatalf("the pinned intent was not read back: %+v", pinned)
	}
	if err := join.Pin(existing); err != nil {
		t.Fatalf("the same intent did not resume: %v", err)
	}
	changes := map[string]func(*hostedJoinContext){
		"key":     func(c *hostedJoinContext) { c.Subject.Key = "did:key:z6Mkother" },
		"person":  func(c *hostedJoinContext) { c.Subject.ID = "did:aw:carol" },
		"custody": func(c *hostedJoinContext) { c.Subject.Custody = "/records/elsewhere" },
		"branch":  func(c *hostedJoinContext) { c.Branch = "new" },
		"address": func(c *hostedJoinContext) { c.Address = "other@example.com" },
	}
	for name, change := range changes {
		changed := existingIntent()
		change(&changed)
		if err := join.Pin(changed); !refusedAs(t, err, "join_subject_changed") {
			t.Errorf("a changed %s resumed the pinned join: %v", name, err)
		}
	}
	join.Close()

	join, err = openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	if pinned := join.Pinned(); pinned.Subject.ID != "did:aw:bob" || pinned.Subject.Custody != "/records/bob" {
		t.Fatalf("a refused change replaced the original intent: %+v", pinned)
	}
	join.Close()

	// Another invitation for the same person is its own context.
	other, err := openHostedJoin("aw_inv_v1_anotherinvitation")
	if err != nil {
		t.Fatal(err)
	}
	if other.Pinned() != nil {
		t.Fatal("a second invitation read the first one's intent")
	}
	other.Close()

	// The bearer token is never written; only its digest names the context.
	root := filepath.Join(home, ".config", "aw", "hosted-join")
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Base(path) == "join.json" {
			raw, _ := os.ReadFile(path)
			if strings.Contains(string(raw), hostedJoinTestToken) || strings.Contains(path, hostedJoinTestToken) {
				t.Errorf("%s retains the invitation token", path)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s is mode %o, not 0600", path, info.Mode().Perm())
			}
		}
		return nil
	})
}

// Two commands joining the same invitation cannot both pin a first intent:
// the second refuses while the first holds the invitation.
func TestHostedJoinContextAdmitsOneCommandPerInvitation(t *testing.T) {
	hostedJoinHome(t)
	first, err := openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := openHostedJoin(hostedJoinTestToken); !refusedAs(t, err, "join_in_progress") {
		if second != nil {
			second.Close()
		}
		t.Fatalf("a second command opened an invitation another holds: %v", err)
	}
	if err := first.Pin(existingIntent()); err != nil {
		t.Fatal(err)
	}
	first.Close()
	second, err := openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatalf("the invitation stayed held after its command ended: %v", err)
	}
	second.Close()
}

// The inspected target and the acceptance's exact bytes (by digest, never
// the token) are retained once; a restart must present the same ones.
func TestHostedJoinContextRetainsTheOriginalAcceptance(t *testing.T) {
	hostedJoinHome(t)
	join, err := openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := join.RecordAcceptance(hostedJoinTarget{InviteID: "i1", TeamID: "design:acme.aweb.ai", Name: "bob"}, []byte("accept")); err == nil {
		t.Fatal("an acceptance was recorded before an intent was pinned")
	}
	if err := join.Pin(existingIntent()); err != nil {
		t.Fatal(err)
	}
	target := hostedJoinTarget{InviteID: "i1", TeamID: "design:acme.aweb.ai", Name: "bob"}
	body := []byte(`{"token":"` + hostedJoinTestToken + `","name":"bob"}`)
	if err := join.RecordAcceptance(target, body); err != nil {
		t.Fatal(err)
	}
	join.Close()

	join, err = openHostedJoin(hostedJoinTestToken)
	if err != nil {
		t.Fatal(err)
	}
	defer join.Close()
	if err := join.RecordAcceptance(target, body); err != nil {
		t.Fatalf("the same acceptance did not resume: %v", err)
	}
	if err := join.RecordAcceptance(target, []byte(`{"token":"`+hostedJoinTestToken+`","name":"robert"}`)); !refusedAs(t, err, "join_acceptance_changed") {
		t.Errorf("changed acceptance bytes resumed: %v", err)
	}
	other := target
	other.TeamID = "other:acme.aweb.ai"
	if err := join.RecordAcceptance(other, body); !refusedAs(t, err, "join_acceptance_changed") {
		t.Errorf("another inspected team resumed: %v", err)
	}
	raw, _ := os.ReadFile(join.path)
	if strings.Contains(string(raw), hostedJoinTestToken) {
		t.Error("the retained acceptance holds the token")
	}
}
