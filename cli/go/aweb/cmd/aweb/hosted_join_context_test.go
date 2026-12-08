package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostedJoinContextPinsTheFirstIntentPerInvitation(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	const token = "aw_inv_v1_secretbearerbytes"
	existing := hostedJoinContext{Origin: "https://app.aweb.ai", Address: "bob@example.com", Branch: "existing",
		Subject: &hostedJoinSubject{ID: "did:aw:bob", Key: "did:key:z6Mkbob", Domain: "bob-issuer.test"}}
	got, err := pinHostedJoin(token, existing)
	if err != nil || got.Subject.ID != "did:aw:bob" {
		t.Fatalf("the first intent was not pinned: %+v, %v", got, err)
	}
	if again, err := pinHostedJoin(token, existing); err != nil || again.Subject.Key != "did:key:z6Mkbob" {
		t.Fatalf("the same intent did not resume: %v", err)
	}

	for name, changed := range map[string]hostedJoinContext{
		"key": {Origin: existing.Origin, Address: existing.Address, Branch: "existing",
			Subject: &hostedJoinSubject{ID: "did:aw:bob", Key: "did:key:z6Mkother", Domain: "bob-issuer.test"}},
		"person": {Origin: existing.Origin, Address: existing.Address, Branch: "existing",
			Subject: &hostedJoinSubject{ID: "did:aw:carol", Key: "did:key:z6Mkbob", Domain: "bob-issuer.test"}},
		"branch":  {Origin: existing.Origin, Address: existing.Address, Branch: "new"},
		"address": {Origin: existing.Origin, Address: "other@example.com", Branch: "existing", Subject: existing.Subject},
	} {
		_, err := pinHostedJoin(token, changed)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "join_subject_changed" {
			t.Errorf("a changed %s resumed the pinned join: %v", name, err)
		}
	}
	if again, err := pinHostedJoin(token, existing); err != nil || again.Subject.ID != "did:aw:bob" {
		t.Fatalf("a refused change replaced the original intent: %v", err)
	}

	// Another invitation for the same person is its own context.
	if _, err := pinHostedJoin("aw_inv_v1_anotherinvitation", hostedJoinContext{Origin: existing.Origin, Address: existing.Address, Branch: "new"}); err != nil {
		t.Fatalf("a second invitation collided with the first: %v", err)
	}

	// The bearer token is never written; only its digest names the context.
	root := filepath.Join(os.Getenv("HOME"), ".config", "aw", "hosted-join")
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(path)
			if strings.Contains(string(raw), token) || strings.Contains(path, token) {
				t.Errorf("%s retains the invitation token", path)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s is mode %o, not 0600", path, info.Mode().Perm())
			}
		}
		return nil
	})
}
