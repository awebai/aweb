//go:build !windows

package orgcreate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// These are local custody/journal component controls, not evidence of public
// founding. Actual completed-founder invitation is the composed registry case.
func teamAuthorityFixture(t *testing.T, completed bool) (Options, string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Domain: "example.test", Home: filepath.Join(root, "founder"), Directory: root}
	if _, err := Prepare(o); err != nil {
		t.Fatal(err)
	}
	op, done, err := begin(o, false)
	if err != nil {
		t.Fatal(err)
	}
	op.state.Completed = completed
	key, pin := op.state.AdminDID, op.state.Registry
	if err := op.save(); err != nil {
		done()
		t.Fatal(err)
	}
	done()
	return o, key, pin
}

func TestFounderTeamAuthorityOpensOnlyTheExactRetainedAdminKey(t *testing.T) {
	o, want, pin := teamAuthorityFixture(t, true)
	// Removing both other key files demonstrates that this local source does
	// not open the subject or namespace signing authority.
	for _, name := range []string{"controller.key", "founder.key"} {
		if err := os.Remove(filepath.Join(o.Home, name)); err != nil {
			t.Fatal(err)
		}
	}
	authority, err := OpenFounderTeamAuthority(o.Home, "admin:example.test")
	if err != nil {
		t.Fatal(err)
	}
	if authority.TeamID != "admin:example.test" || authority.Domain != o.Domain || authority.Registry != pin || did(authority.Key) != want {
		authority.Close()
		t.Fatal("crossed original")
	}
	if second, err := OpenFounderTeamAuthority(o.Home, "admin:example.test"); err == nil {
		second.Close()
		authority.Close()
		t.Fatal("founder lock was not held")
	}
	authority.Close()
	if !bytes.Equal(authority.Key, make([]byte, len(authority.Key))) {
		t.Fatal("Close retained the private key")
	}
	authority.Close()
	second, err := OpenFounderTeamAuthority(o.Home, "admin:example.test")
	if err != nil {
		t.Fatal("Close did not release lock:", err)
	}
	second.Close()
}

func TestFounderTeamAuthorityRefusesUnsettledCrossedAndChangedCustody(t *testing.T) {
	for _, mode := range []string{"pending", "other_team", "other_domain", "changed_key", "unprotected_key"} {
		t.Run(mode, func(t *testing.T) {
			o, _, _ := teamAuthorityFixture(t, mode != "pending")
			team := "admin:example.test"
			switch mode {
			case "other_team":
				team = "builders:example.test"
			case "other_domain":
				team = "admin:other.test"
			case "changed_key":
				_, key, err := awid.GenerateKeypair()
				if err != nil {
					t.Fatal(err)
				}
				defer clear(key)
				path := filepath.Join(o.Home, "admin.key")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := awid.SaveSigningKeyExclusive(path, key); err != nil {
					t.Fatal(err)
				}
			case "unprotected_key":
				if err := os.Chmod(filepath.Join(o.Home, "admin.key"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			authority, err := OpenFounderTeamAuthority(o.Home, team)
			if err == nil {
				authority.Close()
				t.Fatal("unexpected team authority")
			}
			var refusal *Error
			if !errors.As(err, &refusal) {
				t.Fatalf("lost custody refusal: %v", err)
			}
		})
	}
}
