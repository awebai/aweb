package standinghome

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/awconfig"
)

// The standing controller keeps aw's TeamInvite bytes in its selected home;
// neither the bearer nor the private child exchange is moved into user state.
func TestTeamInviteRecordKeepsAwsFormatInTheSelectedHome(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "issuer"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	want := &awconfig.TeamInvite{
		InviteID: "record-fixture", Domain: "example.test", TeamName: "crew",
		IdentityScope: "local", Secret: "synthetic-codec-fixture",
		RegistryURL: "https://registry.example.test", AwebURL: "https://service.example.test/api",
		CreatedAt: "2026-11-30T00:00:00Z", ExpiresAt: "2026-12-01T00:00:00Z",
		IDChild: &awconfig.TeamInviteIDChild{InvitationID: "child-fixture", Parent: "fixture-parent", Domain: "example.test", IssuerHome: root},
	}
	record := TeamInviteFile{Home: home, ID: want.InviteID}
	if err := record.WithLock(func() error { return record.Write(want) }); err != nil {
		t.Fatal(err)
	}
	got, err := record.Read()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("the saved invitation did not round-trip: %v", err)
	}
	path := filepath.Join(root, "team-invites", want.InviteID+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(append(encoded, '\n')) {
		t.Fatal("the record differs from aw's TeamInvite encoding")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("the invitation is not a private regular record")
	}
	if _, err := Resolve(canonicalTempDir(t), &root); err != nil {
		t.Fatalf("the issued invitation made its standing home unrecognised: %v", err)
	}
}

func TestTeamInviteRecordRefusesABusyHomeBeforeCreatingItsLock(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "issuer"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	held, err := awconfig.TryLockExistingExclusive(filepath.Join(root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	record := TeamInviteFile{Home: home, ID: "record"}
	called := false
	err = record.WithLock(func() error { called = true; return nil })
	if err == nil || !strings.Contains(err.Error(), "finish, then retry") || called {
		t.Fatalf("busy home did not refuse the local phase with recovery guidance: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "team-invites")); !os.IsNotExist(err) {
		t.Fatalf("the refused operation created its invite directory or lock: %v", err)
	}
}

func TestTeamInviteRecordRefusesPathsOutsideTheIssuer(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "issuer"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../outside", "sub/record", `sub\record`} {
		record := TeamInviteFile{Home: home, ID: id}
		if err := record.Write(&awconfig.TeamInvite{InviteID: id}); err == nil || !strings.Contains(err.Error(), "invite ID") {
			t.Fatalf("invalid invitation ID was not refused with its remedy: %v", err)
		}
	}
	outside := canonicalTempDir(t)
	if err := os.Symlink(outside, filepath.Join(root, "team-invites")); err != nil {
		t.Fatal(err)
	}
	record := TeamInviteFile{Home: home, ID: "record"}
	if err := record.Write(&awconfig.TeamInvite{InviteID: "record"}); err == nil {
		t.Fatal("a controller invitation was written through a linked directory")
	}
	if _, err := record.Read(); err == nil {
		t.Fatal("a controller invitation was read through a linked directory")
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatal("the linked destination changed")
	}
}
