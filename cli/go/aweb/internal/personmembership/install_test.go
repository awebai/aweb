package personmembership

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func certificate(id, member, key string) *awid.TeamCertificate {
	return &awid.TeamCertificate{
		Version: 1, CertificateID: id, Team: "crew:acme.com", TeamDIDKey: "did:key:z6MkteamTeamTeamTeamTeamTeamTeamTeamTeamTeamTeam",
		MemberDIDKey: key, MemberDIDAW: member, Alias: "bob", IdentityScope: awid.IdentityModeGlobal,
		IssuedAt: "2026-12-07T00:00:00Z", Signature: "sig-" + id,
	}
}

// tree is every file under dir and its bytes.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files[path] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The one membership owner: a certificate naming the selected person is
// installed with its registry; the same again writes nothing; another for the
// team is refused without force and replaces only with it; a certificate for
// another member and a changed person are refused before any write.
func TestInstall(t *testing.T) {
	dir := t.TempDir()
	const person, key, registry = "did:aw:bob", "did:key:z6MkbobBobBobBobBobBobBobBobBobBobBobBobBob", "https://registry.acme.com"
	unchanged := func() error { return nil }
	request := func(cert *awid.TeamCertificate) Request {
		return Request{RecordDir: dir, PersonID: person, PersonDIDKey: key, TeamID: "crew:acme.com", RegistryURL: registry, Certificate: cert, Unchanged: unchanged}
	}
	first := certificate("c1", person, key)

	status, path, err := Install(request(first))
	if err != nil || status != Installed || path != awconfig.TeamCertificateRelativePath("crew:acme.com") {
		t.Fatalf("install: %s %s %v", status, path, err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m := state.Membership("crew:acme.com"); m == nil || m.RegistryURL != registry || m.Alias != "bob" || state.ActiveTeam != "crew:acme.com" {
		t.Fatalf("membership %+v", state.Memberships)
	}
	installed := tree(t, dir)

	if status, _, err := Install(request(first)); err != nil || status != AlreadyInstalled || !reflect.DeepEqual(tree(t, dir), installed) {
		t.Fatalf("the same certificate again: %s %v", status, err)
	}

	refused := func(t *testing.T, r Request, code string) {
		t.Helper()
		_, _, err := Install(r)
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Code != code {
			t.Fatalf("%v, want %s", err, code)
		}
		if !reflect.DeepEqual(tree(t, dir), installed) {
			t.Fatal("a refused install wrote the record")
		}
	}
	other := certificate("c2", person, key)
	refused(t, request(other), "certificate_conflict")
	refused(t, request(certificate("c3", "did:aw:carol", key)), "member_mismatch")
	refused(t, request(certificate("c4", person, "did:key:z6MkotherOtherOtherOtherOtherOtherOtherOther")), "member_mismatch")

	changed := request(first)
	changed.Unchanged = func() error { return errors.New("the person changed") }
	if _, _, err := Install(changed); err == nil || err.Error() != "the person changed" || !reflect.DeepEqual(tree(t, dir), installed) {
		t.Fatalf("a changed person: %v", err)
	}

	forced := request(other)
	forced.Force = true
	if status, _, err := Install(forced); err != nil || status != Installed {
		t.Fatalf("--force: %s %v", status, err)
	}
	held, err := Certificate(dir, mustMembership(t, dir))
	if err != nil || held.CertificateID != "c2" {
		t.Fatalf("after --force the record holds %+v, %v", held, err)
	}
}

func mustMembership(t *testing.T, dir string) *awconfig.TeamMembership {
	t.Helper()
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	return state.Membership("crew:acme.com")
}
