package standinghome

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

const (
	pilotBase     = "https://pilot.example/api"
	pilotRegistry = "https://api.awdid.org"
	pilotTeam     = "backend:awebai.org"
)

// boundHome writes a standing home the way aw writes a connected one:
// identity.yaml with its registry, teams.yaml with one membership, and
// workspace.yaml naming the service.
func boundHome(t *testing.T, base, identityRegistry, teamService, teamRegistry string) Home {
	t.Helper()
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &awconfig.WorktreeIdentity{
		DID: "did:key:z6MkexampleKey", Custody: awid.CustodySelf, IdentityScope: string(awid.IdentityModeLocal), RegistryURL: identityRegistry,
		CreatedAt: "2026-11-30T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	certPath := awconfig.TeamCertificateRelativePath(pilotTeam)
	if err := awconfig.SaveTeamStateToIdentityHome(root, &awconfig.TeamState{
		ActiveTeam: pilotTeam,
		Memberships: []awconfig.TeamMembership{{
			TeamID: pilotTeam, Alias: "seat", CertPath: certPath, RegistryURL: teamRegistry, AwebURL: teamService,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(root, "workspace.yaml"), &awconfig.WorktreeWorkspace{
		AwebURL:     base,
		Memberships: []awconfig.WorktreeMembership{{TeamID: pilotTeam, Alias: "seat", CertPath: certPath}},
	}); err != nil {
		t.Fatal(err)
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil {
		t.Fatalf("the bound home does not resolve: %v", err)
	}
	return home
}

// The reader returns workspace.yaml's exact base, mount included, its origin
// as the v2 audience, the home's pinned registry, and the home's alias in the
// team as its membership records it.
func TestLoadServiceReturnsTheBoundBaseAndRegistry(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	service, err := LoadService(home, pilotTeam)
	if err != nil {
		t.Fatal(err)
	}
	want := Service{Base: pilotBase, Audience: "https://pilot.example", Registry: pilotRegistry, IdentityRegistry: pilotRegistry,
		Team: pilotTeam, RecordedIdentityRegistry: pilotRegistry, RecordedTeamRegistry: pilotRegistry, Alias: "seat"}
	if service != want {
		t.Fatalf("service %+v, want %+v", service, want)
	}
}

// The checked values are returned as recorded, so a caller passes on what
// passed the check, not what it reads again: an identity spelling the
// registry differently, and an active team selected by an empty request.
func TestLoadServiceReturnsTheCheckedValuesAsRecorded(t *testing.T) {
	home := boundHome(t, pilotBase, "HTTPS://API.AWDID.ORG", pilotBase, pilotRegistry)
	service, err := LoadService(home, "")
	if err != nil {
		t.Fatal(err)
	}
	if service.Team != pilotTeam || service.RecordedIdentityRegistry != "HTTPS://API.AWDID.ORG" || service.RecordedTeamRegistry != pilotRegistry {
		t.Fatalf("checked values %+v", service)
	}
}

// An inherited AWEB_URL or AWID_REGISTRY_URL never replaces the home's own
// binding.
func TestLoadServiceIgnoresInheritedLocators(t *testing.T) {
	t.Setenv("AWEB_URL", "https://frozen.example")
	t.Setenv("AWID_REGISTRY_URL", "https://other-registry.example")
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	service, err := LoadService(home, pilotTeam)
	if err != nil || service.Base != pilotBase || service.Registry != pilotRegistry {
		t.Fatalf("service %+v, %v", service, err)
	}
}

// A binding that is missing, not canonical, crossed with the team's own
// record, unpinned or pinned to the frozen registry is refused.
func TestLoadServiceRefusesAnUnverifiedBinding(t *testing.T) {
	cases := map[string]struct{ base, identityRegistry, teamService, teamRegistry, want string }{
		"non-canonical base":   {"https://Pilot.Example/api/", pilotRegistry, "", pilotRegistry, "aweb_url"},
		"team names another":   {pilotBase, pilotRegistry, "https://other.example/api", pilotRegistry, "team"},
		"no team service":      {pilotBase, pilotRegistry, "", pilotRegistry, "team"},
		"malformed registry":   {pilotBase, "not a registry", pilotBase, "", "registry"},
		"registry userinfo":    {pilotBase, "https://user@api.awdid.org", pilotBase, "", "registry"},
		"frozen with a path":   {pilotBase, "https://api.awid.ai/v2", pilotBase, "", "registry"},
		"frozen /api alias":    {pilotBase, "https://api.awid.ai/api", pilotBase, "", "frozen"},
		"no registry":          {pilotBase, "", pilotBase, "", "registry"},
		"crossed registry":     {pilotBase, pilotRegistry, pilotBase, "https://other-registry.example", "registry"},
		"frozen registry":      {pilotBase, registrysel.FrozenOrigin, pilotBase, registrysel.FrozenOrigin, "frozen"},
		"frozen team registry": {pilotBase, "", pilotBase, registrysel.FrozenOrigin, "frozen"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			home := boundHome(t, c.base, c.identityRegistry, c.teamService, c.teamRegistry)
			service, err := LoadService(home, pilotTeam)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %+v, %v; want a refusal naming %q", service, err, c.want)
			}
		})
	}
}

// A home that is not a resolved standing home, or one with no workspace
// binding, is refused before any of its files is trusted.
func TestLoadServiceNeedsAStandingHomeWithABinding(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	unresolved := home
	unresolved.State = StateFresh
	if _, err := LoadService(unresolved, pilotTeam); err == nil {
		t.Fatal("read a service from a home the resolver did not classify as standing")
	}
	if err := os.Remove(filepath.Join(home.Root, "workspace.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err == nil {
		t.Fatal("read a service from a home with no workspace.yaml")
	}
}

// A workspace.yaml whose service line was removed is refused, not read as no
// binding.
func TestLoadServiceRefusesAWorkspaceWithNoService(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	path := filepath.Join(home.Root, "workspace.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	kept := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "aweb_url:") {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err == nil {
		t.Fatal("read a service from a workspace.yaml with no aweb_url")
	}
}

// A registry value is used only in its canonical form: an equivalent
// spelling of the pinned registry is accepted and returned canonical.
func TestLoadServiceReturnsTheCanonicalRegistry(t *testing.T) {
	home := boundHome(t, pilotBase, "HTTPS://API.AWDID.ORG", pilotBase, pilotRegistry)
	service, err := LoadService(home, pilotTeam)
	if err != nil || service.Registry != pilotRegistry {
		t.Fatalf("service %+v, %v; want the canonical %s", service, err, pilotRegistry)
	}
}

// The base is the exact stored scalar: an aweb_url padded with spaces in the
// file is refused, not trimmed into a different value.
func TestLoadServiceRefusesAPaddedStoredBase(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	path := filepath.Join(home.Root, "workspace.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	padded := strings.Replace(string(data), "aweb_url: "+pilotBase, `aweb_url: " `+pilotBase+` "`, 1)
	if padded == string(data) {
		t.Fatalf("the fixture's workspace.yaml has no plain aweb_url line:\n%s", data)
	}
	if err := os.WriteFile(path, []byte(padded), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err == nil {
		t.Fatal("read a padded aweb_url as the base")
	}
}

// The request's team must be one of the home's memberships, and the empty
// selection means the active team.
func TestLoadServiceUsesTheSelectedTeam(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	if _, err := LoadService(home, "other:awebai.org"); err == nil {
		t.Fatal("read a service for a team the home is not in")
	}
	if service, err := LoadService(home, ""); err != nil || service.Base != pilotBase {
		t.Fatalf("the active team: %+v, %v", service, err)
	}
}

// A refused URL carrying credentials is never echoed: the refusal names the
// field, not the value (protocol coordination 4e687cb3).
func TestLoadServiceNeverEchoesARefusedURL(t *testing.T) {
	const secret = "s3cr3t-token"
	withCredentials := func(origin string) string {
		return strings.Replace(origin, "https://", "https://user:"+secret+"@", 1)
	}
	t.Run("registry", func(t *testing.T) {
		home := boundHome(t, pilotBase, withCredentials(pilotRegistry), pilotBase, "")
		if _, err := LoadService(home, pilotTeam); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("team base", func(t *testing.T) {
		home := boundHome(t, pilotBase, pilotRegistry, withCredentials(pilotBase), pilotRegistry)
		if _, err := LoadService(home, pilotTeam); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("workspace base", func(t *testing.T) {
		home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
		path := filepath.Join(home.Root, "workspace.yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(data), "aweb_url: "+pilotBase, "aweb_url: "+withCredentials(pilotBase), 1)
		if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadService(home, pilotTeam); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("refusal %v", err)
		}
	})
}

// Registries are compared as origins, not strings: a trailing-dot spelling
// of the identity's pin is the same registry, and the identity's pin is what
// is returned. A different origin is still crossed.
func TestLoadServiceComparesRegistriesAsOrigins(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, "https://api.awdid.org.")
	service, err := LoadService(home, pilotTeam)
	if err != nil || service.Registry != pilotRegistry {
		t.Fatalf("service %+v, %v; want the identity's pin %s", service, err, pilotRegistry)
	}
	crossed := boundHome(t, pilotBase, pilotRegistry, pilotBase, "https://other-registry.example")
	if _, err := LoadService(crossed, pilotTeam); err == nil || !strings.Contains(err.Error(), "crossed") {
		t.Fatalf("a different registry: %v", err)
	}
}

// The binding is read as one reading: a teams.yaml changed while LoadService
// reads the home is refused, never returned beside the files read before it.
func TestLoadServiceRefusesAHomeChangedWhileRead(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	afterServiceRead = func() {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		state.Memberships[0].AwebURL = "https://elsewhere.example/api"
		if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterServiceRead = nil })
	if service, err := LoadService(home, pilotTeam); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Fatalf("LoadService = %+v, %v; want a refusal of the changed home", service, err)
	}
}

// While a writer holds the home's lock, the binding is not read: the reader
// waits for it, and refuses once the wait runs out.
func TestLoadServiceDoesNotReadDuringAnUpdate(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	update, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	if service, err := LoadService(home, pilotTeam); err == nil || !strings.Contains(err.Error(), "being updated") {
		t.Fatalf("LoadService during an update = %+v, %v; want a refusal", service, err)
	}
	if err := update.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err != nil {
		t.Fatalf("LoadService once the writer released its lock: %v", err)
	}
}

// Reading a binding writes nothing: a home that has never published a
// credential generation reads, and holds the same files afterwards.
func TestLoadServiceLeavesTheHomeUnchanged(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	before, err := os.ReadDir(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadDir(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	names := func(entries []os.DirEntry) string {
		var out []string
		for _, entry := range entries {
			out = append(out, entry.Name())
		}
		return strings.Join(out, ",")
	}
	if names(before) != names(after) {
		t.Fatalf("reading the binding changed the home: %s -> %s", names(before), names(after))
	}
}

// A home moved after it was resolved is not recreated by reading it: the read
// refuses, and the old path stays absent.
func TestLoadServiceDoesNotRecreateAMovedHome(t *testing.T) {
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	moved := home.Root + "-moved"
	if err := os.Rename(home.Root, moved); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(home, pilotTeam); err == nil {
		t.Fatal("a moved home was read")
	}
	if _, err := os.Lstat(home.Root); !os.IsNotExist(err) {
		t.Fatalf("reading the moved home recreated %s: %v", home.Root, err)
	}
}

// signedHome is boundHome with the seat's signing key and its certificate for
// certTeam, signed by a team key, stored where the membership names.
func signedHome(t *testing.T, certTeam string) (Home, ed25519.PrivateKey) {
	t.Helper()
	home := boundHome(t, pilotBase, pilotRegistry, pilotBase, pilotRegistry)
	_, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(home.Root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(home.Root, "identity.yaml"), &awconfig.WorktreeIdentity{
		DID: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), Custody: awid.CustodySelf, IdentityScope: string(awid.IdentityModeLocal),
		RegistryURL: pilotRegistry, CreatedAt: "2026-11-30T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	_, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: certTeam, MemberDIDKey: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveTeamCertificate(filepath.Join(home.Root, awconfig.TeamCertificateRelativePath(pilotTeam)), cert); err != nil {
		t.Fatal(err)
	}
	return home, key
}

// A signed read takes, in the binding's own locked reading, the checked
// team's certificate from where its membership names, the home's key, and the
// workspace record.
func TestLoadSignedServiceSelectsTheCheckedTeamsCertificate(t *testing.T) {
	home, key := signedHome(t, pilotTeam)
	signed, err := LoadSignedService(home, "")
	if err != nil {
		t.Fatalf("LoadSignedService: %v", err)
	}
	if signed.Team != pilotTeam || signed.Base != pilotBase || signed.Certificate.Team != pilotTeam || !signed.SigningKey.Equal(key) {
		t.Fatalf("signed service %+v", signed)
	}
	if signed.Workspace == nil || signed.Workspace.Membership(pilotTeam) == nil {
		t.Fatalf("workspace record %+v", signed.Workspace)
	}
	if signed.Identity == nil || signed.Identity.DID != awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) ||
		signed.Membership.TeamID != pilotTeam || signed.Membership.CertPath != awconfig.TeamCertificateRelativePath(pilotTeam) || signed.Chain != nil {
		t.Fatalf("identity %+v, membership %+v, chain %v", signed.Identity, signed.Membership, signed.Chain)
	}
}

// The identity record must be the signing key's: one for another key is
// refused in the reading.
func TestLoadSignedServiceRefusesAnIdentityRecordForAnotherKey(t *testing.T) {
	home, _ := signedHome(t, pilotTeam)
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(home.Root, "identity.yaml"), &awconfig.WorktreeIdentity{
		DID: "did:key:z6MkexampleKey", Custody: awid.CustodySelf, IdentityScope: string(awid.IdentityModeLocal),
		RegistryURL: pilotRegistry, CreatedAt: "2026-11-30T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSignedService(home, ""); err == nil || !strings.Contains(err.Error(), "identity recorded") {
		t.Fatalf("LoadSignedService: %v, want the identity record refused", err)
	}
}

// Nothing a signed request uses can be swapped during the reading: a writer
// that takes the home's lock is kept out until it ends, and a certificate
// replaced without the lock changes the credential capture, so the reading
// is refused rather than returning either certificate.
func TestLoadSignedServiceIsNotChangedDuringTheReading(t *testing.T) {
	home, _ := signedHome(t, pilotTeam)
	certPath := filepath.Join(home.Root, awconfig.TeamCertificateRelativePath(pilotTeam))
	original, err := awid.LoadTeamCertificate(certPath)
	if err != nil {
		t.Fatal(err)
	}
	afterServiceRead = func() {
		if lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, MarkerFile)); err == nil {
			lock.Close()
			t.Error("a writer took the home's lock during the reading")
		}
		_, teamKey, err := awid.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		swapped, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
			Team: pilotTeam, MemberDIDKey: original.MemberDIDKey, Alias: "swapped", IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(certPath, swapped); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterServiceRead = nil })
	if signed, err := LoadSignedService(home, ""); err == nil || !strings.Contains(err.Error(), "changed while it was read") {
		t.Fatalf("LoadSignedService with its certificate swapped during the reading: %+v, %v; want it refused", signed.Certificate, err)
	}
}

// A certificate for another team where the membership names is refused, as
// connect refuses it, so nothing is signed under it.
func TestLoadSignedServiceRefusesAnotherTeamsCertificate(t *testing.T) {
	home, _ := signedHome(t, "other:awebai.org")
	if _, err := LoadSignedService(home, ""); err == nil || !strings.Contains(err.Error(), "for team") {
		t.Fatalf("LoadSignedService: %v, want the certificate's team to refuse it", err)
	}
}

// A certificate issued to another key than the home's is refused.
func TestLoadSignedServiceRefusesAnotherMembersCertificate(t *testing.T) {
	home, _ := signedHome(t, pilotTeam)
	_, other, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(home.Root, "signing.key"), other); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSignedService(home, ""); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("LoadSignedService: %v, want the member key to refuse it", err)
	}
}

// A home whose signing key is lost, with no file or one that holds no key, is
// refused as that, with the rest of the reading. A key that cannot be read is
// not lost, and neither is one the identity record does not name.
func TestLoadSignedServiceReportsALostKeyWithTheReading(t *testing.T) {
	for _, tc := range []struct {
		name string
		lose func(t *testing.T, key string) error
		gone bool
	}{
		{"no file", func(_ *testing.T, key string) error { return os.Remove(key) }, true},
		{"no key in it", func(_ *testing.T, key string) error { return os.WriteFile(key, []byte("not a key\n"), 0o600) }, true},
		{"an empty file", func(_ *testing.T, key string) error { return os.WriteFile(key, nil, 0o600) }, true},
		{"a file that cannot be read", func(t *testing.T, key string) error {
			if os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			return os.Chmod(key, 0)
		}, false},
		{"another key", func(t *testing.T, key string) error {
			_, other, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			return awid.SaveSigningKey(key, other)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, key := signedHome(t, pilotTeam)
			if err := tc.lose(t, filepath.Join(home.Root, "signing.key")); err != nil {
				t.Fatal(err)
			}
			read, err := LoadSignedService(home, "")
			var gone *SigningKeyGoneError
			if err == nil || errors.As(err, &gone) != tc.gone {
				t.Fatalf("LoadSignedService: %v; want a lost key %v", err, tc.gone)
			}
			if tc.gone && (read.SigningKey != nil || read.Certificate == nil || read.Team != pilotTeam || read.Workspace == nil ||
				read.Certificate.MemberDIDKey != awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))) {
				t.Fatalf("the reading beside a lost key: %+v", read)
			}
		})
	}
}

// After a key rotation, the signing key and identity record name the new key
// while the certificate still names the old one: the reading refuses it as
// aw's TeamCertificateKeyMismatchError, with the complete reading, so a
// continuation can act on what was read under the lock.
func TestLoadSignedServiceReportsARotatedKeyWithTheReading(t *testing.T) {
	home, _ := signedHome(t, pilotTeam)
	_, next, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(home.Root, "signing.key"), next); err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(home.Root, "identity.yaml")
	identity, err := awconfig.LoadWorktreeIdentityFrom(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	nextDID := awid.ComputeDIDKey(next.Public().(ed25519.PublicKey))
	identity.DID = nextDID
	if err := awconfig.SaveWorktreeIdentityTo(identityPath, identity); err != nil {
		t.Fatal(err)
	}

	read, err := LoadSignedService(home, "")
	var mismatch *awid.TeamCertificateKeyMismatchError
	if !errors.As(err, &mismatch) || mismatch.SigningDIDKey != nextDID || mismatch.MemberDIDKey == nextDID {
		t.Fatalf("LoadSignedService: %v, want aw's key mismatch for the rotated key", err)
	}
	if !strings.Contains(err.Error(), "another key") {
		t.Fatalf("the refusal no longer says what it refuses: %v", err)
	}
	if read.Service.Base == "" || read.Identity == nil || read.Identity.DID != nextDID || read.Certificate == nil ||
		read.Certificate.MemberDIDKey != mismatch.MemberDIDKey || !read.SigningKey.Equal(next) {
		t.Fatalf("the reading returned with the mismatch is incomplete: %+v", read)
	}
}

// freshHome is a standing home with an identity, pinned to registry when one
// is given, and no team state.
func freshHome(t *testing.T, registry string) Home {
	t.Helper()
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &awconfig.WorktreeIdentity{
		DID: "did:key:z6MkexampleKey", Custody: awid.CustodySelf, IdentityScope: string(awid.IdentityModeLocal), RegistryURL: registry,
		CreatedAt: "2026-11-30T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil {
		t.Fatalf("the fresh home does not resolve: %v", err)
	}
	return home
}

// A seat's first certificate is admitted from its identity's recorded pin; a
// home with no pin, or pinned to the frozen registry, is refused.
func TestAdmissionRegistryOfAFreshSeatIsItsIdentityPin(t *testing.T) {
	got, err := AdmissionRegistry(freshHome(t, pilotRegistry+"/"), pilotTeam)
	if err != nil || got != pilotRegistry {
		t.Fatalf("AdmissionRegistry = %q, %v, want %s", got, err, pilotRegistry)
	}
	if _, err := AdmissionRegistry(freshHome(t, ""), pilotTeam); err == nil || !strings.Contains(err.Error(), "records no registry") {
		t.Fatalf("an unpinned home: %v, want it refused", err)
	}
	if _, err := AdmissionRegistry(freshHome(t, registrysel.FrozenOrigin), pilotTeam); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("a home pinned to the frozen registry: %v, want it refused", err)
	}
}

// A team the home is already a member of is admitted from the binding
// reader's registry: the identity's and the membership's pins must agree.
func TestAdmissionRegistryOfAMemberIsTheTeamRegistry(t *testing.T) {
	got, err := AdmissionRegistry(boundHome(t, pilotBase, pilotRegistry, pilotBase, ""), pilotTeam)
	if err != nil || got != pilotRegistry {
		t.Fatalf("AdmissionRegistry = %q, %v, want %s", got, err, pilotRegistry)
	}
	if _, err := AdmissionRegistry(boundHome(t, pilotBase, pilotRegistry, pilotBase, "https://other.example"), pilotTeam); err == nil || !strings.Contains(err.Error(), "crossed") {
		t.Fatalf("crossed pins: %v, want them refused", err)
	}
}

const teamRegistryElsewhere = "https://team-registry.example"

// registeredHome is boundHome for a member that is its own nearest registered
// identity: identity.yaml names the member's did:aw, and the installed chain
// holds a namespace-signed ID certificate for it, under nearest, which is the
// member's own did:aw unless a test names another registered identity.
func registeredHome(t *testing.T, identityRegistry, teamRegistry string, nearest func(self string) string) Home {
	t.Helper()
	home := boundHome(t, pilotBase, identityRegistry, pilotBase, teamRegistry)
	public, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	self := awid.ComputeStableID(public)
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	identity.StableID, identity.IdentityScope = self, string(awid.IdentityModeGlobal)
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(home.Root, "identity.yaml"), identity); err != nil {
		t.Fatal(err)
	}
	namespacePublic, namespace, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	certificate := map[string]any{"v": 1, "type": "aweb.id-certificate", "id": nearest(self), "domain": "awebai.org",
		"parent": map[string]any{"kind": "namespace", "id": "awebai.org"}, "kind": "agent",
		"issuer_key": awid.ComputeDIDKey(namespacePublic), "issued_at": "2026-11-30T12:00:00Z"}
	payload, err := awid.IDCertificateSigningBytes(certificate)
	if err != nil {
		t.Fatal(err)
	}
	signed := map[string]any{"certificate": certificate, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(namespace, payload))}
	if err := awconfig.SaveInstalledIDChain(home.Root, map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{signed}}); err != nil {
		t.Fatal(err)
	}
	return home
}

func itself(self string) string { return self }

// A member that is its own nearest registered identity may be a member of a
// team another registry serves: requests for the team go to the membership's
// pin, and the identity's own pin is kept separately for its ID statement
// (docs/team-auth-envelope-v2.md, "Ordinary member standing").
func TestLoadServiceKeepsARegisteredMembersTwoPins(t *testing.T) {
	home := registeredHome(t, pilotRegistry, teamRegistryElsewhere, itself)
	service, err := LoadService(home, pilotTeam)
	if err != nil {
		t.Fatal(err)
	}
	if service.Registry != teamRegistryElsewhere || service.IdentityRegistry != pilotRegistry {
		t.Fatalf("service %+v; want the team's pin for the team and the identity's pin kept apart", service)
	}
	if got, err := AdmissionRegistry(home, pilotTeam); err != nil || got != teamRegistryElsewhere {
		t.Fatalf("AdmissionRegistry = %q, %v; want the membership's pin", got, err)
	}
}

// One registry serves both: the two pins are the one pin.
func TestLoadServiceOfTheSameIssuerHasOnePin(t *testing.T) {
	service, err := LoadService(registeredHome(t, pilotRegistry, "https://api.awdid.org.", itself), pilotTeam)
	if err != nil || service.Registry != pilotRegistry || service.IdentityRegistry != pilotRegistry {
		t.Fatalf("service %+v, %v; want the identity's pin for both", service, err)
	}
}

// machineSeatHome is a local seat's bound home under a registered machine: its
// identity is the seat's did:key with no stable ID, and its installed chain
// runs from the namespace to the machine's did:aw and on to a seat leaf, at
// the home's own key unless leafKey names another.
func machineSeatHome(t *testing.T, identityRegistry, teamRegistry string, leafKey func(self string) string) Home {
	t.Helper()
	home := boundHome(t, pilotBase, identityRegistry, pilotBase, teamRegistry)
	seatPublic, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	self := awid.ComputeDIDKey(seatPublic)
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	identity.DID = self
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(home.Root, "identity.yaml"), identity); err != nil {
		t.Fatal(err)
	}
	namespacePublic, namespace, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	machinePublic, machine, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	machineID := awid.ComputeStableID(machinePublic)
	sign := func(certificate map[string]any, key ed25519.PrivateKey) map[string]any {
		payload, err := awid.IDCertificateSigningBytes(certificate)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"certificate": certificate, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))}
	}
	machineCert := sign(map[string]any{"v": 1, "type": "aweb.id-certificate", "id": machineID, "domain": "awebai.org",
		"parent": map[string]any{"kind": "namespace", "id": "awebai.org"}, "kind": "agent",
		"issuer_key": awid.ComputeDIDKey(namespacePublic), "issued_at": "2026-11-30T12:00:00Z"}, namespace)
	seatCert := sign(map[string]any{"v": 1, "type": "aweb.id-certificate", "id": leafKey(self), "domain": "awebai.org",
		"parent": map[string]any{"kind": "identity", "id": machineID}, "kind": "agent",
		"issuer_key": awid.ComputeDIDKey(machinePublic), "issued_at": "2026-11-30T12:00:01Z"}, machine)
	if err := awconfig.SaveInstalledIDChain(home.Root, map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{machineCert, seatCert}}); err != nil {
		t.Fatal(err)
	}
	return home
}

// A local seat whose nearest registered identity is its machine, at the
// identity pin, may be a member of a team another registry serves: the
// team's facts are read at the membership's pin and the chain at the
// identity's (docs/aweb-sot.md, "Local membership evidence for standing";
// aweb-adyx.43.3). Its chain is its own: the leaf is the seat's key.
func TestLoadServiceKeepsASeatUnderItsMachineTwoPins(t *testing.T) {
	service, err := LoadService(machineSeatHome(t, pilotRegistry, teamRegistryElsewhere, itself), pilotTeam)
	if err != nil || service.Registry != teamRegistryElsewhere || service.IdentityRegistry != pilotRegistry {
		t.Fatalf("service %+v, %v; want the team's pin for the team and the identity's pin kept apart", service, err)
	}
}

// Two different pins are not two authorities by themselves: they are refused
// as crossed unless the home's own installed chain, whose leaf is this home,
// names a registered identity, the home's own or its machine's, and each
// must still be a usable registry.
func TestLoadServiceRefusesTwoPinsWithoutTheirAuthority(t *testing.T) {
	another := func(string) string {
		public, _, err := awid.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		return awid.ComputeStableID(public)
	}
	anotherKey := func(string) string {
		public, _, err := awid.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		return awid.ComputeDIDKey(public)
	}
	cases := map[string]struct {
		home Home
		want string
	}{
		"no installed chain":          {boundHome(t, pilotBase, pilotRegistry, pilotBase, teamRegistryElsewhere), "crossed"},
		"another registered identity": {registeredHome(t, pilotRegistry, teamRegistryElsewhere, another), "crossed"},
		"a seat leaf for another key": {machineSeatHome(t, pilotRegistry, teamRegistryElsewhere, anotherKey), "crossed"},
		"frozen identity pin":         {registeredHome(t, registrysel.FrozenOrigin, teamRegistryElsewhere, itself), "frozen"},
		"frozen team pin":             {registeredHome(t, pilotRegistry, registrysel.FrozenOrigin, itself), "frozen"},
		"malformed team pin":          {registeredHome(t, pilotRegistry, "https://user@team-registry.example", itself), "registry"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if service, err := LoadService(c.home, pilotTeam); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %+v, %v; want a refusal naming %q", service, err, c.want)
			}
		})
	}
}
