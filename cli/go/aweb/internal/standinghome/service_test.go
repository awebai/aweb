package standinghome

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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
	want := Service{Base: pilotBase, Audience: "https://pilot.example", Registry: pilotRegistry,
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
		"frozen registry":      {pilotBase, awid.DefaultAWIDRegistryURL, pilotBase, awid.DefaultAWIDRegistryURL, "frozen"},
		"frozen team registry": {pilotBase, "", pilotBase, awid.DefaultAWIDRegistryURL, "frozen"},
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
	if _, err := AdmissionRegistry(freshHome(t, awid.DefaultAWIDRegistryURL), pilotTeam); err == nil || !strings.Contains(err.Error(), "frozen") {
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
