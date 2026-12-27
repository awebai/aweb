//go:build !windows

package orgcreate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type dns struct {
	records map[string][]string
	calls   int
}

func (d *dns) LookupTXT(_ context.Context, name string) ([]string, error) {
	d.calls++
	if v, ok := d.records[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("unexpected registry request in a local refusal control")
}
func options(t *testing.T) Options {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Options{Domain: "acme.example", Directory: dir, Home: filepath.Join(dir, "founder"), Resolver: &dns{}, Client: awid.NewAWIDRegistryClient(&http.Client{Transport: noNetwork{}}, nil)}
}
func code(t *testing.T, err error, want string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != want {
		t.Fatalf("wanted %s, got %v", want, err)
	}
}
func setup(t *testing.T, o Options) *state {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(o.Home, "founder.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}
func publish(o Options, s *state) {
	o.Resolver.(*dns).records = map[string][]string{awid.AWIDTXTName(o.Domain): {"awid=v1; controller=" + s.ControllerDID + "; registry=" + s.Registry + ";"}}
}

func TestPrepareOriginalCustodyAndOffline(t *testing.T) {
	o := options(t)
	o.Name = "must-not-bind"
	first, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	if o.Resolver.(*dns).calls != 0 || first.Name != "" || first.Registry != "https://api.awdid.org" || first.CreationGrade != "unproved" {
		t.Fatalf("prepare: %+v", first)
	}
	s := setup(t, o)
	if s.Name != "" || s.Chain != nil || s.WritesStarted {
		t.Fatalf("prepare bound public state: %+v", s)
	}
	for _, p := range []string{o.Home, filepath.Join(o.Home, "founder.json"), s.ControllerKey, s.FounderKey, s.AdminKey} {
		i, e := os.Stat(p)
		if e != nil || i.Mode().Perm()&0077 != 0 {
			t.Fatalf("unprotected custody %s: %v", p, e)
		}
	}
	before, _ := json.Marshal(s)
	again, err := Prepare(o)
	after, _ := json.Marshal(setup(t, o))
	if err != nil || string(before) != string(after) || again.FounderID != first.FounderID {
		t.Fatal("retry replaced original")
	}
	if !strings.Contains(first.FinishCommand, "--root-domain acme.example NAME") {
		t.Fatalf("finish: %s", first.FinishCommand)
	}
	o.Name = "acme"
	pending, err := Create(t.Context(), o)
	if err != nil || pending.Status != "pending" || pending.FounderID != first.FounderID {
		t.Fatalf("DNS pending: %+v %v", pending, err)
	}
	if setup(t, o).WritesStarted {
		t.Fatal("missing DNS initiated public effects")
	}
}

// The directory of an organisation's files is shared, so a founding keeps its
// keys with the person's others; one that has them in the directory, from
// before, goes on from them there.
func TestFoundingKeepsItsKeysOutOfTheSharedDirectory(t *testing.T) {
	o := options(t)
	user := filepath.Dir(o.Home)
	o.Home = ""
	o.Directory = filepath.Join(user, "acme")
	t.Setenv("HOME", user)
	if err := os.Mkdir(o.Directory, 0o755); err != nil {
		t.Fatal(err)
	}
	first, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(user, ".config", "aw", "founder", "acme.example")
	if entries, err := os.ReadDir(o.Directory); first.KeysDirectory != keys || err != nil || len(entries) != 0 {
		t.Fatalf("keys in %s, and %v in the shared directory, %v", first.KeysDirectory, entries, err)
	}
	if first.FinishCommand != "aweb org create --root-domain acme.example NAME" {
		t.Fatalf("finish: %s", first.FinishCommand)
	}
	elsewhere := o
	elsewhere.Directory = user
	if again, err := Prepare(elsewhere); err != nil || again.FounderID != first.FounderID {
		t.Fatalf("from another directory: %+v, %v", again, err)
	}

	inside := filepath.Join(o.Directory, ".aweb-founder", "acme.example")
	if err := os.Mkdir(filepath.Dir(inside), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(keys, inside); err != nil {
		t.Fatal(err)
	}
	if home, err := FounderHome(o.Directory, o.Domain); err != nil || home != inside {
		t.Fatalf("a founding made in the directory: %s, %v", home, err)
	}
}

// A founding's home is whole: a copy of it elsewhere, as a backup is, goes on
// with the keys it holds and not those where it was made.
func TestACopiedFoundingUsesItsOwnKeys(t *testing.T) {
	o := options(t)
	first, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	made := o.Home
	o.Home = filepath.Join(o.Directory, "restored")
	if err := os.CopyFS(o.Home, os.DirFS(made)); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(o.Home, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return os.Chmod(path, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(made); err != nil {
		t.Fatal(err)
	}
	restored, err := Prepare(o)
	if err != nil || restored.FounderID != first.FounderID || restored.DNS != first.DNS {
		t.Fatalf("the restored founding: %+v, %v", restored, err)
	}
	if err := os.WriteFile(filepath.Join(o.Home, "admin.key"), mustRead(t, filepath.Join(o.Home, "founder.key")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(o); err == nil {
		t.Fatal("a key that is not the founding's was used")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDirectCreateWithoutPrepareAndProofRetention(t *testing.T) {
	original := options(t)
	if _, err := Prepare(original); err != nil {
		t.Fatal(err)
	}
	s := setup(t, original)
	o := options(t)
	o.Name = "acme"
	o.ControllerKey = s.ControllerKey
	o.FounderKey = s.FounderKey
	o.AdminKey = s.AdminKey
	o.FounderID = s.FounderID
	o.Registry = s.Registry
	o.ProveHuman = true
	publish(o, s)
	result, err := Create(t.Context(), o)
	code(t, err, "proof_unavailable")
	if result.Status != "pending" || !result.ProofRequested || result.CreationGrade != "unproved" || setup(t, o).WritesStarted {
		t.Fatalf("requested proof: %+v", result)
	}
	o.ProveHuman = false
	_, err = Create(t.Context(), o)
	code(t, err, "proof_unavailable")
	if !setup(t, o).ProofRequested {
		t.Fatal("unavailable proof was silently downgraded")
	}
}
func TestFounderRefusalsBeforeEffects(t *testing.T) {
	t.Run("name", func(t *testing.T) {
		o := options(t)
		_, err := Create(t.Context(), o)
		code(t, err, "organisation_name_required")
		if _, e := os.Stat(o.Home); !os.IsNotExist(e) {
			t.Fatal("missing NAME had effects")
		}
	})
	t.Run("missing_signer", func(t *testing.T) {
		o := options(t)
		o.Name = "acme"
		_, err := Create(t.Context(), o)
		code(t, err, "founder_signer_missing")
	})
	t.Run("foreign_dns", func(t *testing.T) {
		o := options(t)
		Prepare(o)
		s := setup(t, o)
		_, key, _ := awid.GenerateKeypair()
		s.ControllerDID = did(key)
		clear(key)
		publish(o, s)
		o.Name = "acme"
		_, err := Create(t.Context(), o)
		code(t, err, "dns_authority_conflict")
		if setup(t, o).WritesStarted {
			t.Fatal("foreign DNS wrote")
		}
	})
	t.Run("busy", func(t *testing.T) {
		o := options(t)
		Prepare(o)
		lock, e := awconfig.TryLockExclusive(filepath.Join(o.Home, "founder.lock"))
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Close()
		_, err := Prepare(o)
		code(t, err, "founding_in_progress")
	})
	t.Run("lock_unopenable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root opens a read-only file for writing")
		}
		o := options(t)
		Prepare(o)
		lockPath := filepath.Join(o.Home, "founder.lock")
		if err := os.Chmod(lockPath, 0400); err != nil {
			t.Fatal(err)
		}
		_, err := Prepare(o)
		var refused *Error
		if errors.As(err, &refused) || !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "founder lock") || strings.Count(err.Error(), lockPath) != 1 {
			t.Fatalf("a founder lock that cannot be opened gave %v; want its own permission error, naming the lock's path once, not a refusal", err)
		}
	})
	t.Run("changed_key", func(t *testing.T) {
		o := options(t)
		Prepare(o)
		s := setup(t, o)
		_, key, _ := awid.GenerateKeypair()
		if err := awid.SaveSigningKey(s.FounderKey, key); err != nil {
			t.Fatal(err)
		}
		clear(key)
		_, err := Prepare(o)
		code(t, err, "founder_key_changed")
	})
	t.Run("shared_roles", func(t *testing.T) {
		o := options(t)
		Prepare(o)
		s := setup(t, o)
		direct := options(t)
		direct.ControllerKey = s.ControllerKey
		direct.FounderKey = s.ControllerKey
		direct.AdminKey = s.AdminKey
		direct.Name = "acme"
		direct.Registry = s.Registry
		_, err := Create(t.Context(), direct)
		code(t, err, "signer_roles_conflict")
	})
	t.Run("symlink", func(t *testing.T) {
		o := options(t)
		target := t.TempDir()
		os.Symlink(target, o.Home)
		_, err := Prepare(o)
		if err == nil {
			t.Fatal("symlink custody accepted")
		}
	})
	t.Run("public_key", func(t *testing.T) {
		o := options(t)
		Prepare(o)
		s := setup(t, o)
		os.Chmod(s.FounderKey, 0644)
		_, err := Prepare(o)
		code(t, err, "custody_not_private")
	})
}
func TestFounderArtifactsUseSeparateAuthorities(t *testing.T) {
	o := options(t)
	Prepare(o)
	op, done, err := begin(o, false)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	keys, err := op.keys()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	if err := op.checkArtifacts(keys); err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyTeamCertificate(op.state.AdminCertificate, keys[0].Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("controller substituted for admin key")
	}
	if err := awid.VerifyOrganisationRecord(op.state.Organisation, o.Domain, op.state.Registry, op.state.FounderDID); err == nil {
		t.Fatal("subject substituted for namespace issuer")
	}
	op.state.AdminCertificate.MemberDIDAW = "did:aw:foreign"
	if err := op.checkArtifacts(keys); err == nil {
		t.Fatal("changed subject admitted")
	}
}

func TestInitialAdmissionDoesNotFreezeCompletedAdminRoster(t *testing.T) {
	o := options(t)
	if _, err := Prepare(o); err != nil {
		t.Fatal(err)
	}
	s := setup(t, o)
	op := &operation{state: s}
	original := awid.RegistryCertificate{CertificateID: s.AdminCertificate.CertificateID, MemberDIDKey: s.FounderDID, MemberDIDAW: s.FounderID}
	later := awid.RegistryCertificate{CertificateID: "ordinary-later-certificate", MemberDIDKey: "ordinary-other-key", MemberDIDAW: "ordinary-other-id", Alias: "second-admin"}
	active := awid.TeamCertificateStatus{TeamID: "admin:" + s.Domain, TeamDIDKey: s.AdminDID, Status: "active"}
	for _, roster := range [][]awid.RegistryCertificate{{original}, {original, later}} {
		if err := op.checkAdmission(op.adminTeam(), &active, roster); err != nil {
			t.Fatalf("live original with ordinary later admin refused: %v", err)
		}
	}
	if err := op.checkAdmission(op.adminTeam(), nil, nil); err != nil {
		t.Fatalf("empty initial roster refused: %v", err)
	}
	code(t, op.checkAdmission(op.adminTeam(), nil, []awid.RegistryCertificate{later}), "admin_team_already_in_use")
	for _, changed := range []awid.TeamCertificateStatus{{TeamID: active.TeamID, TeamDIDKey: active.TeamDIDKey, Status: "revoked"}, {TeamID: active.TeamID, TeamDIDKey: "other-key", Status: "active"}, {TeamID: "other:" + s.Domain, TeamDIDKey: active.TeamDIDKey, Status: "active"}} {
		code(t, op.checkAdmission(op.adminTeam(), &changed, []awid.RegistryCertificate{original, later}), "admin_membership_not_current")
	}
}

// These are engine authority/refusal controls, not real-registry journeys.
// Every HTTP request fails the test, including a read made by a broken guard.
func TestFounderRefusesFrozenRegistryBeforeEffects(t *testing.T) {
	original := options(t)
	if _, err := Prepare(original); err != nil {
		t.Fatal(err)
	}
	retained := setup(t, original)
	for _, selection := range []string{"derived", "derived_unnamed", "explicit", "retained"} {
		t.Run(selection, func(t *testing.T) {
			o := options(t)
			o.Name = "acme"
			o.ControllerKey, o.FounderKey, o.AdminKey = retained.ControllerKey, retained.FounderKey, retained.AdminKey
			o.ProveHuman = true
			calls := 0
			o.Client = awid.NewAWIDRegistryClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, fmt.Errorf("HTTP forbidden in frozen-registry refusal")
			})}, nil)
			o.Resolver.(*dns).records = map[string][]string{awid.AWIDTXTName(o.Domain): {"awid=v1; controller=" + retained.ControllerDID + ";"}}
			want := "registry_frozen"
			switch selection {
			case "derived":
				// DNS names the frozen registry itself.
				o.Resolver.(*dns).records = map[string][]string{awid.AWIDTXTName(o.Domain): {"awid=v1; controller=" + retained.ControllerDID + "; registry=" + registrysel.FrozenOrigin + ";"}}
			case "derived_unnamed":
				// DNS names no registry: that selects nothing, not a default.
				want = "registry_required"
			}
			var before []byte
			if selection == "explicit" {
				o.Registry = registrysel.FrozenOrigin
			}
			if selection == "retained" {
				// Historical state is an input; the refused call must never rewrite it.
				if _, err := Prepare(o); err != nil {
					t.Fatal(err)
				}
				s := setup(t, o)
				s.Registry = registrysel.FrozenOrigin
				before, _ = json.Marshal(s)
				if err := os.WriteFile(filepath.Join(o.Home, "founder.json"), before, 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Create(t.Context(), o)
			code(t, err, want)
			if calls != 0 {
				t.Fatalf("frozen selection made %d HTTP requests", calls)
			}
			if selection == "retained" {
				after, _ := os.ReadFile(filepath.Join(o.Home, "founder.json"))
				if string(after) != string(before) {
					t.Fatal("refusal changed original journal")
				}
			} else if _, err := os.Stat(o.Home); !os.IsNotExist(err) {
				t.Fatalf("frozen refusal created home: %v", err)
			}
			if !strings.Contains(err.Error(), "registry=") || !strings.Contains(err.Error(), "--registry") {
				t.Fatalf("unactionable refusal: %v", err)
			}
		})
	}
	t.Run("prepare_explicit", func(t *testing.T) {
		o := options(t)
		o.Registry = registrysel.FrozenOrigin
		_, err := Prepare(o)
		code(t, err, "registry_frozen")
		if _, err := os.Stat(o.Home); !os.IsNotExist(err) {
			t.Fatal("frozen prepare created custody")
		}
	})
	// Omission does not defeat a modern pin already chosen by the caller.
	for _, explicitDNS := range []bool{false, true} {
		t.Run(fmt.Sprintf("modern_pin_DNS_explicit_%t", explicitDNS), func(t *testing.T) {
			o := options(t)
			o.Name = "acme"
			o.Registry = retained.Registry
			o.ProveHuman = true
			o.ControllerKey, o.FounderKey, o.AdminKey = retained.ControllerKey, retained.FounderKey, retained.AdminKey
			record := "awid=v1; controller=" + retained.ControllerDID + ";"
			if explicitDNS {
				record += " registry=" + retained.Registry + ";"
			}
			o.Resolver.(*dns).records = map[string][]string{awid.AWIDTXTName(o.Domain): {record}}
			answer, err := Create(t.Context(), o)
			code(t, err, "proof_unavailable")
			if answer.Registry != retained.Registry || setup(t, o).WritesStarted {
				t.Fatal("modern pinned neighbour changed selection or wrote")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A create that is taken up after an update finds the file that the older aweb
// wrote. Any other text is somebody's own.
func TestTheFileOfAnOlderAwebIsThisOrganisations(t *testing.T) {
	const older = "# acme\norganization: acme.example\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n"
	// As 0.1.11 wrote it.
	const agentsOnly = "# acme\norganization: acme.example\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\n" +
		"  # Each computer of the organization tells the service of an agent's team, and so\n  # the team's members, which agents run on it, whether they work, and when. It\n" +
		"  # sends nothing that they write and no names of files. false, or no line: nothing\n  # is sent. It holds once this file is applied.\n  report-agents: true\nteams:\n  admin: {}\n"
	now := Definition("acme", "acme.example", false)
	if string(now) == older || string(now) == agentsOnly || !IsDefinition(now, now) || !IsDefinition([]byte(older), now) || !IsDefinition([]byte(agentsOnly), now) {
		t.Fatalf("the older files are not taken for this organisation's:\n%s", now)
	}
	for _, other := range []string{strings.Replace(older, "true", "false", 1), older + "  crew: {}\n", strings.Replace(string(now), "\n  report-agents: true", "\n  report-agents: false", 1), strings.Replace(string(now), "\n  # report-automations: true", "\n  report-automations: true", 1)} {
		if IsDefinition([]byte(other), now) {
			t.Errorf("taken for the file that org create writes:\n%s", other)
		}
	}
}
