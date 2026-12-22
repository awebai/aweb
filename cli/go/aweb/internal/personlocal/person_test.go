package personlocal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personmembership"
)

type vectors struct {
	Certificates map[string]struct {
		Signed map[string]any `json:"signed"`
	} `json:"certificates"`
	Statuses map[string]map[string]any `json:"status_fixtures"`
}

func corpus(t *testing.T) (vectors, map[string]any, string, string, string) {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	signed := v.Certificates["alice"].Signed
	fields := signed["certificate"].(map[string]any)
	id, domain := fields["id"].(string), fields["domain"].(string)
	key := ""
	for _, value := range v.Statuses["normal"]["identities"].([]any) {
		row := value.(map[string]any)
		if row["id"] == id {
			history := row["key_history"].([]any)
			key = history[len(history)-1].(map[string]any)["entry"].(map[string]any)["new_did_key"].(string)
		}
	}
	if key == "" {
		t.Fatal("corpus has no current key")
	}
	return v, map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{signed}}, id, key, domain
}

// The shared verifier runs on the accepted signed corpus over a real HTTP
// component peer. This does not qualify a registry producer or a CLI journey.
func TestCurrentPersonIsTheStatusAloneAndItsCurrentKey(t *testing.T) {
	v, chain, id, key, domain := corpus(t)
	controller := ""
	for _, value := range v.Statuses["normal"]["namespace"].(map[string]any)["epochs"].([]any) {
		epoch := value.(map[string]any)
		if epoch["retired_at"] == nil {
			controller = epoch["did_key"].(string)
		}
	}
	for _, mode := range []string{"current", "crossed_key", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			reads := 0
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && r.URL.Path == "/v1/id-certificates/status" {
					if mode == "unavailable" {
						w.WriteHeader(503)
						return
					}
					json.NewEncoder(w).Encode(v.Statuses["normal"])
					return
				}
				reads++
				w.WriteHeader(500)
			}))
			defer peer.Close()
			registry := awid.NewAWIDRegistryClient(peer.Client(), nil)
			if err := registry.TrustRegistryOrigin(peer.URL); err != nil {
				t.Fatal(err)
			}
			status := awid.NewIDStatusClient(registry, nil)
			status.Authority = func(context.Context, string) (awid.DomainAuthority, error) {
				return awid.DomainAuthority{ControllerDID: controller, DNSName: awid.AWIDTXTName(domain)}, nil
			}
			status.Route = func(context.Context, string) (string, error) { return peer.URL, nil }
			held := key
			if mode == "crossed_key" {
				held = controller
			}
			err := CheckCurrent(t.Context(), status, id, held, domain, chain)
			if mode == "current" && err != nil {
				t.Fatalf("valid original: %v", err)
			}
			if mode != "current" && err == nil {
				t.Fatalf("%s became current", mode)
			}
			if reads != 0 {
				t.Fatalf("read the registry %d times beyond the status", reads)
			}
		})
	}
}
func TestCanonicalPublicationPreservesMembershipAndOriginal(t *testing.T) {
	userHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", userHome)
	_, chain, id, key, domain := corpus(t)
	const pin = "https://registry.example.test"
	dir, err := Publish(id, domain, key, pin, awconfig.HumanPathRequest, chain, map[string]any{"registered_at": "2026-01-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	membership := []byte("sentinel existing membership bytes\n")
	if err := os.WriteFile(filepath.Join(dir, "teams.yaml"), membership, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Publish(id, domain, key, pin, awconfig.HumanPathRequest, chain, nil); err != nil {
		t.Fatal(err)
	}
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil || rec.RegisteredAt != "2026-01-01T00:00:00Z" {
		t.Fatalf("receipt replaced: %+v %v", rec, err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "teams.yaml"))
	if err != nil || string(after) != string(membership) {
		t.Fatal("publication moved membership")
	}
	if _, err := Publish(id, domain, "other-key", pin, awconfig.HumanPathRequest, chain, nil); err == nil {
		t.Fatal("another original overwrote public record")
	}
	if _, err := MatchRecord(id, domain, key, pin, chain); err != nil {
		t.Fatal(err)
	}
}

func TestSelectedPersonRefusesAnUnprotectedReference(t *testing.T) {
	userHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", userHome)
	selection := Selection{Version: 1, Kind: "hosted", ID: "did:aw:example", Home: filepath.Join(t.TempDir(), "original"), Domain: "example.com", Registry: "https://registry.example.test", Origin: "https://cloud.example.test", Address: "alice@example.test"}
	if err := Select(selection); err != nil {
		t.Fatal(err)
	}
	actual, err := Selected()
	if err != nil || actual != selection {
		t.Fatalf("selected reference: %+v %v", actual, err)
	}
	store, err := selectionStore()
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.Path()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Selected(); err == nil {
		t.Fatal("a readable-by-others reference chose a signing principal")
	}
	if err := Choose(selection); err == nil {
		t.Fatal("explicit selection replaced an unprotected file")
	}
}

func TestExplicitSelectionRepairsOnlyInvalidProtectedReferences(t *testing.T) {
	for _, kind := range []string{"missing_id", "truncated", "unknown_field", "duplicate_id"} {
		t.Run(kind, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", root)
			original := Selection{Version: 1, Kind: "hosted", ID: "did:aw:original", Home: filepath.Join(root, "login"), Domain: "example.test", Registry: "https://registry.example.test"}
			if err := Select(original); err != nil {
				t.Fatal(err)
			}
			store, err := selectionStore()
			if err != nil {
				t.Fatal(err)
			}
			path, err := store.Path()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing_id":
				raw = bytes.Replace(raw, []byte(`,"did_aw":"did:aw:original"`), nil, 1)
			case "truncated":
				raw = raw[:len(raw)-1]
			case "unknown_field":
				raw = append(raw[:len(raw)-1], []byte(`,"unknown":true}`)...)
			case "duplicate_id":
				raw = append(raw[:len(raw)-1], []byte(`,"did_aw":"did:aw:other"}`)...)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := Select(original); err == nil || !strings.Contains(err.Error(), "selected_person_invalid") || !strings.Contains(err.Error(), "auth select") {
				t.Errorf("automatic repair: %v", err)
			}
			kept, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, kept) {
				t.Fatal("automatic selection replaced invalid reference")
			}
			if err := Choose(original); err != nil {
				t.Fatal("explicit verified repair:", err)
			}
			selected, err := Selected()
			if err != nil || selected != original {
				t.Fatalf("original reference not repaired: %+v %v", selected, err)
			}
		})
	}
}

func TestFounderCompletionChecksThePriorLoginAtWrite(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	before := Selection{Version: 1, Kind: "hosted", ID: "did:aw:before", Domain: "issuer.test", Home: filepath.Join(root, "before"), Registry: "https://registry.example.test"}
	after := before
	after.ID, after.Home = "did:aw:after", filepath.Join(root, "after")
	founder := Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "founder.test", Home: filepath.Join(root, "founder"), Registry: before.Registry}
	if err := Choose(after); err != nil {
		t.Fatal(err)
	}
	advisory, err := SelectFounderForCompletion(t.Context(), founder, &before)
	if err != nil || advisory == nil || advisory.Status != "retained_other" || advisory.ID != after.ID {
		t.Fatalf("stale prior selection: %+v, %v", advisory, err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := SelectFounderForCompletion(stopped, founder, &after); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled before write: %v", err)
	}
	if selected, err := Selected(); err != nil || selected != after {
		t.Fatalf("current login changed: %+v, %v", selected, err)
	}
	if advisory, err := SelectFounderForCompletion(t.Context(), founder, &after); err != nil || advisory != nil {
		t.Fatalf("unchanged prior login: %+v, %v", advisory, err)
	}
	if selected, err := Selected(); err != nil || selected != founder {
		t.Fatalf("founder was not selected: %+v, %v", selected, err)
	}
}

func TestSelectionRequiresExplicitMatchingPersonAndAnExplicitSwitch(t *testing.T) {
	userHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", userHome)
	original := Selection{Version: 1, Kind: "founder", ID: "did:aw:original", Home: filepath.Join(userHome, "founder"), Domain: "example.com", Registry: "https://registry.example.test"}
	if err := Select(original); err != nil {
		t.Fatal(err)
	}
	if err := Select(original); err != nil {
		t.Fatal("idempotent selection:", err)
	}
	for _, pair := range [][2]string{{original.ID, original.Domain}, {"did:aw:other", original.Domain}, {original.ID, "other.example"}, {"", ""}} {
		err := CheckSelection(original, pair[0], pair[1])
		if (pair[0] == original.ID && pair[1] == original.Domain) != (err == nil) {
			t.Fatalf("explicit selection %v: %v", pair, err)
		}
	}
	other := original
	other.Kind, other.ID, other.Home = "hosted", "did:aw:other", filepath.Join(userHome, "login")
	err = Select(other)
	if err == nil || !strings.Contains(err.Error(), "selected_person_conflict") || !strings.Contains(err.Error(), "the founder of "+original.Domain) || !strings.Contains(err.Error(), "aweb auth select") {
		t.Fatalf("silent switch/action: %v", err)
	}
	current, err := Selected()
	if err != nil || current != original {
		t.Fatalf("original replaced: %+v %v", current, err)
	}
	if err := Choose(other); err != nil {
		t.Fatal(err)
	}
	current, err = Selected()
	if err != nil || current != other {
		t.Fatalf("explicit choice did not replace selection: %+v %v", current, err)
	}
}

// Only the local commit is under test: the founder caller supplies the
// independently current certificate before entering this owner.
func TestFounderMembershipUsesTheCanonicalInstaller(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	_, chain, id, key, domain := corpus(t)
	const pin = "https://registry.example.test"
	dir, err := Publish(id, domain, key, pin, awconfig.HumanPathRoot, chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, admin, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(admin)
	fields := awid.TeamCertificateFields{Team: "admin:" + domain, MemberDIDAW: id, MemberDIDKey: key, IdentityScope: "global", Alias: "founder"}
	certificate, err := awid.SignTeamCertificate(admin, fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMembership(id, domain, key, pin, pin, fields.Team, chain, certificate, false); err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil || state.Membership(fields.Team) == nil || state.Membership(fields.Team).RegistryURL != pin {
		t.Fatalf("canonical membership: %+v %v", state, err)
	}
	if err := CheckInstalledMembership(id, domain, key, pin, pin, fields.Team, chain, certificate); err != nil {
		t.Fatal("unchanged installed original:", err)
	}
	path := filepath.Join(dir, "teams.yaml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMembership(id, domain, key, pin, pin, fields.Team, chain, certificate, false); err != nil {
		t.Fatal("same original retry:", err)
	}
	replacement, err := awid.SignTeamCertificate(admin, fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMembership(id, domain, key, pin, pin, fields.Team, chain, replacement, false); err == nil {
		t.Fatal("replaced the original membership without force")
	}
	if err := InstallMembership(id, domain, "did:key:other", pin, pin, fields.Team, chain, certificate, false); err == nil {
		t.Fatal("changed the selected person")
	}
	wrongFields := fields
	wrongFields.Team = "builders:" + domain
	wrongTeam, err := awid.SignTeamCertificate(admin, wrongFields)
	if err != nil {
		t.Fatal(err)
	}
	err = InstallMembership(id, domain, key, pin, pin, fields.Team, chain, wrongTeam, false)
	var refused *personmembership.Refusal
	if !errors.As(err, &refused) || refused.Code != "member_mismatch" {
		t.Fatalf("wrong independent team: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("retry or conflict rewrote membership")
	}
}

func TestCompletionRetainsAnotherSelectionAsAnAdvisory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	first := Selection{Version: 1, Kind: "founder", ID: "did:aw:first", Home: filepath.Join(root, "founder"), Domain: "example.com", Registry: "https://registry.example.test"}
	second := Selection{Version: 1, Kind: "hosted", ID: "did:aw:second", Home: filepath.Join(root, "hosted"), Domain: "other.example", Address: "pat@other.example", Registry: first.Registry}
	hostedDefaults(t, "https://app.example.test", first.Registry, second.Home)
	advisory, err := SelectForCompletion(first)
	if err != nil || advisory != nil {
		t.Fatalf("empty selection: %+v %v", advisory, err)
	}
	advisory, err = SelectForCompletion(second)
	if err != nil || advisory == nil || advisory.Status != "retained_other" || advisory.ID != first.ID || advisory.Domain != first.Domain {
		t.Fatalf("completed outcome advisory: %+v %v", advisory, err)
	}
	// The person is told, in words they recognise, who this machine is still
	// set up for, that their commands and agents here belong to them, and the
	// exact command to switch on its own line (aweb-adyx.11.18, 11.20 W7): no
	// did, no "selected person". aweb auth login has already said the sign-in
	// worked.
	want := "This machine is still set up for the founder of example.com, so your commands and agents here belong to the founder of example.com.\nTo switch to pat@other.example, run:\n\n  aweb auth select pat@other.example"
	if advisory.Message != want {
		t.Fatalf("the advisory says %q, want %q", advisory.Message, want)
	}
	// A founder completing while a hosted login is selected is told the
	// founder's own selection command.
	hostedFirst := second
	hostedFirst.ID = "did:aw:third"
	if err := Choose(hostedFirst); err != nil {
		t.Fatal(err)
	}
	advisory, err = SelectForCompletion(first)
	want = "This machine is still set up for pat@other.example, so your commands and agents here belong to pat@other.example.\nTo switch to the founder of example.com, run:\n\n  aweb auth select --founder-home " + first.Home + " --root-domain example.com"
	if err != nil || advisory == nil || advisory.Message != want {
		t.Fatalf("the founder's advisory: %+v, %v; want %q", advisory, err, want)
	}
	// Two sign-ins with one email, at two services: the person is not told
	// they are the same person, only which sign-in is in use and how to use
	// the new one, told apart by service (aweb-adyx.11.20, W7, D1).
	elsewhere := hostedFirst
	elsewhere.ID, elsewhere.Origin, elsewhere.Home = "did:aw:fourth", "https://other-service.example.test", filepath.Join(root, "elsewhere")
	if err := Choose(elsewhere); err != nil {
		t.Fatal(err)
	}
	here := hostedFirst
	here.Origin = "https://app.example.test"
	advisory, err = SelectForCompletion(here)
	want = "This machine is still set up for an earlier sign-in of pat@other.example at https://other-service.example.test, so your commands and agents here belong to that sign-in.\nTo use the one you just made at https://app.example.test, run:\n\n  aweb auth select pat@other.example"
	if err != nil || advisory == nil || advisory.Message != want {
		t.Fatalf("the same email at two services: %+v, %v; want %q", advisory, err, want)
	}
	if err := Choose(first); err != nil {
		t.Fatal(err)
	}
	current, err := Selected()
	if err != nil || current != first {
		t.Fatal("completion switched the retained person")
	}
	// An invalid reference and a custody refusal are not advisory outcomes.
	store, err := selectionStore()
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.Path()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"invalid", "unprotected"} {
		if err := os.WriteFile(path, []byte(`{"v":1}`), 0600); err != nil {
			t.Fatal(err)
		}
		if mode == "unprotected" {
			if err := os.Chmod(path, 0666); err != nil {
				t.Fatal(err)
			}
		}
		advisory, err := SelectForCompletion(second)
		if err == nil || advisory != nil {
			t.Fatalf("%s was advisory: %+v %v", mode, advisory, err)
		}
	}
}

func TestFinalInstalledMembershipReadPreservesAChangedOriginal(t *testing.T) {
	for _, mode := range []string{"unchanged", "record", "chain", "pin", "certificate", "missing"} {
		t.Run(mode, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", root)
			_, chain, id, key, domain := corpus(t)
			const pin = "https://registry.example.test"
			dir, err := Publish(id, domain, key, pin, awconfig.HumanPathRoot, chain, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, admin, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(admin)
			team := "admin:" + domain
			fields := awid.TeamCertificateFields{Team: team, MemberDIDAW: id, MemberDIDKey: key, IdentityScope: "global", Alias: "founder"}
			cert, err := awid.SignTeamCertificate(admin, fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := InstallMembership(id, domain, key, pin, pin, team, chain, cert, false); err != nil {
				t.Fatal(err)
			}
			err = personmembership.Lock(dir, func() error {
				switch mode {
				case "record":
					rec, err := awconfig.LoadHumanRecord(domain, id)
					if err != nil {
						return err
					}
					rec.DIDKey = "did:key:changed"
					return awconfig.SaveHumanRecord(rec)
				case "chain":
					return os.WriteFile(filepath.Join(dir, "id-chain.json"), []byte(`{}`), 0600)
				case "pin", "missing":
					state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
					if err != nil {
						return err
					}
					if mode == "pin" {
						state.Membership(team).RegistryURL = "https://other.example.test"
					} else {
						return os.Remove(filepath.Join(dir, "teams.yaml"))
					}
					return awconfig.SaveTeamStateToIdentityHome(dir, state)
				case "certificate":
					replacement, err := awid.SignTeamCertificate(admin, fields)
					if err != nil {
						return err
					}
					_, err = awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, team, replacement)
					return err
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			// Capture all canonical bytes: final verification is a read, never repair.
			before := map[string]string{}
			if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() {
					raw, e := os.ReadFile(path)
					if e != nil {
						return e
					}
					before[path] = string(raw)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			err = CheckInstalledMembership(id, domain, key, pin, pin, team, chain, cert)
			if (err == nil) != (mode == "unchanged") {
				t.Fatalf("final %s read: %v", mode, err)
			}
			for path, raw := range before {
				after, e := os.ReadFile(path)
				if e != nil || string(after) != raw {
					t.Fatalf("final read rewrote %s", path)
				}
			}
		})
	}
}

func TestOnlyAnAbsentSelectionHasTheNoSelectionSentinel(t *testing.T) {
	for _, kind := range []string{"missing_directory", "missing_file", "malformed", "unprotected_directory", "unprotected_file", "symlink", "dangling_symlink", "oversized", "directory_instead_of_file"} {
		t.Run(kind, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", root)
			store, err := selectionStore()
			if err != nil {
				t.Fatal(err)
			}
			path, err := store.Path()
			if err != nil {
				t.Fatal(err)
			}
			if kind != "missing_directory" {
				if err := os.MkdirAll(store.Home.Root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "malformed", "unprotected_file", "unprotected_directory":
				if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "unprotected_file" {
					if err := os.Chmod(path, 0666); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "unprotected_directory" {
					if err := os.Chmod(store.Home.Root, 0777); err != nil {
						t.Fatal(err)
					}
				}
			case "symlink", "dangling_symlink":
				target := filepath.Join(root, "other.json")
				if kind == "symlink" {
					if err := os.WriteFile(target, []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.WriteFile(path, []byte(strings.Repeat("x", 8193)), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory_instead_of_file":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			_, err = Selected()
			absent := kind == "missing_directory" || kind == "missing_file"
			if err == nil || errors.Is(err, ErrNoSelection) != absent {
				t.Fatalf("%s: %v; absent=%v", kind, err, absent)
			}
		})
	}
}

// hostedDefaults stands in for founderauth's defaults: origin and registry,
// and home for every service and email.
func hostedDefaults(t *testing.T, origin, registry, home string) {
	t.Helper()
	previous := HostedDefaults
	HostedDefaults.Origin, HostedDefaults.Registry = origin, registry
	HostedDefaults.Home = func(string, string) (string, error) { return home, nil }
	t.Cleanup(func() { HostedDefaults = previous })
}

// The command the advisory prints reaches the sign-in it names when pasted
// into a shell as printed: values with spaces stay one argument, and a
// hosted sign-in away from auth select's defaults names its service,
// protected home and registry (aweb-adyx.11.18, review d703453f).
func TestTheSwitchCommandPastesAsPrinted(t *testing.T) {
	const origin, registry = "https://app.example.test", "https://registry.example.test"
	defaultHome := "/state/founder-auth/pat"
	hostedDefaults(t, origin, registry, defaultHome)
	for name, c := range map[string]struct {
		s    Selection
		want []string
	}{
		"a founder home with a space": {
			s:    Selection{Kind: "founder", Home: "/Users/pat/My Org/founder", Domain: "acme.example"},
			want: []string{"aweb", "auth", "select", "--founder-home", "/Users/pat/My Org/founder", "--root-domain", "acme.example"},
		},
		"a default hosted sign-in": {
			s:    Selection{Kind: "hosted", Address: "pat@acme.example", Origin: origin, Home: defaultHome, Registry: registry},
			want: []string{"aweb", "auth", "select", "pat@acme.example"},
		},
		"a hosted sign-in of its own": {
			s: Selection{Kind: "hosted", Address: "pat@acme.example", Origin: "https://other.example.test", Home: "/Users/pat/sign in's", Registry: "https://reg.other.example.test"},
			want: []string{"aweb", "auth", "select", "--service", "https://other.example.test",
				"--auth-home", "/Users/pat/sign in's", "--registry", "https://reg.other.example.test", "pat@acme.example"},
		},
		"an email that reads as a flag": {
			s:    Selection{Kind: "hosted", Address: "-pat@acme.example", Origin: origin, Home: defaultHome, Registry: registry},
			want: []string{"aweb", "auth", "select", "--", "-pat@acme.example"},
		},
	} {
		printed := c.s.selectCommand()
		out, err := exec.Command("/bin/sh", "-c", "set -- "+printed+"; for a; do printf '%s\\n' \"$a\"; done").Output()
		if err != nil {
			t.Fatalf("%s: %s: %v", name, printed, err)
		}
		if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %s pastes as %q, want %q", name, printed, got, c.want)
		}
	}
}
