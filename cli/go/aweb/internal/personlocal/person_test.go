package personlocal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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
func TestCurrentPersonRequiresFreshOriginalAndProjection(t *testing.T) {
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
				projection := key
				if mode == "crossed_key" {
					projection = "did:key:other"
				}
				json.NewEncoder(w).Encode(map[string]any{"did_aw": id, "current_did_key": projection})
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
			err := CheckCurrent(t.Context(), registry, status, id, key, domain, peer.URL, chain)
			if mode == "current" && err != nil {
				t.Fatalf("valid original: %v", err)
			}
			if mode != "current" && err == nil {
				t.Fatalf("%s became current", mode)
			}
			if mode == "unavailable" && reads != 0 {
				t.Fatal("unavailable evidence fell through to projection")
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
	if err == nil || !strings.Contains(err.Error(), "selected_person_conflict") || !strings.Contains(err.Error(), original.ID) || !strings.Contains(err.Error(), "auth select") {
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
	if err := InstallMembership(id, domain, key, pin, pin, chain, certificate); err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil || state.Membership(fields.Team) == nil || state.Membership(fields.Team).RegistryURL != pin {
		t.Fatalf("canonical membership: %+v %v", state, err)
	}
	path := filepath.Join(dir, "teams.yaml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMembership(id, domain, key, pin, pin, chain, certificate); err != nil {
		t.Fatal("same original retry:", err)
	}
	replacement, err := awid.SignTeamCertificate(admin, fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallMembership(id, domain, key, pin, pin, chain, replacement); err == nil {
		t.Fatal("replaced the original membership without force")
	}
	if err := InstallMembership(id, domain, "did:key:other", pin, pin, chain, certificate); err == nil {
		t.Fatal("changed the selected person")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("retry or conflict rewrote membership")
	}
}
