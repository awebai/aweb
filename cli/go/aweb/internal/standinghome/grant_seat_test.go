package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

const (
	seatRegistry         = "https://registry.seat.example"
	seatIdentityRegistry = "https://identity.seat.example"
)

// writeSeat writes a grant seat as mint does: the marker, the session key,
// the registry pin, then grant.yaml.
func writeSeat(t *testing.T, root, base, registry string) ed25519.PrivateKey {
	t.Helper()
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKeyExclusive(filepath.Join(root, GrantSigningKeyFile), key); err != nil {
		t.Fatal(err)
	}
	if err := WriteGrantRegistry(root, registry, seatIdentityRegistry, nil); err != nil {
		t.Fatal(err)
	}
	state := &awconfig.GrantHome{Version: awconfig.GrantHomeSchemaVersion, GrantID: "6f1c2b9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f",
		TeamID: "crew:seat.example", AwebURL: base, ExpiresAt: "never", TeamDIDKey: "did:key:z6Mkteam"}
	if err := awconfig.SaveGrantHomeTo(filepath.Join(root, GrantFile), state); err != nil {
		t.Fatal(err)
	}
	return key
}

func seatHome(t *testing.T, root string) Home {
	t.Helper()
	home, err := Resolve("", &root)
	if err != nil || home.State != StateGrantSeat {
		t.Fatalf("seat %s: %+v, %v", root, home, err)
	}
	return home
}

// A seat's one locked reading: its grant, its session key, and its binding,
// the base and registry mint verified, checked as a member's are.
func TestLoadGrantSeatReadsTheBindingMintVerified(t *testing.T) {
	isolate(t)
	root := filepath.Join(canonicalTempDir(t), "seat")
	key := writeSeat(t, root, "https://service.seat.example/api", seatRegistry)

	seat, err := LoadGrantSeat(seatHome(t, root), "")
	if err != nil {
		t.Fatal(err)
	}
	if seat.Grant.GrantID != "6f1c2b9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f" || !seat.SessionKey.Equal(key) ||
		seat.Service.Base != "https://service.seat.example/api" || seat.Service.Registry != seatRegistry || seat.Service.IdentityRegistry != seatIdentityRegistry || seat.Service.Team != "crew:seat.example" {
		t.Fatalf("seat %+v", seat)
	}
	if _, err := LoadGrantSeat(seatHome(t, root), "crew:seat.example"); err != nil {
		t.Fatalf("its own team: %v", err)
	}
}

func TestLoadGrantSeatRefusesWhatAMemberWouldBeRefused(t *testing.T) {
	isolate(t)
	for _, tc := range []struct {
		name, base, registry, team, want string
	}{
		{"another team", "https://service.seat.example/api", seatRegistry, "ops:seat.example", "bound to team crew:seat.example"},
		{"base not canonical", "https://service.seat.example/api/", seatRegistry, "", "not a canonical base"},
		{"frozen registry", "https://service.seat.example/api", registrysel.FrozenOrigin, "", "frozen registry"},
		{"registry not an origin", "https://service.seat.example/api", "https://registry.seat.example/v1", "", "not a registry origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(canonicalTempDir(t), "seat")
			writeSeat(t, root, tc.base, tc.registry)
			_, err := LoadGrantSeat(seatHome(t, root), tc.team)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

// A seat whose registry pin is missing holds no binding to resolve senders
// with: it is refused, and the resolver never sees it as a seat it can use.
// Seats minted before the pin existed lack it, so the refusal says how to
// get a seat that works.
func TestLoadGrantSeatRefusesASeatWithoutItsRegistry(t *testing.T) {
	isolate(t)
	root := filepath.Join(canonicalTempDir(t), "seat")
	writeSeat(t, root, "https://service.seat.example/api", seatRegistry)
	if err := os.Remove(filepath.Join(root, GrantRegistryFile)); err != nil {
		t.Fatal(err)
	}
	_, err := LoadGrantSeat(seatHome(t, root), "")
	if err == nil || !strings.Contains(err.Error(), GrantRegistryFile) || !strings.Contains(err.Error(), "mint the seat again from its resident") {
		t.Fatalf("a seat without its registry: %v", err)
	}
}
