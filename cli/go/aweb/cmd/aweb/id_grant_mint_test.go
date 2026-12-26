package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type grantMintAnswer struct {
	GrantID           string            `json:"grant_id"`
	TeamID            string            `json:"team_id"`
	ExpiresAt         string            `json:"expires_at"`
	Out               string            `json:"out"`
	Apps              []json.RawMessage `json:"apps"`
	SkippedApps       []json.RawMessage `json:"skipped_apps"`
	Alias             string            `json:"alias"`
	Address           string            `json:"address"`
	CustodySocketPath string            `json:"custody_socket_path"`
}

// newMintWorld is a grant world whose team's verified server record names
// the resident's service, as team connect requires of a bound member.
func newMintWorld(t *testing.T) *grantWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	home, key, client := member(t, ctx, w, "resident")
	return &grantWorld{ctx: ctx, w: w, bin: bin, resident: home, key: key, client: client}
}

// mint mints in-process, with DNS answered by the stack's own zone, and
// returns the answer as the command prints it.
func (g *grantWorld) mint(t *testing.T, home standinghome.Home, req grantMintRequest) grantMintAnswer {
	t.Helper()
	out, err := executeGrantMint(g.ctx, home, g.w.teamID, req, g.w.stack.TXTResolver())
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var answer grantMintAnswer
	if err := json.Unmarshal(data, &answer); err != nil {
		t.Fatal(err)
	}
	// apps and skipped_apps are required arrays, never null.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || string(raw["apps"]) != "[]" || string(raw["skipped_apps"]) != "[]" {
		t.Fatalf("mint answer apps=%s skipped_apps=%s, want [] and []", raw["apps"], raw["skipped_apps"])
	}
	return answer
}

// seatPath is a fresh grant seat location: absolute, clean, not yet created.
func seatPath(t *testing.T) string {
	return filepath.Join(canonicalDir(t), "seat")
}

// socketPath is a custody socket path short enough for the platform limit.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "run", "custody.sock")
}

// Mint writes a grant seat: aw's grant.yaml and session key under the
// standing marker, and nothing of the resident's. The seat names the
// resident's verified service and team key; the server holds the grant for
// the session key the seat carries.
func TestIDGrantMintWritesAGrantSeat(t *testing.T) {
	g := newMintWorld(t)
	out, socket := seatPath(t), socketPath(t)

	answer := g.mint(t, g.resident, grantMintRequest{Scopes: []string{"coord.read,mail.read"}, TTL: 5 * time.Minute,
		Label: "oats:seat", Out: out, CustodySocket: socket})
	if answer.GrantID == "" || answer.TeamID != g.w.teamID || answer.Out != out || answer.Alias != "resident" ||
		answer.Address != "" || answer.CustodySocketPath != socket {
		t.Fatalf("mint answer %+v", answer)
	}
	if expires, err := time.Parse(time.RFC3339, answer.ExpiresAt); err != nil || time.Until(expires) > 5*time.Minute+time.Minute {
		t.Fatalf("expires_at %q: %v", answer.ExpiresAt, err)
	}

	home, err := standinghome.Resolve("", &out)
	if err != nil || home.State != standinghome.StateGrantSeat {
		t.Fatalf("the minted home resolves %+v, %v; want a grant seat", home, err)
	}
	// The seat's binding is the resident's, as mint verified it.
	binding, err := standinghome.LoadGrantSeat(home, "")
	if err != nil {
		t.Fatalf("read the minted seat: %v", err)
	}
	if binding.Service.Base != g.w.stack.ServerURL || binding.Service.Registry != g.w.stack.RegistryURL || binding.Service.IdentityRegistry != g.w.stack.RegistryURL || binding.Service.Team != g.w.teamID {
		t.Fatalf("the seat's binding %+v, want the resident's %s at %s", binding.Service, g.w.stack.ServerURL, g.w.stack.RegistryURL)
	}
	names := []string{}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{standinghome.GrantRegistryFile, standinghome.GrantSigningKeyFile, standinghome.GrantFile, standinghome.MarkerFile}) {
		t.Fatalf("seat holds %v", names)
	}
	seat, err := awconfig.LoadGrantHome(out)
	if err != nil {
		t.Fatal(err)
	}
	if seat.GrantID != answer.GrantID || seat.TeamID != g.w.teamID || seat.Subject.DIDKey != didOf(g.key) || seat.Subject.Alias != "resident" ||
		seat.Subject.Address != "" || seat.Subject.DIDAW != "" || !slices.Equal(seat.Scopes, []string{"coord.read", "mail.read"}) ||
		seat.ExpiresAt != answer.ExpiresAt || seat.AwebURL != g.w.stack.ServerURL || seat.TeamDIDKey != didOf(g.w.teamKey) ||
		seat.Custody.SocketPath != socket || seat.MintedAt == "" {
		t.Fatalf("grant.yaml %+v", seat)
	}
	sessionKey, err := awid.LoadSigningKey(filepath.Join(out, standinghome.GrantSigningKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(out, standinghome.GrantSigningKeyFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("session key mode %v, %v", info.Mode(), err)
	}
	if info, err := os.Stat(filepath.Dir(socket)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("custody socket directory %v, %v", info.Mode(), err)
	}
	shown := g.shown(t, answer.GrantID)
	if shown.GrantDIDKey != didOf(sessionKey) || shown.Status != "active" || shown.Label != "oats:seat" ||
		!slices.Equal(shown.Scopes, []string{"coord.read", "mail.read"}) {
		t.Fatalf("the server's grant %+v, want the seat's session key %s", shown, didOf(sessionKey))
	}
}

// A registered resident's seat names its address and stable ID; without
// --ttl the grant never expires.
func TestIDGrantMintNamesARegisteredResident(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	home, key, _ := registeredMember(t, ctx, w, "resident", "agent")
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: home, key: key}
	out := seatPath(t)

	answer := g.mint(t, home, grantMintRequest{Scopes: []string{"mail.read"}, TTL: grantNeverTTL, Out: out})
	address := w.domain + "/resident"
	if answer.Address != address || answer.ExpiresAt != "never" || answer.CustodySocketPath != "" {
		t.Fatalf("mint answer %+v", answer)
	}
	seat, err := awconfig.LoadGrantHome(out)
	if err != nil {
		t.Fatal(err)
	}
	if seat.Subject.Address != address || seat.Subject.DIDAW != awid.ComputeStableID(key.Public().(ed25519.PublicKey)) || seat.ExpiresAt != "never" || seat.Custody.SocketPath != "" {
		t.Fatalf("grant.yaml %+v", seat)
	}
}

// Every usage refusal comes before any request or write: no grant is minted
// and --out is left as it was.
func TestIDGrantMintRefusesBeforeAnyRequest(t *testing.T) {
	g := newGrantWorld(t)
	full := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(full, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := "/tmp/" + strings.Repeat("s", 120) + "/custody.sock"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no scope", []string{"--out", seatPath(t)}, "--scope is required"},
		{"empty scope", []string{"--scope", " , ", "--out", seatPath(t)}, "--scope is required"},
		{"no out", []string{"--scope", "mail.read"}, "--out is required"},
		{"out not empty", []string{"--scope", "mail.read", "--out", full}, "is not empty"},
		{"ttl too short", []string{"--scope", "mail.read", "--ttl", "30s", "--out", seatPath(t)}, "60s to 720h or never"},
		{"ttl malformed", []string{"--scope", "mail.read", "--ttl", "soon", "--out", seatPath(t)}, "invalid argument"},
		{"relative socket", []string{"--scope", "mail.read", "--out", seatPath(t), "--custody-socket", "run/custody.sock"}, "absolute Unix socket path"},
		{"socket too long", []string{"--scope", "mail.read", "--out", seatPath(t), "--custody-socket", long}, "custody_socket_path_too_long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := g.run(t, g.resident, append([]string{"mint"}, tc.args...)...)
			if run.exit != 2 || !strings.Contains(string(run.stdout)+string(run.stderr), tc.want) {
				t.Fatalf("exit %d, want 2 naming %q\nstdout: %s\nstderr: %s", run.exit, tc.want, run.stdout, run.stderr)
			}
		})
	}
	if _, err := os.Stat("/tmp/" + strings.Repeat("s", 120)); !os.IsNotExist(err) {
		t.Fatalf("a refused mint created the socket directory: %v", err)
	}
	if entries, _ := os.ReadDir(full); len(entries) != 1 {
		t.Fatalf("a refused mint wrote into --out: %v", entries)
	}
	run := g.run(t, g.resident, "list")
	var listed aweb.IdentityGrantListResponse
	if run.exit != 0 || json.Unmarshal(run.stdout, &listed) != nil || len(listed.Grants) != 0 {
		t.Fatalf("grants after refused mints: exit %d %s", run.exit, run.stdout)
	}
}

// A grant seat holds no root authority: every grant command refuses it, as
// aw refuses a grant home.
func TestIDGrantCommandsRefuseAGrantSeat(t *testing.T) {
	g := newMintWorld(t)
	out := seatPath(t)
	minted := g.mint(t, g.resident, grantMintRequest{Scopes: []string{"mail.read"}, TTL: grantNeverTTL, Out: out})
	seat := resolvedSeat(t, out)
	for _, args := range [][]string{
		{"list"},
		{"show", minted.GrantID},
		{"revoke", minted.GrantID},
		{"mint", "--scope", "mail.read", "--out", seatPath(t)},
	} {
		run := g.run(t, seat, args...)
		if run.exit != 2 || !strings.Contains(string(run.stdout)+string(run.stderr), "this is a grant seat") {
			t.Fatalf("%v from a seat: exit %d\nstdout: %s\nstderr: %s", args, run.exit, run.stdout, run.stderr)
		}
	}
	if shown := g.shown(t, minted.GrantID); shown.Status != "active" {
		t.Fatalf("grant status %q after commands from its seat", shown.Status)
	}
}

func resolvedSeat(t *testing.T, root string) standinghome.Home {
	t.Helper()
	home, err := standinghome.Resolve("", &root)
	if err != nil || home.State != standinghome.StateGrantSeat {
		t.Fatalf("seat %s: %+v, %v", root, home, err)
	}
	return home
}

// Mint verifies the resident's binding first: a team whose verified server
// record names another service, or that publishes none, gets no grant, and
// --out is left as it was.
func TestIDGrantMintRefusesAnUnverifiedBinding(t *testing.T) {
	g := newGrantWorld(t, "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	for _, tc := range []struct {
		name    string
		publish string
		want    string
	}{
		{"no server record", "", "no team server record is published"},
		{"another service", "https://elsewhere.example/api", "verified team server record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.publish != "" {
				g.w.publishServer(t, g.ctx, tc.publish)
			}
			out := seatPath(t)
			_, err := executeGrantMint(g.ctx, g.resident, g.w.teamID, grantMintRequest{Scopes: []string{"mail.read"}, TTL: grantNeverTTL, Out: out}, g.w.stack.TXTResolver())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mint: %v, want a refusal naming %q", err, tc.want)
			}
			if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
				t.Fatalf("a refused mint wrote --out: %v", statErr)
			}
		})
	}
	run := g.run(t, g.resident, "list")
	var listed aweb.IdentityGrantListResponse
	if run.exit != 0 || json.Unmarshal(run.stdout, &listed) != nil || len(listed.Grants) != 0 {
		t.Fatalf("grants after refused mints: exit %d %s", run.exit, run.stdout)
	}
}

// The seat's local write phase holds the marker's exclusive lock and
// rechecks the output under it: a busy lock refuses and writes nothing, and
// an output another writer occupied during the mint request refuses and
// keeps that writer's files.
func TestGrantSeatWriterRefusesABusyOrOccupiedOutput(t *testing.T) {
	state := &awconfig.GrantHome{Version: awconfig.GrantHomeSchemaVersion, GrantID: testGrantID, TeamID: "crew:example.test",
		AwebURL: "https://service.example.test", ExpiresAt: "never"}
	seatService := standinghome.Service{Registry: "https://registry.example.test", IdentityRegistry: "https://registry.example.test"}
	key := newKey(t)

	t.Run("fresh", func(t *testing.T) {
		out := seatPath(t)
		if err := writeGrantSeat(out, key, seatService, nil, state); err != nil {
			t.Fatalf("write a fresh seat: %v", err)
		}
		resolvedSeat(t, out)
	})

	t.Run("busy", func(t *testing.T) {
		out := seatPath(t)
		if err := standinghome.WriteMarker(out); err != nil {
			t.Fatal(err)
		}
		lock, err := awconfig.TryLockExistingExclusive(filepath.Join(out, standinghome.MarkerFile))
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := writeGrantSeat(out, key, seatService, nil, state); err == nil {
			t.Fatal("wrote a seat whose home lock another writer holds")
		}
		if entries, _ := os.ReadDir(out); len(entries) != 1 {
			t.Fatalf("a refused write left %v", entries)
		}
	})

	t.Run("occupied", func(t *testing.T) {
		out := seatPath(t)
		if err := standinghome.WriteMarker(out); err != nil {
			t.Fatal(err)
		}
		foreign := filepath.Join(out, "identity.yaml")
		if err := os.WriteFile(foreign, []byte("did: did:key:z6Mkother\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := writeGrantSeat(out, key, seatService, nil, state)
		if err == nil || !strings.Contains(err.Error(), "identity.yaml") {
			t.Fatalf("write into an occupied output: %v", err)
		}
		if data, readErr := os.ReadFile(foreign); readErr != nil || string(data) != "did: did:key:z6Mkother\n" {
			t.Fatalf("the other writer's file: %q %v", data, readErr)
		}
		for _, name := range []string{standinghome.GrantFile, standinghome.GrantSigningKeyFile, standinghome.GrantRegistryFile} {
			if _, statErr := os.Stat(filepath.Join(out, name)); !os.IsNotExist(statErr) {
				t.Fatalf("a refused write left %s: %v", name, statErr)
			}
		}
	})
}
