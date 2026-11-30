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

	aweb "github.com/awebai/aw"
	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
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

func decodeGrantMint(t *testing.T, run awebRun) grantMintAnswer {
	t.Helper()
	if run.exit != 0 {
		t.Fatalf("mint exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	var answer grantMintAnswer
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		t.Fatalf("mint answer %q: %v", run.stdout, err)
	}
	// apps and skipped_apps are required arrays, never null.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(run.stdout, &raw); err != nil || string(raw["apps"]) != "[]" || string(raw["skipped_apps"]) != "[]" {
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
	g := newGrantWorld(t)
	out, socket := seatPath(t), socketPath(t)

	answer := decodeGrantMint(t, g.run(t, g.resident, "mint", "--scope", "coord.read,mail.read", "--ttl", "5m",
		"--label", "oats:seat", "--out", out, "--custody-socket", socket))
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
	names := []string{}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{standinghome.GrantSigningKeyFile, standinghome.GrantFile, standinghome.MarkerFile}) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, _ := registeredMember(t, ctx, w, "resident", "agent")
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: home, key: key}
	out := seatPath(t)

	answer := decodeGrantMint(t, g.run(t, home, "mint", "--scope", "mail.read", "--out", out))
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
	g := newGrantWorld(t)
	out := seatPath(t)
	minted := decodeGrantMint(t, g.run(t, g.resident, "mint", "--scope", "mail.read", "--out", out))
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
