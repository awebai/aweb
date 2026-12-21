package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// The team create of the standing contract (team_create): the namespace
// controller this home holds registers the namespace when it is not yet
// registered and creates the team, its key saved in the home before the
// registry pins the team to it. It is aw's controller-owned team create
// (cmd/aw/id_team.go ensureLocalTeamRegistered) on the home.

func (w createWorld) teamCreate(t *testing.T, ctx context.Context, name string, resolver awid.TXTResolver) (idTeamCreateOutput, error) {
	t.Helper()
	return executeIDTeamCreate(ctx, resolvedHome(t, w.home), idTeamCreateRequest{
		Name: name, Namespace: w.domain, Resolver: resolver,
	})
}

func (w createWorld) pin(t *testing.T) string {
	t.Helper()
	pin, err := awid.CanonicalRegistryServerOrigin(w.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// A team created at the registry under another key, as another machine's
// create would leave it.
func (w createWorld) teamAtRegistry(t *testing.T, ctx context.Context, name string, key ed25519.PrivateKey) {
	t.Helper()
	registry := w.registry(t)
	if _, err := registry.RegisterNamespaceAt(ctx, w.pin(t), w.domain, didOf(w.controller), w.controller); err != nil {
		if code, ok := awid.HTTPStatusCode(err); !ok || code != 409 {
			t.Fatal(err)
		}
	}
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.pin(t), w.domain, name, "", didOf(key), w.controller); err != nil {
		t.Fatal(err)
	}
}

// teamAbsent reports the registry's not-found answer for the team. Any other
// outcome, including a private team's refusal of a read the namespace
// controller signs, is not absence.
func (w createWorld) teamAbsent(t *testing.T, ctx context.Context, name string) bool {
	t.Helper()
	_, err := w.registry(t).GetTeam(ctx, w.pin(t), w.domain, name, w.controller)
	if err == nil {
		return false
	}
	code, ok := awid.HTTPStatusCode(err)
	if ok && code == http.StatusNotFound {
		return true
	}
	if !ok || code != http.StatusForbidden {
		t.Fatalf("read team %s: %v; neither absent nor refused as private", name, err)
	}
	return false
}

// The absence check distinguishes an absent team from an existing private
// one: the controller's signed read of an existing team is refused, and that
// refusal is not absence.
func TestTeamAbsentIsOnlyTheRegistrysNotFound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	world.teamAtRegistry(t, ctx, "present", newKey(t))
	_, err := world.registry(t).GetTeam(ctx, world.pin(t), world.domain, "present", world.controller)
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusForbidden {
		t.Fatalf("the controller's read of an existing private team: %v, want 403", err)
	}
	if world.teamAbsent(t, ctx, "present") {
		t.Fatal("an existing private team was read as absent")
	}
	if !world.teamAbsent(t, ctx, "missing") {
		t.Fatal("a team the registry does not have was not read as absent")
	}
}

func (w createWorld) registeredTeamKey(t *testing.T, ctx context.Context, name string, signer ed25519.PrivateKey) string {
	t.Helper()
	team, err := w.registry(t).GetTeam(ctx, w.pin(t), w.domain, name, signer)
	if err != nil {
		t.Fatal(err)
	}
	return team.TeamDIDKey
}

func TestIDTeamCreateRegistersTheTeamUnderTheHomesController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)

	out, err := world.teamCreate(t, ctx, "Crew", world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("team create: %v", err)
	}
	key, err := standinghome.LoadTeamKey(world.home, world.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "created" || out.TeamID != awid.BuildTeamID(world.domain, "crew") || out.TeamDIDKey != didOf(key) ||
		out.TeamKeyPath != standinghome.TeamKeyPath(world.home, world.domain, "crew") || out.RegistryURL != world.pin(t) {
		t.Fatalf("team create %+v", out)
	}
	if info, err := os.Stat(out.TeamKeyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("team key file: %v, %v", info, err)
	}
	if got := world.registeredTeamKey(t, ctx, "crew", key); got != out.TeamDIDKey {
		t.Fatalf("registry pins %s, want %s", got, out.TeamDIDKey)
	}
	namespace, _, err := world.registry(t).GetNamespaceAt(ctx, world.pin(t), world.domain)
	if err != nil || namespace.ControllerDID != didOf(world.controller) {
		t.Fatalf("namespace %+v, %v", namespace, err)
	}
}

// The same create again reuses the saved key and reads back the team the
// registry already pins to it.
func TestIDTeamCreateRetriesWithTheSavedKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	first, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	if err != nil {
		t.Fatal(err)
	}
	again, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if again != first {
		t.Fatalf("retry %+v, want %+v", again, first)
	}
}

// Only the namespace controller this home holds creates a team: without it
// the create refuses controller_key_missing and writes and sends nothing.
func TestIDTeamCreateNeedsTheHomesController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	if err := os.RemoveAll(filepath.Join(world.home, standinghome.ControllersDir)); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, world.home)
	_, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "controller_key_missing" {
		t.Fatalf("create without a controller: %v, want controller_key_missing", err)
	}
	wantUnchanged(t, world.home, before)
	if _, _, err := world.registry(t).GetNamespaceAt(ctx, world.pin(t), world.domain); err == nil {
		t.Fatal("a refused create registered the namespace")
	}
}

// Before any registry request the namespace's record must name this
// controller and the pin; otherwise nothing is written or sent.
func TestIDTeamCreateVerifiesTheRecordFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	before := homeFiles(t, world.home)
	_, err := world.teamCreate(t, ctx, "crew", otherRegistryRecord{world.stack.TXTResolver(), world.domain})
	if err == nil || !strings.Contains(err.Error(), "awid=v1; controller="+didOf(world.controller)) {
		t.Fatalf("create under a record naming another registry: %v, want it refused with the record", err)
	}
	wantUnchanged(t, world.home, before)
	if _, _, err := world.registry(t).GetNamespaceAt(ctx, world.pin(t), world.domain); err == nil {
		t.Fatal("a refused create registered the namespace")
	}
}

// A team the registry pins to another key is refused team_name_taken, and the
// key this run saved is removed, as in aw.
func TestIDTeamCreateRefusesATeamPinnedToAnotherKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	other := newKey(t)
	world.teamAtRegistry(t, ctx, "crew", other)

	_, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	var classified *classifiedError
	if !errors.As(err, &classified) || classified.classification != "team_name_taken" {
		t.Fatalf("create of a team pinned elsewhere: %v, want team_name_taken", err)
	}
	if envelope := errorEnvelope(err, err.Error()); envelope.Error.Classification != "team_name_taken" {
		t.Fatalf("JSON envelope %+v", envelope)
	}
	if exists, err := standinghome.TeamKeyExists(world.home, world.domain, "crew"); err != nil || exists {
		t.Fatalf("the unregistered key was kept: %v, %v", exists, err)
	}
	if got := world.registeredTeamKey(t, ctx, "crew", other); got != didOf(other) {
		t.Fatalf("the registry's pin changed to %s", got)
	}
}

// A key an earlier run set aside as unconfirmed is restored when the registry
// pins exactly that key.
func TestIDTeamCreateRestoresASetAsideKeyTheRegistryPins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	key := newKey(t)
	world.teamAtRegistry(t, ctx, "crew", key)
	if err := standinghome.CreateTeamKey(world.home, world.domain, "crew", key); err != nil {
		t.Fatal(err)
	}
	if _, err := standinghome.SetAsideUnconfirmedTeamKey(world.home, world.domain, "crew", key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}

	out, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("create with a set-aside key: %v", err)
	}
	if out.TeamDIDKey != didOf(key) {
		t.Fatalf("create %+v, want the set-aside key %s", out, didOf(key))
	}
	if got, _, err := standinghome.LoadUnconfirmedTeamKey(world.home, world.domain, "crew"); err != nil || got != nil {
		t.Fatalf("the key is still set aside: %v", err)
	}
}

// A set-aside key the registry does not pin is removed, and the name is
// refused as taken.
func TestIDTeamCreateRemovesASetAsideKeyTheRegistryDoesNotPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	world.teamAtRegistry(t, ctx, "crew", newKey(t))
	mine := newKey(t)
	if err := standinghome.CreateTeamKey(world.home, world.domain, "crew", mine); err != nil {
		t.Fatal(err)
	}
	if _, err := standinghome.SetAsideUnconfirmedTeamKey(world.home, world.domain, "crew", mine.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}

	_, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver())
	var classified *classifiedError
	if !errors.As(err, &classified) || classified.classification != "team_name_taken" {
		t.Fatalf("create with a set-aside key the registry does not pin: %v, want team_name_taken", err)
	}
	if got, _, err := standinghome.LoadUnconfirmedTeamKey(world.home, world.domain, "crew"); err != nil || got != nil {
		t.Fatalf("the set-aside key was kept: %v", err)
	}
	if exists, err := standinghome.TeamKeyExists(world.home, world.domain, "crew"); err != nil || exists {
		t.Fatalf("a team key was saved: %v, %v", exists, err)
	}
}

// competingWriter runs its write, under the home lock a competing command
// takes, once: at the record check's second read, after the create has
// verified the home's binding and before it writes anything.
// competingWriter runs write, another command's change, at the command's
// one _awid lookup: after the command read its home and before it writes.
type competingWriter struct {
	inner awid.TXTResolver
	write func() error
	calls *int
}

func (r competingWriter) LookupTXT(ctx context.Context, name string) ([]string, error) {
	*r.calls++
	if *r.calls == 1 {
		if err := r.write(); err != nil {
			return nil, err
		}
	}
	return r.inner.LookupTXT(ctx, name)
}

// When another command changes the home's controller or its pin after the
// create read them, the create refuses before writing a team key or creating
// the team under the former binding, and the other command's change stands.
func TestIDTeamCreateRefusesWhenTheHomesBindingChangesUnderIt(t *testing.T) {
	for _, change := range []string{"pin", "controller"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			world := newCreateWorld(t, ctx)
			home := resolvedHome(t, world.home)
			replacement := newKey(t)
			write := func() error {
				return withHomeLock(home, func() error {
					if change == "pin" {
						meta, err := standinghome.LoadControllerMeta(world.home, world.domain)
						if err != nil {
							return err
						}
						meta.RegistryURL = "https://other-registry.example"
						return standinghome.SaveControllerMeta(world.home, world.domain, meta)
					}
					keyPath, err := standinghome.ControllerKeyPath(world.home, world.domain)
					if err != nil {
						return err
					}
					if err := os.Remove(keyPath); err != nil {
						return err
					}
					return standinghome.SaveControllerKey(world.home, world.domain, replacement)
				})
			}
			calls := 0
			_, err := world.teamCreate(t, ctx, "crew", competingWriter{world.stack.TXTResolver(), write, &calls})
			if err == nil {
				t.Fatal("the create completed under the former binding")
			}
			if exists, existsErr := standinghome.TeamKeyExists(world.home, world.domain, "crew"); existsErr != nil || exists {
				t.Fatalf("a team key was written: %v, %v", exists, existsErr)
			}
			if !world.teamAbsent(t, ctx, "crew") {
				t.Fatal("the team was created under the former binding")
			}
			if change == "pin" {
				meta, err := standinghome.LoadControllerMeta(world.home, world.domain)
				if err != nil || meta.RegistryURL != "https://other-registry.example" {
					t.Fatalf("the competing pin was not kept: %+v, %v", meta, err)
				}
			} else {
				key, err := standinghome.LoadControllerKey(world.home, world.domain)
				if err != nil || !key.Equal(replacement) {
					t.Fatalf("the competing controller was not kept: %v", err)
				}
			}
		})
	}
}
