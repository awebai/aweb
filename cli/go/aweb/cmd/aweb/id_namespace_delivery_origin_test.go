package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// routeAt is what the registry at pin records for domain: its controller
// and delivery origin, "" for each when the namespace is absent. Any other
// answer fails the test, since it leaves the namespace unknown.
func routeAt(t *testing.T, ctx context.Context, resolver awid.TXTResolver, pin, domain string) (controller, origin string) {
	t.Helper()
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	namespace, _, err := registry.GetNamespaceAt(ctx, pin, domain)
	if err == nil {
		return namespace.ControllerDID, namespace.DefaultDeliveryOrigin
	}
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusNotFound {
		t.Fatalf("the registry did not answer for namespace %s: %v", domain, err)
	}
	return "", ""
}

// addressDeliveryAt is the delivery the registry at pin projects for
// domain/name.
func addressDeliveryAt(t *testing.T, ctx context.Context, resolver awid.TXTResolver, pin, domain, name string) (didAW string, delivery awid.RegistryDelivery) {
	t.Helper()
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	address, _, err := registry.GetNamespaceAddressAt(ctx, pin, domain, name)
	if err != nil {
		t.Fatalf("the registry did not answer for address %s/%s: %v", domain, name, err)
	}
	if address.Delivery != nil {
		delivery = *address.Delivery
	}
	return address.DIDAW, delivery
}

// The namespace an identity create registered without a delivery origin
// gets one from the home's controller: the registry records the canonical
// origin, the namespace's address inherits it, and nothing in the home
// changes. The same origin again is reported unchanged; another replaces
// it, as aw's set-delivery-origin does. A namespace register afterwards still answers existing and keeps the
// origin.
func TestIDNamespaceSetDeliveryOriginSetsAndReplacesTheNamespaceRoute(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	alice, err := world.create(t, ctx, "alice", world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("id create: %v", err)
	}
	resolver := world.stack.TXTResolver()
	pin, err := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	controller := didOf(world.controller)
	if _, origin := routeAt(t, ctx, resolver, pin, world.domain); origin != "" {
		t.Fatalf("the created namespace already has delivery origin %q", origin)
	}
	home := resolvedHome(t, world.home)
	before := homeFiles(t, world.home)
	set := func(origin string) (idNamespaceSetDeliveryOriginOutput, error) {
		return executeIDNamespaceSetDeliveryOrigin(ctx, home, idNamespaceSetDeliveryOriginRequest{Domain: world.domain, Origin: origin, Resolver: resolver})
	}
	routed := func(t *testing.T, step, origin string) {
		t.Helper()
		if got, gotOrigin := routeAt(t, ctx, resolver, pin, world.domain); got != controller || gotOrigin != origin {
			t.Fatalf("%s: the registry records %s with origin %q, want %s with %q", step, got, gotOrigin, controller, origin)
		}
		didAW, delivery := addressDeliveryAt(t, ctx, resolver, pin, world.domain, "alice")
		if didAW != alice.DIDAW || delivery != (awid.RegistryDelivery{Origin: origin, Source: "namespace"}) {
			t.Fatalf("%s: alice's address is %s with delivery %+v, want %s with origin %q from the namespace", step, didAW, delivery, alice.DIDAW, origin)
		}
		wantUnchanged(t, world.home, before)
	}

	out, err := set("HTTPS://Alpha.Example.COM:443/")
	want := idNamespaceSetDeliveryOriginOutput{Status: "updated", Domain: world.domain, Origin: "https://alpha.example.com", ControllerDID: controller, RegistryURL: pin}
	if err != nil || out != want {
		t.Fatalf("set: %+v (%v), want %+v", out, err, want)
	}
	routed(t, "set", "https://alpha.example.com")

	again, err := set("https://alpha.example.com")
	want.Status = "unchanged"
	if err != nil || again != want {
		t.Fatalf("set again: %+v (%v), want %+v", again, err, want)
	}
	routed(t, "set again", "https://alpha.example.com")

	replaced, err := set("https://beta.example.com")
	want.Status, want.Origin = "updated", "https://beta.example.com"
	if err != nil || replaced != want {
		t.Fatalf("replace: %+v (%v), want %+v", replaced, err, want)
	}
	routed(t, "replace", "https://beta.example.com")

	registered, err := executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: world.domain, Resolver: resolver})
	if err != nil || registered.Status != "existing" || registered.ControllerDID != controller {
		t.Fatalf("register afterwards: %+v (%v), want existing", registered, err)
	}
	routed(t, "register afterwards", "https://beta.example.com")
}

// What the command is asked to set, and the home's controller, pin and
// _awid record, are checked before anything is written: an origin that is
// not one, a namespace the registry does not hold, a record that does not
// name this controller and another registry than the pin are each refused,
// and the registry and the home are unchanged. A namespace that was not
// registered is not registered by the refusal.
func TestIDNamespaceSetDeliveryOriginRefusesBeforeAnyWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startPublishedRecordStack(t, ctx)
	resolver := stack.TXTResolver()
	domain := stack.domain
	pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(canonicalDir(t), "root")
	prepared, err := executeIDNamespacePrepareController(resolvedHome(t, root), domain, stack.RegistryURL)
	if err != nil {
		t.Fatalf("prepare-controller: %v", err)
	}
	home := resolvedHome(t, root)
	before := homeFiles(t, root)
	refused := func(t *testing.T, step, origin, registry, want, wantController string) {
		t.Helper()
		out, err := executeIDNamespaceSetDeliveryOrigin(ctx, home, idNamespaceSetDeliveryOriginRequest{Domain: domain, Origin: origin, Registry: registry, Resolver: resolver})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %+v (%v), want a refusal naming %q", step, out, err, want)
		}
		if controller, gotOrigin := routeAt(t, ctx, resolver, pin, domain); controller != wantController || gotOrigin != "" {
			t.Fatalf("%s: the registry records %q with origin %q, want %q with none", step, controller, gotOrigin, wantController)
		}
		wantUnchanged(t, root, before)
	}

	stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")
	refused(t, "no origin", "", "", "--origin", "")
	refused(t, "blank origin", "   ", "", "--origin", "")
	refused(t, "an API base, not an origin", "https://alpha.example.com/api", "", "--origin", "")
	refused(t, "an unregistered namespace", "https://alpha.example.com", "", "id namespace register", "")

	if _, err := executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Resolver: resolver}); err != nil {
		t.Fatalf("register: %v", err)
	}
	stack.publish(t, ctx, awidRecord(newKey(t), pin))
	refused(t, "a record naming another controller", "https://alpha.example.com", "", prepared.ControllerDID, prepared.ControllerDID)
	stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")
	refused(t, "another registry than the pin", "https://alpha.example.com", "https://registry.elsewhere.example", "--registry", prepared.ControllerDID)
}

// A namespace the registry holds for another controller keeps its route:
// a home whose controller the record now names is refused before the
// write, naming the registry's controller, and the registry refuses that
// controller's signed update on its own. Either way the registry still
// records the first controller and its origin.
func TestIDNamespaceSetDeliveryOriginRefusesANamespaceAnotherControllerHolds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startPublishedRecordStack(t, ctx)
	resolver := stack.TXTResolver()
	domain := stack.domain
	pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(name string) (string, idNamespacePrepareControllerOutput) {
		root := filepath.Join(canonicalDir(t), name)
		prepared, err := executeIDNamespacePrepareController(resolvedHome(t, root), domain, stack.RegistryURL)
		if err != nil {
			t.Fatalf("prepare-controller %s: %v", name, err)
		}
		return root, prepared
	}
	firstRoot, first := prepare("first")
	secondRoot, second := prepare("second")

	stack.publish(t, ctx, "awid=v1; controller="+first.ControllerDID+";")
	firstHome := resolvedHome(t, firstRoot)
	if _, err := executeIDNamespaceRegister(ctx, firstHome, idNamespaceRegisterRequest{Domain: domain, Resolver: resolver}); err != nil {
		t.Fatalf("the first controller's register: %v", err)
	}
	if _, err := executeIDNamespaceSetDeliveryOrigin(ctx, firstHome, idNamespaceSetDeliveryOriginRequest{Domain: domain, Origin: "https://alpha.example.com", Resolver: resolver}); err != nil {
		t.Fatalf("the first controller's set: %v", err)
	}
	unchanged := func(t *testing.T, step string) {
		t.Helper()
		if controller, origin := routeAt(t, ctx, resolver, pin, domain); controller != first.ControllerDID || origin != "https://alpha.example.com" {
			t.Fatalf("%s: the registry records %s with origin %q, want the first controller's route", step, controller, origin)
		}
	}

	stack.publish(t, ctx, "awid=v1; controller="+second.ControllerDID+";")
	before := homeFiles(t, secondRoot)
	_, err = executeIDNamespaceSetDeliveryOrigin(ctx, resolvedHome(t, secondRoot), idNamespaceSetDeliveryOriginRequest{Domain: domain, Origin: "https://beta.example.com", Resolver: resolver})
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "namespace_controller_mismatch" || !strings.Contains(err.Error(), first.ControllerDID) {
		t.Fatalf("the second controller's set: %v, want namespace_controller_mismatch naming %s", err, first.ControllerDID)
	}
	unchanged(t, "the second controller's set")
	wantUnchanged(t, secondRoot, before)

	secondKey, err := standinghome.LoadControllerKey(secondRoot, domain)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	_, err = registry.UpdateNamespaceDeliveryOriginAt(ctx, pin, domain, secondKey, "https://beta.example.com")
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusForbidden {
		t.Fatalf("the second controller's signed update: %v, want 403", err)
	}
	unchanged(t, "the second controller's signed update")
}

// When another command changes the home's controller or its pin after the
// set read them, the set refuses before the registry write, so the route
// is not changed under the former binding, and the other command's change
// stands.
func TestIDNamespaceSetDeliveryOriginRefusesWhenTheHomesBindingChangesUnderIt(t *testing.T) {
	for _, change := range []string{"pin", "controller"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			stack := startPublishedRecordStack(t, ctx)
			domain := stack.domain
			pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(canonicalDir(t), "root")
			prepared, err := executeIDNamespacePrepareController(resolvedHome(t, root), domain, stack.RegistryURL)
			if err != nil {
				t.Fatalf("prepare-controller: %v", err)
			}
			stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")
			home := resolvedHome(t, root)
			if _, err := executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Resolver: stack.TXTResolver()}); err != nil {
				t.Fatalf("register: %v", err)
			}
			replacement := newKey(t)
			write := func() error {
				return withHomeLock(home, func() error {
					if change == "pin" {
						meta, err := standinghome.LoadControllerMeta(root, domain)
						if err != nil {
							return err
						}
						meta.RegistryURL = "https://other-registry.example"
						return standinghome.SaveControllerMeta(root, domain, meta)
					}
					keyPath, err := standinghome.ControllerKeyPath(root, domain)
					if err != nil {
						return err
					}
					if err := os.Remove(keyPath); err != nil {
						return err
					}
					return standinghome.SaveControllerKey(root, domain, replacement)
				})
			}
			calls := 0
			_, err = executeIDNamespaceSetDeliveryOrigin(ctx, home, idNamespaceSetDeliveryOriginRequest{
				Domain: domain, Origin: "https://alpha.example.com", Resolver: competingWriter{stack.TXTResolver(), write, &calls},
			})
			if err == nil || !strings.Contains(err.Error(), "changed during the delivery origin set") {
				t.Fatalf("the set under the former binding: %v, want it refused", err)
			}
			if controller, origin := routeAt(t, ctx, stack.TXTResolver(), pin, domain); controller != prepared.ControllerDID || origin != "" {
				t.Fatalf("the registry records %s with origin %q after the refused set", controller, origin)
			}
			if change == "pin" {
				meta, err := standinghome.LoadControllerMeta(root, domain)
				if err != nil || meta.RegistryURL != "https://other-registry.example" {
					t.Fatalf("the competing pin was not kept: %+v, %v", meta, err)
				}
			} else {
				key, err := standinghome.LoadControllerKey(root, domain)
				if err != nil || !key.Equal(replacement) {
					t.Fatalf("the competing controller was not kept: %v", err)
				}
			}
		})
	}
}

// The recheck before the registry write is a write in the home: while
// another writer holds the home, the set is refused and the route stays.
func TestIDNamespaceSetDeliveryOriginRefusesABusyHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startPublishedRecordStack(t, ctx)
	domain := stack.domain
	pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(canonicalDir(t), "root")
	prepared, err := executeIDNamespacePrepareController(resolvedHome(t, root), domain, stack.RegistryURL)
	if err != nil {
		t.Fatalf("prepare-controller: %v", err)
	}
	stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")
	home := resolvedHome(t, root)
	if _, err := executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Resolver: stack.TXTResolver()}); err != nil {
		t.Fatalf("register: %v", err)
	}
	release := holdHomeLock(t, root)
	defer release()
	if _, err := executeIDNamespaceSetDeliveryOrigin(ctx, home, idNamespaceSetDeliveryOriginRequest{Domain: domain, Origin: "https://alpha.example.com", Resolver: stack.TXTResolver()}); err == nil {
		t.Fatal("the set went ahead while another writer held the home")
	}
	if controller, origin := routeAt(t, ctx, stack.TXTResolver(), pin, domain); controller != prepared.ControllerDID || origin != "" {
		t.Fatalf("the registry records %s with origin %q after the refused set", controller, origin)
	}
}

// Through the built binary: the command names its controller home
// explicitly, so an inherited home is refused before anything is read.
func TestIDNamespaceSetDeliveryOriginThroughTheBinaryNeedsAnExplicitHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)
	root := pinnedSeat(t, controllerPin, newKey(t))
	before := homeFiles(t, root)
	run := runAweb(t, ctx, bin, dir, "https://unused.example", []string{standinghome.EnvVar + "=" + root},
		"id", "namespace", "set-delivery-origin", "--domain", "example.com", "--origin", "https://alpha.example.com", "--json")
	if run.exit != 2 || !strings.Contains(string(run.stderr)+string(run.stdout), "requires an explicit --identity-home") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	wantUnchanged(t, root, before)
}

// The namespace the registry answers with must be the one asked for: the
// same controller may hold several namespaces, so an answer naming another
// domain, or none, is not the selected namespace's state and is refused,
// for the unchanged decision and the readback after the write alike. The
// registry is a stand-in here because the real one never answers for
// another domain.
func TestIDNamespaceSetDeliveryOriginBindsTheRegistrysAnswerToTheDomain(t *testing.T) {
	controller := didOf(newKey(t))
	for _, answered := range []string{"selected.example", "Selected.Example.", "other.example", ""} {
		t.Run(answered, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/selected.example" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				fmt.Fprintf(w, `{"domain":%q,"controller_did":%q,"default_delivery_origin":"https://route.example"}`, answered, controller)
			}))
			defer server.Close()
			registry := awid.NewAWIDRegistryClient(server.Client(), nil)
			if err := registry.TrustRegistryOrigin(server.URL); err != nil {
				t.Fatal(err)
			}
			namespace, err := registeredNamespace(context.Background(), registry, server.URL, "selected.example", controller)
			if calls != 1 {
				t.Fatalf("%d registry requests, want 1", calls)
			}
			if answered == "other.example" || answered == "" {
				var refused *refusal
				if !errors.As(err, &refused) || refused.code != "namespace_mismatch" {
					t.Fatalf("an answer for %q was taken as selected.example's: %+v (%v)", answered, namespace, err)
				}
				return
			}
			if err != nil || namespace.DefaultDeliveryOrigin != "https://route.example" {
				t.Fatalf("the selected namespace's answer: %+v (%v)", namespace, err)
			}
		})
	}
}
