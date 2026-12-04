package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// namespaceAt is the controller the registry at pin records for domain, or ""
// when the registry answers that the namespace is absent; any other answer
// fails the test, since it leaves the namespace unknown.
func namespaceAt(t *testing.T, ctx context.Context, resolver awid.TXTResolver, pin, domain string) string {
	t.Helper()
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	namespace, _, err := registry.GetNamespaceAt(ctx, pin, domain)
	if err == nil {
		return namespace.ControllerDID
	}
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusNotFound {
		t.Fatalf("the registry did not answer for namespace %s: %v", domain, err)
	}
	return ""
}

// The controller a home prepared registers its namespace at the controller's
// pin once the _awid record names it, and nothing else: no identity, address
// or team, and no file in the home. Until the record names this controller,
// and for another registry than the pin, it is refused before any registry
// request. A rerun answers that the namespace is already this controller's.
func TestIDNamespaceRegisterRegistersOnlyTheNamespace(t *testing.T) {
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
	register := func(registry string) (idNamespaceRegisterOutput, error) {
		return executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Registry: registry, Resolver: resolver})
	}
	before := homeFiles(t, root)
	refusedBeforeEffects := func(t *testing.T, step, registry, want string) {
		t.Helper()
		if out, err := register(registry); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %+v (%v), want a refusal naming %q", step, out, err, want)
		}
		if controller := namespaceAt(t, ctx, resolver, pin, domain); controller != "" {
			t.Fatalf("%s: the namespace was registered to %s", step, controller)
		}
		wantUnchanged(t, root, before)
	}

	refusedBeforeEffects(t, "record withheld", "", prepared.ControllerDID)
	stack.publish(t, ctx, awidRecord(newKey(t), pin))
	refusedBeforeEffects(t, "record naming another controller", "", prepared.ControllerDID)
	// As in the root journey, the loopback registry cannot be named in the
	// record, so the pin comes from the controller's home.
	stack.publish(t, ctx, "awid=v1; controller="+prepared.ControllerDID+";")
	refusedBeforeEffects(t, "another registry than the pin", "https://registry.elsewhere.example", "--registry")

	out, err := register("")
	want := idNamespaceRegisterOutput{Status: "registered", Domain: domain, ControllerDID: prepared.ControllerDID, RegistryURL: pin}
	if err != nil || out != want {
		t.Fatalf("register: %+v (%v), want %+v", out, err, want)
	}
	if controller := namespaceAt(t, ctx, resolver, pin, domain); controller != prepared.ControllerDID {
		t.Fatalf("the registry records controller %q for %s, want %s", controller, domain, prepared.ControllerDID)
	}
	wantUnchanged(t, root, before)

	again, err := register(pin)
	want.Status = "existing"
	if err != nil || again != want {
		t.Fatalf("register again: %+v (%v), want %+v", again, err, want)
	}
	wantUnchanged(t, root, before)
}

// A namespace the registry already holds for another controller is refused,
// even when the record now names this one: the registry's controller is not
// replaced, and the refusing home is unchanged.
func TestIDNamespaceRegisterRefusesANamespaceAnotherControllerHolds(t *testing.T) {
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
	if _, err := executeIDNamespaceRegister(ctx, resolvedHome(t, firstRoot), idNamespaceRegisterRequest{Domain: domain, Resolver: resolver}); err != nil {
		t.Fatalf("the first controller's register: %v", err)
	}

	stack.publish(t, ctx, "awid=v1; controller="+second.ControllerDID+";")
	before := homeFiles(t, secondRoot)
	_, err = executeIDNamespaceRegister(ctx, resolvedHome(t, secondRoot), idNamespaceRegisterRequest{Domain: domain, Resolver: resolver})
	if err == nil || !strings.Contains(err.Error(), "already controlled by "+first.ControllerDID) {
		t.Fatalf("the second controller's register: %v, want it refused as the first controller's", err)
	}
	if controller := namespaceAt(t, ctx, resolver, pin, domain); controller != first.ControllerDID {
		t.Fatalf("the registry records controller %q, want the first %s", controller, first.ControllerDID)
	}
	wantUnchanged(t, secondRoot, before)
}

// A home that holds no controller for the domain is refused before any
// request, naming prepare-controller, and nothing is written.
func TestIDNamespaceRegisterNeedsTheHomesController(t *testing.T) {
	root := pinnedSeat(t, controllerPin, newKey(t))
	before := homeFiles(t, root)
	_, err := executeIDNamespaceRegister(context.Background(), resolvedHome(t, root), idNamespaceRegisterRequest{Domain: "example.com", Resolver: staticTXTResolver{}})
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "controller_key_missing" || !strings.Contains(err.Error(), "prepare-controller") {
		t.Fatalf("register without a controller: %v, want controller_key_missing", err)
	}
	wantUnchanged(t, root, before)
}

// Through the built binary: the command names its controller home
// explicitly, so an inherited home is refused before anything is read.
func TestIDNamespaceRegisterThroughTheBinaryNeedsAnExplicitHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)
	root := pinnedSeat(t, controllerPin, newKey(t))
	before := homeFiles(t, root)
	run := runAweb(t, ctx, bin, dir, "https://unused.example", []string{standinghome.EnvVar + "=" + root},
		"id", "namespace", "register", "--domain", "example.com", "--json")
	if run.exit != 2 || !strings.Contains(string(run.stderr)+string(run.stdout), "requires an explicit --identity-home") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	wantUnchanged(t, root, before)
}

// When another command changes the home's controller or its pin after the
// register read them, the register refuses before the registry write, so
// the namespace is not registered under the former binding, and the other
// command's change stands.
func TestIDNamespaceRegisterRefusesWhenTheHomesBindingChangesUnderIt(t *testing.T) {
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
			_, err = executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Resolver: competingWriter{stack.TXTResolver(), write, &calls}})
			if err == nil || !strings.Contains(err.Error(), "changed during the namespace register") {
				t.Fatalf("the register under the former binding: %v, want it refused", err)
			}
			if controller := namespaceAt(t, ctx, stack.TXTResolver(), pin, domain); controller != "" {
				t.Fatalf("the namespace was registered to %s under the former binding", controller)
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
// another writer holds the home, the register is refused before the write
// and the namespace stays unregistered.
func TestIDNamespaceRegisterRefusesABusyHome(t *testing.T) {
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
	release := holdHomeLock(t, root)
	defer release()
	if _, err := executeIDNamespaceRegister(ctx, home, idNamespaceRegisterRequest{Domain: domain, Resolver: stack.TXTResolver()}); err == nil {
		t.Fatal("the register went ahead while another writer held the home")
	}
	if controller := namespaceAt(t, ctx, stack.TXTResolver(), pin, domain); controller != "" {
		t.Fatalf("the namespace was registered to %s while another writer held the home", controller)
	}
}
