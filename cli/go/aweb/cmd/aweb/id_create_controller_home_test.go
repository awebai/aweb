package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestAddressedCreateThroughSeparateControllerHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	destination := freshHome(t)
	before := homeFiles(t, world.home)
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(controller string) awebRun {
		return runAweb(t, ctx, client, canonicalDir(t), world.stack.RegistryURL,
			[]string{clientZoneEnv + "=" + world.stack.zoneAddress()},
			"--identity-home", destination.Root, "id", "create", "--domain", world.domain,
			"--name", "keeper", "--controller-home", controller, "--json")
	}
	if refused := run(freshHome(t).Root); refused.exit == 0 || !strings.Contains(string(refused.stdout)+string(refused.stderr), "controller") {
		t.Fatalf("create with a controller-less home: %+v", refused)
	}
	if _, err := os.Lstat(destination.Root); !os.IsNotExist(err) {
		t.Fatalf("a refusal touched the destination: %v", err)
	}
	result := run(world.home)
	if result.exit != 0 {
		t.Fatalf("addressed create exit %d\nstdout: %s\nstderr: %s", result.exit, result.stdout, result.stderr)
	}
	var created idCreateOutput
	if err := json.Unmarshal(result.stdout, &created); err != nil {
		t.Fatal(err)
	}
	readback, _, err := world.registry(t).GetNamespaceAddressAt(ctx, world.stack.RegistryURL, world.domain, "keeper")
	if err != nil || readback.DIDAW != created.DIDAW || readback.CurrentDIDKey != created.DIDKey ||
		created.Address != world.domain+"/keeper" || created.ControllerDID != didOf(world.controller) ||
		created.SigningKeyPath != filepath.Join(destination.Root, "signing.key") {
		t.Fatalf("create %+v; readback %+v (%v)", created, readback, err)
	}
	if _, err := os.Lstat(filepath.Join(destination.Root, "controllers")); !os.IsNotExist(err) {
		t.Fatalf("create left controller material in the agent home: %v", err)
	}
	wantUnchanged(t, world.home, before)
}

func TestAddressedCreateRetryBindsTheSeparateControllerHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	destination := freshHome(t)
	wrong := freshHome(t)
	if _, err := executeIDNamespacePrepareController(wrong, world.domain, world.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	req := idCreateRequest{Name: "keeper", Domain: world.domain, ControllerHome: wrong.Root, Resolver: world.stack.TXTResolver()}
	if _, err := executeIDCreate(ctx, destination, req); err == nil || !strings.Contains(err.Error(), "awid=v1; controller=") {
		t.Fatalf("wrong controller: %v", err)
	}
	if _, err := os.Lstat(destination.Root); !os.IsNotExist(err) {
		t.Fatalf("wrong controller touched destination: %v", err)
	}
	if _, _, err := world.registry(t).GetNamespaceAt(ctx, world.stack.RegistryURL, world.domain); err != nil {
		if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusNotFound {
			t.Fatalf("missing namespace readback: %v", err)
		}
	} else {
		t.Fatal("wrong controller registered the namespace")
	}

	req.ControllerHome = world.home
	stop := errors.New("interrupt after recording the address claim")
	afterIDCreateClaim = func() error { return stop }
	t.Cleanup(func() { afterIDCreateClaim = nil })
	if _, err := executeIDCreate(ctx, destination, req); !errors.Is(err, stop) || !strings.Contains(err.Error(), "--controller-home") {
		t.Fatalf("interrupted create did not retain its original command: %v", err)
	}
	afterIDCreateClaim = nil
	current, _, err := world.registry(t).GetNamespaceAddressAt(ctx, world.stack.RegistryURL, world.domain, req.Name)
	if err != nil {
		t.Fatal(err)
	}
	resumedHome := resolvedHome(t, destination.Root)
	before := homeFiles(t, resumedHome.Root)
	other := controllerFixtureHome(t, world.domain, world.stack.RegistryURL, world.controller)
	req.ControllerHome = other.Root
	if _, err := executeIDCreate(ctx, resumedHome, req); err == nil || !strings.Contains(err.Error(), "retry changed --controller-home") {
		t.Fatalf("retry crossed controller homes holding the same key: %v", err)
	}
	wantUnchanged(t, resumedHome.Root, before)

	req.ControllerHome = world.home
	result, err := executeIDCreate(ctx, resumedHome, req)
	if err != nil || result.DIDAW != current.DIDAW || result.DIDKey != current.CurrentDIDKey {
		t.Fatalf("retry %+v (%v) did not recover exact claim %+v", result, err, current)
	}
}

func controllerFixtureHome(t *testing.T, domain, pin string, key ed25519.PrivateKey) standinghome.Home {
	t.Helper()
	home := freshHome(t)
	if err := standinghome.WriteMarker(home.Root); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerKey(home.Root, domain, key); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(home.Root, domain, &awconfig.ControllerMeta{
		Domain: domain, ControllerDID: didOf(key), RegistryURL: pin, CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	return resolvedHome(t, home.Root)
}
