package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"gopkg.in/yaml.v3"
)

const controllerPin = "https://registry.example"

func readControllerMeta(t *testing.T, home, domain string) awconfig.ControllerMeta {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "controllers", domain+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var meta awconfig.ControllerMeta
	if err := yaml.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	return meta
}

// A home pinned to its registry prepares a namespace controller key in its
// own controllers/ directory, in aw's format and layout, and prints the _awid
// record to publish, which names that registry. The home still resolves.
func TestIDNamespacePrepareControllerPreparesTheKey(t *testing.T) {
	home := pinnedSeat(t, controllerPin, newKey(t))

	out, err := executeIDNamespacePrepareController(resolvedHome(t, home), "Example.COM.", "")
	if err != nil {
		t.Fatalf("prepare-controller: %v", err)
	}
	keyPath := filepath.Join(home, "controllers", "example.com.key")
	if out.Status != "prepared" || out.Domain != "example.com" || out.ControllerKey != keyPath || out.RegistryURL != controllerPin ||
		out.DNSName != "_awid.example.com" || out.DNSValue != "awid=v1; controller="+out.ControllerDID+"; registry="+controllerPin+";" {
		t.Fatalf("prepare-controller %+v", out)
	}
	key, err := awid.LoadSigningKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != out.ControllerDID {
		t.Fatalf("the key file is not the controller %s", out.ControllerDID)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, %v", info.Mode().Perm(), err)
	}
	meta := readControllerMeta(t, home, "example.com")
	if meta.Domain != "example.com" || meta.ControllerDID != out.ControllerDID || meta.RegistryURL != controllerPin || meta.CreatedAt == "" {
		t.Fatalf("controller meta %+v", meta)
	}
	resolvedHome(t, home)
}

// Run again, it shows the same controller and changes nothing; a key whose
// metadata is missing gets it, as aw writes it.
func TestIDNamespacePrepareControllerShowsAnExistingKey(t *testing.T) {
	home := pinnedSeat(t, controllerPin, newKey(t))
	first, err := executeIDNamespacePrepareController(resolvedHome(t, home), "example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)
	again, err := executeIDNamespacePrepareController(resolvedHome(t, home), "example.com", "")
	if err != nil || again.Status != "existing" || again.ControllerDID != first.ControllerDID {
		t.Fatalf("again: %+v, %v", again, err)
	}
	wantUnchanged(t, home, before)

	if err := os.Remove(filepath.Join(home, "controllers", "example.com.yaml")); err != nil {
		t.Fatal(err)
	}
	restored, err := executeIDNamespacePrepareController(resolvedHome(t, home), "example.com", "")
	if err != nil || restored.Status != "existing" || readControllerMeta(t, home, "example.com").ControllerDID != first.ControllerDID {
		t.Fatalf("with its metadata missing: %+v, %v", restored, err)
	}
}

// The registry is the home's pin and nothing else: --registry naming another
// origin is refused, the same origin in another spelling is accepted, and a
// home with no pin is refused, whatever the environment says. Refusals write
// nothing.
func TestIDNamespacePrepareControllerUsesThePinOnly(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "https://elsewhere.example")
	home := pinnedSeat(t, controllerPin, newKey(t))
	before := homeFiles(t, home)
	if _, err := executeIDNamespacePrepareController(resolvedHome(t, home), "example.com", "https://elsewhere.example"); err == nil || !strings.Contains(err.Error(), "--registry") {
		t.Fatalf("another registry: %v, want it refused", err)
	}
	wantUnchanged(t, home, before)
	if out, err := executeIDNamespacePrepareController(resolvedHome(t, home), "example.com", "HTTPS://Registry.Example/"); err != nil || out.RegistryURL != controllerPin {
		t.Fatalf("the pin in another spelling: %+v, %v", out, err)
	}

	unpinned := pinnedSeat(t, "", newKey(t))
	before = homeFiles(t, unpinned)
	if _, err := executeIDNamespacePrepareController(resolvedHome(t, unpinned), "example.com", ""); err == nil || !strings.Contains(err.Error(), "records no registry") {
		t.Fatalf("a home with no pin: %v, want it refused", err)
	}
	wantUnchanged(t, unpinned, before)
}

// The domain must be a fully qualified name and one path component, and the
// controllers directory must be the home's own, not a link.
func TestIDNamespacePrepareControllerRefusesBadInput(t *testing.T) {
	home := pinnedSeat(t, controllerPin, newKey(t))
	before := homeFiles(t, home)
	for _, domain := range []string{"", "localhost", "a/b.com", "../x.com", "..", "x.com/"} {
		if _, err := executeIDNamespacePrepareController(resolvedHome(t, home), domain, ""); err == nil {
			t.Errorf("domain %q was accepted", domain)
		}
	}
	wantUnchanged(t, home, before)

	elsewhere := canonicalDir(t)
	if err := os.Symlink(elsewhere, filepath.Join(home, "controllers")); err != nil {
		t.Fatal(err)
	}
	// The resolver refuses a home holding a linked entry, so nothing can
	// select it to write through the link.
	if _, err := standinghome.Resolve(canonicalDir(t), &home); err == nil {
		t.Fatal("a home with a linked controllers directory resolved")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("the linked directory received %v", entries)
	}
}

// freshHome is an empty directory the resolver reports as fresh: a home no
// identity has been made in yet.
func freshNamespaceHome(t *testing.T) (string, standinghome.Home) {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "fresh")
	home, err := standinghome.Resolve(canonicalDir(t), &root)
	if err != nil || home.State != standinghome.StateFresh {
		t.Fatalf("a fresh home: %+v, %v", home, err)
	}
	return root, home
}

// In a home no identity has been made in, the operator fixes the pin once:
// --registry is required, recorded in the controller's metadata as aw
// records it, and named by the record; the home becomes a standing home.
// Run again, the recorded pin is used, and another --registry is refused.
func TestIDNamespacePrepareControllerFixesThePinInAFreshHome(t *testing.T) {
	root, home := freshNamespaceHome(t)
	if _, err := executeIDNamespacePrepareController(home, "example.com", ""); err == nil || !strings.Contains(err.Error(), "--registry") {
		t.Fatalf("a fresh home without --registry: %v, want it refused", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("a refused prepare wrote %v", entries)
	}
	if _, err := executeIDNamespacePrepareController(home, "example.com", registrysel.FrozenOrigin); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("the frozen registry: %v, want it refused", err)
	}

	out, err := executeIDNamespacePrepareController(home, "example.com", controllerPin+"/")
	if err != nil || out.Status != "prepared" || out.RegistryURL != controllerPin ||
		out.DNSValue != "awid=v1; controller="+out.ControllerDID+"; registry="+controllerPin+";" {
		t.Fatalf("prepare in a fresh home: %+v, %v", out, err)
	}
	if meta := readControllerMeta(t, root, "example.com"); meta.RegistryURL != controllerPin {
		t.Fatalf("controller meta %+v, want the pin recorded", meta)
	}
	standing := resolvedHome(t, root)

	again, err := executeIDNamespacePrepareController(standing, "example.com", "")
	if err != nil || again.Status != "existing" || again.RegistryURL != controllerPin {
		t.Fatalf("again, with the recorded pin: %+v, %v", again, err)
	}
	if _, err := executeIDNamespacePrepareController(standing, "example.com", "https://elsewhere.example"); err == nil || !strings.Contains(err.Error(), "--registry") {
		t.Fatalf("another registry than the recorded pin: %v, want it refused", err)
	}
}

// Through the built binary: a fresh home named with --identity-home is
// prepared and answered in JSON; a fresh home that is only inherited is not.
func TestIDNamespacePrepareControllerThroughTheBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)
	root := filepath.Join(canonicalDir(t), "fresh")

	run := runAweb(t, ctx, bin, dir, "https://unused.example", nil, "--identity-home", root,
		"id", "namespace", "prepare-controller", "--domain", "example.com", "--registry", controllerPin, "--json")
	var out idNamespacePrepareControllerOutput
	if err := json.Unmarshal(run.stdout, &out); err != nil || run.exit != 0 || out.Status != "prepared" || out.RegistryURL != controllerPin {
		t.Fatalf("exit %d, %v\nstdout: %s\nstderr: %s", run.exit, err, run.stdout, run.stderr)
	}

	inherited := filepath.Join(canonicalDir(t), "inherited")
	refused := runAweb(t, ctx, bin, dir, "https://unused.example", []string{standinghome.EnvVar + "=" + inherited},
		"id", "namespace", "prepare-controller", "--domain", "example.com", "--registry", controllerPin, "--json")
	if refused.exit == 0 {
		t.Fatalf("an inherited fresh home was prepared: %s", refused.stdout)
	}
	if _, err := os.Stat(inherited); !os.IsNotExist(err) {
		t.Fatalf("the inherited home was written: %v", err)
	}
}

// holdHomeLock holds root's standing-home lock, as another writer would.
func holdHomeLock(t *testing.T, root string) func() {
	t.Helper()
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(root, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	return func() { _ = lock.Close() }
}

// Preparing a controller is a write in the home: while another writer holds
// the home, it is refused and nothing is written.
func TestIDNamespacePrepareControllerRefusesABusyHome(t *testing.T) {
	root, home := freshNamespaceHome(t)
	if _, err := executeIDNamespacePrepareController(home, "example.com", controllerPin); err != nil {
		t.Fatal(err)
	}
	standing := resolvedHome(t, root)
	release := holdHomeLock(t, root)
	defer release()
	before := homeFiles(t, root)
	if _, err := executeIDNamespacePrepareController(standing, "other.example", controllerPin); err == nil {
		t.Fatal("prepare-controller wrote while another writer held the home")
	}
	wantUnchanged(t, root, before)
}

// A recorded pin naming the frozen registry is refused like a flag naming
// it, with how to repair it.
func TestIDNamespacePrepareControllerRefusesAFrozenRecordedPin(t *testing.T) {
	root, home := freshNamespaceHome(t)
	out, err := executeIDNamespacePrepareController(home, "example.com", controllerPin)
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(root, "example.com", &awconfig.ControllerMeta{
		Domain: "example.com", ControllerDID: out.ControllerDID, RegistryURL: registrysel.FrozenOrigin, CreatedAt: "2026-11-30T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	_, err = executeIDNamespacePrepareController(resolvedHome(t, root), "example.com", "")
	if err == nil || !strings.Contains(err.Error(), "frozen") || !strings.Contains(err.Error(), "example.com.yaml") {
		t.Fatalf("a frozen recorded pin: %v, want it refused with the file to repair", err)
	}
}
