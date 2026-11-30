package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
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
