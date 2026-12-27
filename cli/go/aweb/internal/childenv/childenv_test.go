package childenv

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// node never inherits the frozen client's selectors; everything else passes.
func TestWithoutFrozenSelectorsDropsTheFrozenSelectors(t *testing.T) {
	inherited := []string{"PATH=/bin", "HOME=/u", "AWEB_URL=https://frozen", "AWID_REGISTRY_URL=https://frozen", "AWEB_IDENTITY_HOME=/u/.aw", "AW_BIN=/bin/aw", "AW_WAKE_STATE_DIR=/u/wake", "AWEB_CHANNEL_DEBUG=1"}
	got := WithoutFrozenSelectors(inherited)
	want := []string{"PATH=/bin", "HOME=/u", "AWEB_CHANNEL_DEBUG=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("child environment %v, want %v", got, want)
	}
}

func TestForNodeAddsTheAuthoritiesThatTheClientTrusts(t *testing.T) {
	bundle := func(path string) bool { return path == systemRoots[1] }
	for _, c := range []struct {
		name, system string
		env, added   []string
	}{
		{"a file is named", "linux", []string{"SSL_CERT_FILE=/ca.pem"}, []string{"NODE_EXTRA_CA_CERTS=/ca.pem"}},
		{"the system's own", "linux", nil, []string{"NODE_EXTRA_CA_CERTS=" + systemRoots[1]}},
		{"node's is set", "linux", []string{"SSL_CERT_FILE=/ca.pem", "NODE_EXTRA_CA_CERTS=/mine.pem"}, nil},
		{"a file is named, on a Mac", "darwin", []string{"SSL_CERT_FILE=/ca.pem"}, []string{"NODE_USE_SYSTEM_CA=1", "NODE_EXTRA_CA_CERTS=/ca.pem"}},
		{"a Mac's keychain", "darwin", nil, []string{"NODE_USE_SYSTEM_CA=1"}},
		{"a Mac's keychain is refused", "darwin", []string{"NODE_USE_SYSTEM_CA=0"}, nil},
	} {
		if got, want := forNode(slices.Clone(c.env), c.system, bundle), append(slices.Clone(c.env), c.added...); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
}

// The node on PATH reaches a server behind an authority that only
// SSL_CERT_FILE names. Node 26 reads that itself; 22 does not.
func TestNodeReachesAServerBehindAnAuthorityOfItsOwn(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on PATH")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "NODE_") || strings.HasPrefix(entry, "SSL_CERT_")
	})
	ask := exec.Command(node, "-e", "fetch(process.argv[1]).then((r) => console.log(r.status), (e) => { console.log(e.cause?.code); process.exit(1); })", server.URL)
	ask.Env = ForNode(append(env, "SSL_CERT_FILE="+ca))
	if out, err := ask.CombinedOutput(); err != nil {
		t.Fatalf("node: %v: %s", err, out)
	}
}
