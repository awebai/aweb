// Package childenv is the environment the standing client gives the node
// processes it runs: the channel on stdio and the wake worker.
package childenv

import (
	"os"
	"runtime"
	"slices"
	"strings"
)

// frozenSelectors are the frozen client's environment selectors. channel-core
// reads some of them (AWID_REGISTRY_URL before the identity's registry,
// AWEB_IDENTITY_HOME, AW_BIN), so node never inherits them.
var frozenSelectors = []string{"AWEB_URL", "AWID_REGISTRY_URL", "AWEB_IDENTITY_HOME", "AW_BIN", "AW_WAKE_STATE_DIR"}

// systemRoots are the files in which a Linux keeps the certificate authorities
// that it trusts; crypto/x509 reads the first that is there, in this order.
var systemRoots = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// ForNode is the environment node runs with: the inherited one, without the
// frozen selectors, and with the certificate authorities that this client
// trusts. Node has a list of its own and reads neither the system's nor
// SSL_CERT_FILE, so a server behind a company's own authority would answer this
// client and not the channel. They are added to node's list; what the user set
// for node stands.
func ForNode(inherited []string) []string {
	return forNode(WithoutFrozenSelectors(inherited), runtime.GOOS, func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular()
	})
}

func forNode(env []string, system string, isFile func(string) bool) []string {
	set := map[string]string{}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		set[name] = value
	}
	if _, chosen := set["NODE_USE_SYSTEM_CA"]; !chosen && system == "darwin" {
		// The keychain is no file. Node reads it from 22.19 and 24.6 on.
		env = append(env, "NODE_USE_SYSTEM_CA=1")
	}
	if set["NODE_EXTRA_CA_CERTS"] != "" {
		return env
	}
	if file := set["SSL_CERT_FILE"]; file != "" {
		return append(env, "NODE_EXTRA_CA_CERTS="+file)
	}
	if system == "linux" {
		if at := slices.IndexFunc(systemRoots, isFile); at >= 0 {
			return append(env, "NODE_EXTRA_CA_CERTS="+systemRoots[at])
		}
	}
	return env
}

// WithoutFrozenSelectors is the environment node runs with: the inherited one,
// without the frozen selectors.
func WithoutFrozenSelectors(inherited []string) []string {
	out := make([]string, 0, len(inherited))
	for _, entry := range inherited {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(frozenSelectors, name) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
