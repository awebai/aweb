//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The released Tasks image also used by scripts/e2e/folio-wakes.compose.yml.
const installedTasksImage = "ghcr.io/awebai/tasks@sha256:529a8e44fe812c5ac354995526f10207fd139d87fec7361086d362b1344f44fe"

func tasksWakeURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		t.Fatalf("bad fixture URL %q: %v", raw, err)
	}
	return parsed
}

// Only the Tasks container resolves the registry name to address. The
// installed pair and the fixture server continue to use the registry's normal
// loopback listener. The two listeners serve the same registry and origin.
func tasksWakeRegistry(t *testing.T, stack realStack, address string) {
	t.Helper()
	registry := tasksWakeURL(t, stack.TeamRegistryURL)
	if registry.Hostname() != teamRegistryHost {
		t.Fatalf("Tasks requires the fixture's named registry, got %s", registry.Host)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(address, registry.Port()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	proxy := httputil.NewSingleHostReverseProxy(registry)
	transport := stack.RegistryHTTPClient(t).Transport.(*http.Transport)
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", registry.Port()))
	}
	proxy.Transport = transport
	(&fixtureTLS{listener: listener, origin: registry.String()}).serve(t, proxy)
}

func startInstalledTasks(t *testing.T, p installedPerson, app *fixtureTLS, address, teamID string, home standinghome.Home) {
	t.Helper()
	stack := p.w.stack
	host, port := os.Getenv("PGHOST"), os.Getenv("PGPORT")
	if !isLoopbackHost(host) || !strings.HasPrefix(stack.Database, "aw_command_") {
		t.Fatal("the Tasks witness requires the installed fixture's private PostgreSQL")
	}
	if port == "" {
		port = "5432"
	}
	user, password := os.Getenv("PGUSER"), os.Getenv("PGPASSWORD")
	if user == "" {
		user = "postgres"
	}
	if password == "" {
		password = "postgres"
	}
	// Tasks owns its test schema in the disposable database. The existing
	// stack owns that database and drops it after the container is removed.
	dsn := (&url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + stack.Database}).String()
	signed, err := standinghome.LoadSignedService(home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(home.Root, signed.Membership.CertPath))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}

	scope := t.TempDir()
	// The outbound guard performs DNS queries itself. It must see a private
	// answer for the team service, while all other queries go to the stack's
	// real AWID zone.
	corefile := filepath.Join(scope, "Corefile")
	writeFileMode(t, corefile, fmt.Sprintf(".:53 {\n bind %s\n hosts {\n %s %s\n fallthrough\n }\n forward . %s\n}\n",
		address, address, teamRegistryHost, stack.zoneAddress()), 0o444)
	runTasksWakeContainer(t, p.ctx, scope, "dns", "--network", "host", "--read-only",
		"--mount", "type=bind,source="+corefile+",target=/Corefile,readonly",
		"coredns/coredns:1.11.3", "-conf", "/Corefile")

	secrets := map[string]string{
		"database-url": dsn, "awid-member-key": string(key), "awid-member-certificate": string(cert),
		"emit": hex.EncodeToString(newKey(t).Seed()) + "\n", "grant-read": hex.EncodeToString(newKey(t).Seed()) + "\n",
		"ca.pem": string(mustTasksWakeRead(t, stack.RegistryCAFile)),
	}
	mounts := make([]string, 0, len(secrets)*2)
	for name, value := range secrets {
		source := filepath.Join(scope, name)
		writeFileMode(t, source, value, 0o444)
		mounts = append(mounts, "--mount", "type=bind,source="+source+",target=/run/secrets/tasks/"+name+",readonly")
	}
	credentials, err := json.Marshal(map[string]map[string]string{
		teamID: {"signing_key_file": "/run/secrets/tasks/awid-member-key", "certificate_file": "/run/secrets/tasks/awid-member-certificate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"TASKS_DATABASE_URL_FILE=/run/secrets/tasks/database-url",
		"TASKS_DB_SCHEMA=tasks_wake", "TASKS_APP_ID=lane-tasks", "TASKS_PUBLIC_ORIGIN=" + app.origin,
		"TASKS_AWID_REGISTRY_URL=" + stack.TeamRegistryURL, "TASKS_AWID_MEMBER_CREDENTIALS=" + string(credentials),
		`TASKS_APP_KEY_FILES={"tasks:emit-1":"/run/secrets/tasks/emit","tasks:grant-read-1":"/run/secrets/tasks/grant-read"}`,
		"TASKS_APP_EVENTS_ORIGIN=" + stack.ServerURL,
		"TASKS_TEAM_SERVER_INTERNAL_ORIGINS=" + `["` + stack.ServerURL + `"]`,
		"TASKS_HOOK_INTERNAL_DESTINATIONS=allowed", "TASKS_HOOK_INTERNAL_CIDR=" + address + "/32",
		"TASKS_HOOK_CA_FILE=/run/secrets/tasks/ca.pem", "SSL_CERT_FILE=/run/secrets/tasks/ca.pem",
	}
	envFile := filepath.Join(scope, "tasks.env")
	writeFileMode(t, envFile, strings.Join(env, "\n")+"\n", 0o600)
	loopback, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, appPort, err := net.SplitHostPort(loopback.Addr().String())
	_ = loopback.Close()
	if err != nil {
		t.Fatal(err)
	}
	target := tasksWakeURL(t, "http://127.0.0.1:"+appPort)
	app.serve(t, httputil.NewSingleHostReverseProxy(target))

	// Docker's endpoint is global; drop inherited Docker settings in the
	// disposable guest and give the container only its release configuration.
	run := []string{"--network", "host", "--dns", address, "--read-only",
		"--tmpfs", "/tmp", "--user", "10001:10001", "--env-file", envFile}
	run = append(run, mounts...)
	run = append(run, installedTasksImage, "/app/.venv/bin/uvicorn", "aweb_tasks.app:serve",
		"--factory", "--host", "127.0.0.1", "--port", appPort)
	runTasksWakeContainer(t, p.ctx, scope, "tasks", run...)
	client := stack.RegistryHTTPClient(t)
	client.Timeout = 2 * time.Second
	waitTasksWake(t, p.ctx, "the released Tasks manifest to be served", func() bool {
		res, err := client.Get(app.origin + "/.well-known/aweb-app-versions.json")
		if err != nil {
			return false
		}
		defer res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
	p.receipt["tasks_image"] = installedTasksImage
}

// Each container has its own ID file and is removed before the fixture's
// PostgreSQL database is dropped.
func runTasksWakeContainer(t *testing.T, ctx context.Context, scope, name string, arguments ...string) {
	t.Helper()
	cidFile := filepath.Join(scope, name+".cid")
	docker := func(ctx context.Context, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", "unix:///var/run/docker.sock"}, args...)...)
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + scope}
		return cmd.CombinedOutput()
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cid, err := os.ReadFile(cidFile)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil {
			t.Error(err)
			return
		}
		if out, err := docker(ctx, "rm", "-f", strings.TrimSpace(string(cid))); err != nil {
			t.Errorf("remove the %s fixture: %v %s", name, err, out)
		}
	})
	args := append([]string{"run", "--detach", "--cidfile", cidFile}, arguments...)
	if out, err := docker(ctx, args...); err != nil {
		t.Fatalf("start the %s fixture: %v %s", name, err, out)
	}
}

func mustTasksWakeRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
