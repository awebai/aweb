package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// realAppsSource is a checkout of awebai/naapp, whose apps these tests run as
// they are. Without it they skip, and a skip witnesses nothing.
const realAppsSource = "AWEB_NAAPP_SOURCE"

// A permanent agent uses the real Tasks through its run's grant: the task that
// one run opens, its next run closes, as the same member (aweb-aeld.107).
func TestAPermanentAgentUsesTheRealTasks(t *testing.T) {
	source := os.Getenv(realAppsSource)
	if source == "" {
		t.Skip("needs a checkout of awebai/naapp in " + realAppsSource)
	}
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newPermanentAppsWorld(t, ctx)
	w.appServer.Handler = startRealTasks(t, ctx, w, source)
	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)

	type task struct {
		Number  int
		Status  string
		Creator struct {
			DIDAW string `json:"did_aw"`
		}
		Closer struct {
			DIDAW string `json:"did_aw"`
		}
	}
	read := func(out hookRun) task {
		t.Helper()
		var got task
		if err := json.Unmarshal(out.must(t).stdout, &got); err != nil {
			t.Fatalf("%v in %s", err, out.stdout)
		}
		return got
	}
	first, minted := w.start(t, 1)
	opened := read(w.worker(t, first, realTasksID, "create", "--title", "Buy oats"))
	if opened.Status != "open" || opened.Creator.DIDAW != w.binding.ResidentDID {
		t.Fatalf("the task that the first run opened: %+v", opened)
	}
	if _, err := w.lifecycle.release(ctx, permanentRunRelease{permanentRunRequest: first.permanentRunRequest, GrantID: minted.GrantID}); err != nil {
		t.Fatal(err)
	}
	second, _ := w.start(t, 2)
	closed := read(w.worker(t, second, realTasksID, "close", "--number", fmt.Sprint(opened.Number)))
	if closed.Status != "closed" || closed.Creator.DIDAW != w.binding.ResidentDID || closed.Closer.DIDAW != w.binding.ResidentDID {
		t.Fatalf("the task that the second run closed: %+v", closed)
	}
}

// realTasksID is not the hosted app's own ID, which Tasks serves at
// https://tasks.aweb.ai only.
const realTasksID = "lane-tasks"

// startRealTasks runs Tasks from source as its image does, for w's team, and
// answers with what serves it at w's app origin.
func startRealTasks(t *testing.T, ctx context.Context, w permanentAppsWorld, source string) http.Handler {
	t.Helper()
	files := canonicalDir(t)
	write := func(name, content string) string {
		path := filepath.Join(files, name)
		writeFileMode(t, path, content, 0o600)
		return path
	}
	// The app is a member of the team, with its own key.
	key := newKey(t)
	certificate, err := json.Marshal(w.admit(t, ctx, "tasks-service", key))
	if err != nil {
		t.Fatal(err)
	}
	encoded := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	server, err := url.Parse(w.stack.ServerURL)
	if err != nil {
		t.Fatal(err)
	}
	coordination := server.Scheme + "://" + server.Host
	address := hostAddress(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	_ = listener.Close()
	project := filepath.Join(source, "naapp", "tasks")
	command := exec.CommandContext(ctx, "uv", "run", "--offline", "--frozen", "--no-dev", "--project", project,
		"uvicorn", "aweb_tasks.app:serve", "--factory", "--host", "127.0.0.1", "--port", port)
	command.Dir = files
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real,
		// The way to the registry's name, as for the stack's own client.
		"HTTPS_PROXY="+os.Getenv("HTTPS_PROXY"), "SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"),
		"TASKS_DATABASE_URL="+stackDatabaseURL(w.stack.Database), "TASKS_DB_SCHEMA=tasks_app",
		"TASKS_APP_ID="+realTasksID, "TASKS_PUBLIC_ORIGIN="+w.appOrigin,
		"TASKS_AWID_REGISTRY_URL="+w.stack.RegistryURL,
		"TASKS_AWID_MEMBER_CREDENTIALS="+encoded(map[string]any{w.teamID: map[string]string{
			"signing_key_file": write("member.pem", "-----BEGIN ED25519 PRIVATE KEY-----\n"+base64.StdEncoding.EncodeToString(key.Seed())+"\n-----END ED25519 PRIVATE KEY-----\n"),
			"certificate_file": write("member-cert.json", string(certificate)),
		}}),
		"TASKS_APP_KEY_FILES="+encoded(map[string]string{
			"tasks:emit-1": write("emit", fmt.Sprintf("%x\n", newKey(t).Seed())), "tasks:grant-read-1": write("grant-read", fmt.Sprintf("%x\n", newKey(t).Seed())),
		}),
		"TASKS_APP_EVENTS_ORIGIN="+coordination,
		"TASKS_TEAM_SERVER_INTERNAL_ORIGINS="+encoded([]string{coordination}),
		"TASKS_HOOK_INTERNAL_DESTINATIONS=allowed", "TASKS_HOOK_INTERNAL_CIDR="+address+"/32",
		"TASKS_HOOK_CA_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	log, err := os.Create(filepath.Join(files, "tasks.log"))
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout, command.Stderr = log, log
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.WaitDelay = 20 * time.Second
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = command.Wait(); close(gone) }()
	t.Cleanup(func() {
		_ = command.Process.Signal(os.Interrupt)
		<-gone
		if t.Failed() {
			said, _ := os.ReadFile(log.Name())
			t.Logf("Tasks said:\n%s", said)
		}
	})
	for {
		answer, err := http.Get("http://127.0.0.1:" + port + "/live")
		if err == nil {
			_ = answer.Body.Close()
			if answer.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-gone:
			t.Fatal("Tasks ended before it served")
		case <-ctx.Done():
			t.Fatal("Tasks never served")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "127.0.0.1:" + port})
}

var _ = strings.TrimSpace
var _ = awid.IdentityModeGlobal
