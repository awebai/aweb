//go:build linux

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

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// realServerHost is the team's service, at a name that the machine's DNS
// answers with the machine's own address: a real app refuses a team server on
// loopback, and one that is not https.
const realServerHost = "aweb-server.test"

// The team's real apps, used by its agents on the installed pair
// (aweb-aeld.107, .113). The founder installs Tasks for the team by command.
// An ordinary agent opens a task. A permanent agent, started twice by ordinary
// commands, opens one on its first run and closes it on its second, as the
// same member. The first run's grant is refused once that run has ended, and
// so is every agent once the founder has uninstalled the app.
//
// It runs where TestInstalledPairRunsAPermanentAgent does, with its inputs,
// in a test process of its own, and with a checkout of awebai/naapp at
// AWEB_NAAPP_SOURCE whose naapp/tasks project is synced (uv sync --frozen).
// Without them it skips, and a skip witnesses nothing. Its receipt goes to
// AWEB_PERMANENT_JOURNEY_RECEIPT.
func TestInstalledPairAgentsUseTheRealApps(t *testing.T) {
	pair, home := os.Getenv("AWEB_PERMANENT_JOURNEY_PAIR"), os.Getenv("AWEB_PERMANENT_JOURNEY_HOME")
	receiptPath, source := os.Getenv("AWEB_PERMANENT_JOURNEY_RECEIPT"), os.Getenv("AWEB_NAAPP_SOURCE")
	if pair == "" || home == "" || receiptPath == "" || source == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair and a checkout of awebai/naapp")
	}
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	steps, done := []string{}, false
	t.Cleanup(func() {
		receipt := map[string]any{"result": "fail", "steps": steps, "aweb_sha256": fileSHA(t, filepath.Join(pair, "aweb"))}
		if done && !t.Failed() {
			receipt["result"] = "pass"
		}
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	step := func(name string) {
		steps = append(steps, name)
		t.Log(name)
	}

	// Tasks is served at its own hosted origin, on this machine.
	address := hostAddress(t)
	servePort443(t, ctx)
	tasksListener, err := net.Listen("tcp4", net.JoinHostPort(address, "443"))
	if err != nil {
		t.Fatal(err)
	}
	tasks := &fixtureTLS{listener: tasksListener, origin: "https://" + realTasksHost}
	server := bindFixtureTLS(t, address, realServerHost)
	j := startInstalledJourney(t, ctx, pair, home,
		"AW_COMMAND_SERVER_PUBLIC_ORIGIN="+server.origin,
		"AW_COMMAND_HOSTS="+encodedJSON(t, map[string]string{realServerHost: address, realTasksHost: address}),
		"AWEB_APP_INTERNAL_ORIGINS="+encodedJSON(t, []string{tasks.origin}), "AWEB_APP_INTERNAL_CIDR="+address+"/32",
		"SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	backend, err := url.Parse(j.w.stack.ServerListenerURL)
	if err != nil {
		t.Fatal(err)
	}
	server.serve(t, httputil.NewSingleHostReverseProxy(backend))

	const soul = "oats.framework/aweb-agent"
	d := declarePermanentAgent(t, ctx, j.w, soul, j.run, "aweb.tasks")
	j.addThisMachine(t, ctx)
	step("a permanent agent declared and applied")
	tasks.serve(t, startRealTasks(t, ctx, j, d.team, source, server.origin, address))

	// The founder installs the app. The standalone service knows its install
	// admins from its operator.
	founderHome, err := awconfig.HumanRecordDir(j.selection.Domain, j.selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	j.must(t, "connect the founder to the team", j.run(t, "team", "connect", "--team", d.teamID), nil)
	founder, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(founderHome, d.teamID)
	if err != nil {
		t.Fatal(err)
	}
	grantInstallAdmin(t, j.w.stack.Database, d.teamID, founder.MemberDIDKey)
	j.must(t, "install Tasks for the team", j.run(t, "plugin", "install", tasks.origin, "--team", d.teamID,
		"--grant-scope", "tasks.read,tasks.write,tasks.override", "--json"), nil)
	step("the founder installed Tasks for the team")

	type actor struct {
		DIDAW string `json:"did_aw"`
	}
	type task struct {
		Number          int
		Title, Status   string
		Creator, Closer actor
	}
	ordinary := func(args ...string) awebRun { return d.aweb(t, append([]string{"as-sender", "--json"}, args...)...) }
	var theirs task
	j.must(t, "the ordinary agent opens a task", ordinary("tasks", "create", "--title", "Sow the oats"), &theirs)
	if theirs.Status != "open" || theirs.Creator.DIDAW != d.sender.StableID {
		t.Fatalf("the ordinary agent's task: %+v", theirs)
	}
	step("an ordinary agent opened a task")

	t.Cleanup(func() {
		if standing := j.run(t, "status", "--json"); strings.Contains(string(standing.stdout), d.name) {
			if retired := j.run(t, "retire", d.name, "--json"); retired.exit != 0 {
				t.Errorf("retire %s: %s%s", d.name, retired.stdout, retired.stderr)
			}
		}
	})
	var launched struct{ Result struct{ Home string } }
	j.must(t, "launch the permanent agent", j.run(t, "--identity-home", d.home.Root, "spawn", soul, "--team", d.team, "--permanent", d.name, "--json"), &launched)
	// The capability that tells the agent of the team's tasks is in its home.
	if _, err := os.Stat(filepath.Join(launched.Result.Home, ".oats", "modules", "aweb.tasks")); err != nil {
		t.Fatalf("the permanent agent was not given the team's tasks: %v", err)
	}
	grantHome := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(launched.Result.Home, "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			CapabilityMeta map[string]struct {
				GrantHome string `json:"grant_home"`
			}
		}
		if err := json.Unmarshal(data, &record); err != nil || record.CapabilityMeta["aweb.messaging"].GrantHome == "" {
			t.Fatalf("the run's record names no grant: %v in %s", err, data)
		}
		return record.CapabilityMeta["aweb.messaging"].GrantHome
	}
	permanent := func(grant string, args ...string) awebRun {
		return j.run(t, append([]string{"--identity-home", grant, "--team", d.teamID, "--json"}, args...)...)
	}
	taskOf := func(what string, run awebRun) task {
		t.Helper()
		var got task
		j.must(t, what, run, &got)
		return got
	}

	first := grantHome()
	if apps := installedAppsOf(t, permanent(first, "plugin", "installed").stdout)["apps"].([]any); !slices.Equal(apps, []any{"tasks"}) {
		t.Fatalf("the permanent agent's apps: %v", apps)
	}
	opened := taskOf("the permanent agent opens a task", permanent(first, "tasks", "create", "--title", "Buy oats"))
	if opened.Status != "open" || opened.Creator.DIDAW != d.identity.StableID {
		t.Fatalf("the task that the first run opened: %+v", opened)
	}
	step("the permanent agent's first run opened a task")

	// What the first run could use is kept, as somebody who copied it would.
	stale := copiedHome(t, first)
	if err := os.CopyFS(seatAppsRoot(stale.Root), os.DirFS(seatAppsRoot(first))); err != nil {
		t.Fatal(err)
	}
	reads := []string{"tasks", "show", "--number", fmt.Sprint(opened.Number)}
	if seen := taskOf("the copy reads the task while the run lives", permanent(stale.Root, reads...)); seen.Number != opened.Number {
		t.Fatalf("the copy read %+v", seen)
	}
	j.must(t, "stop the agent", j.run(t, "stop", d.name, "--json"), nil)
	refused := func(what string, run awebRun) {
		t.Helper()
		var refusal cliErrorEnvelope
		if run.exit == 0 || json.Unmarshal(run.stdout, &refusal) != nil || refusal.Error.Code == "" {
			t.Fatalf("%s: exit %d\n%s%s", what, run.exit, run.stdout, run.stderr)
		}
		step(what + ": refused, " + refusal.Error.Code)
	}
	refused("the ended run's grant", permanent(stale.Root, reads...))

	j.must(t, "start the agent again", j.run(t, "start", d.name, "--json"), nil)
	second := grantHome()
	if second == first {
		t.Fatal("the second run has the first one's grant")
	}
	closed := taskOf("the second run closes the task", permanent(second, "tasks", "close", "--number", fmt.Sprint(opened.Number)))
	if closed.Status != "closed" || closed.Title != "Buy oats" || closed.Creator.DIDAW != d.identity.StableID || closed.Closer.DIDAW != d.identity.StableID {
		t.Fatalf("the task that the second run closed: %+v", closed)
	}
	step("its second run closed the task, as the same member")
	refused("the ended run's grant, during the second run", permanent(stale.Root, reads...))

	// The founder removes the app: no agent has it any more, a running one
	// neither.
	j.must(t, "uninstall Tasks", j.run(t, "plugin", "uninstall", "tasks", "--team", d.teamID, "--json"), nil)
	refused("the running permanent agent after the uninstall", permanent(second, reads...))
	refused("the ordinary agent after the uninstall", ordinary(reads...))
	done = true
}

func encodedJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// servePort443 lets this login listen on 443, for the test.
func servePort443(t *testing.T, ctx context.Context) {
	t.Helper()
	const setting = "net.ipv4.ip_unprivileged_port_start"
	before, err := exec.CommandContext(ctx, "sysctl", "-n", setting).Output()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "sudo", "-n", "sysctl", "-w", setting+"=443").CombinedOutput(); err != nil {
		t.Fatalf("allow port 443: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "sysctl", "-w", setting+"="+strings.TrimSpace(string(before))).Run()
	})
}

// startRealTasks runs Tasks from source as its image does, for team, whose
// service is at serverOrigin, and answers with what serves it.
func startRealTasks(t *testing.T, ctx context.Context, j installedJourney, team, source, serverOrigin, address string) http.Handler {
	t.Helper()
	files := canonicalDir(t)
	write := func(name, content string) string {
		path := filepath.Join(files, name)
		writeFileMode(t, path, content, 0o600)
		return path
	}
	// The app is a member of the team, with its own key.
	teamKey, err := standinghome.LoadTeamKey(j.w.home, j.w.domain, team)
	if err != nil {
		t.Fatal(err)
	}
	stack := j.w.stack
	stack.RegistryURL = j.w.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	world := &teamWorld{stack: stack, registry: registry, domain: j.w.domain, team: team, teamID: awid.BuildTeamID(j.w.domain, team), teamKey: teamKey}
	key := newKey(t)
	certificate := encodedJSON(t, world.admit(t, ctx, "tasks-service", key))
	reserved, err := reserveFixturePort()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reserved.done)
	port := fmt.Sprint(reserved.Port)
	ca := filepath.Join(testRegistryTLSDirectory(t), "ca.pem")
	command := exec.Command("uv", "run", "--offline", "--frozen", "--no-dev", "--project", filepath.Join(source, "naapp", "tasks"),
		"uvicorn", "aweb_tasks.app:serve", "--factory", "--host", "127.0.0.1", "--port", port)
	command.Dir = files
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real, "HTTPS_PROXY=", "SSL_CERT_FILE="+ca,
		"TASKS_DATABASE_URL="+stackDatabaseURL(stack.Database), "TASKS_DB_SCHEMA=tasks_app",
		"TASKS_APP_ID=tasks", "TASKS_PUBLIC_ORIGIN=https://"+realTasksHost,
		"TASKS_AWID_REGISTRY_URL="+stack.RegistryURL,
		"TASKS_AWID_MEMBER_CREDENTIALS="+encodedJSON(t, map[string]any{world.teamID: map[string]string{
			"signing_key_file": write("member.pem", "-----BEGIN ED25519 PRIVATE KEY-----\n"+base64.StdEncoding.EncodeToString(key.Seed())+"\n-----END ED25519 PRIVATE KEY-----\n"),
			"certificate_file": write("member-cert.json", certificate),
		}}),
		"TASKS_APP_KEY_FILES="+encodedJSON(t, map[string]string{
			"tasks:emit-1": write("emit", fmt.Sprintf("%x\n", newKey(t).Seed())), "tasks:grant-read-1": write("grant-read", fmt.Sprintf("%x\n", newKey(t).Seed())),
		}),
		"TASKS_APP_EVENTS_ORIGIN="+serverOrigin,
		"TASKS_TEAM_SERVER_INTERNAL_ORIGINS="+encodedJSON(t, []string{serverOrigin}),
		"TASKS_HOOK_INTERNAL_DESTINATIONS=allowed", "TASKS_HOOK_INTERNAL_CIDR="+address+"/32", "TASKS_HOOK_CA_FILE="+ca)
	log, err := os.Create(filepath.Join(files, "tasks.log"))
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout, command.Stderr = log, log
	reserved.release()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() { _ = command.Wait(); close(gone) }()
	t.Cleanup(func() {
		_ = command.Process.Signal(os.Interrupt)
		select {
		case <-gone:
		case <-time.After(20 * time.Second):
			_ = command.Process.Kill()
			<-gone
		}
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
