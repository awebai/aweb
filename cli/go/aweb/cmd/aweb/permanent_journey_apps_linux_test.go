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

// realApp is one of our apps as its image runs it, at its own hosted origin.
type realApp struct {
	// id is the app's, and its directory's and its keys' name.
	id, host string
	// serve is what uvicorn is given.
	serve []string
}

var (
	realTasks = realApp{"tasks", "tasks.aweb.ai", []string{"aweb_tasks.app:serve", "--factory"}}
	realFolio = realApp{"folio", "folio.aweb.ai", []string{"folio.api:app"}}
)

func (a realApp) origin() string { return "https://" + a.host }

// realServerHost is the team's service, at a name that the machine's DNS
// answers with the machine's own address: a real app refuses a team server on
// loopback, and one that is not https.
const realServerHost = "aweb-server.test"

// The team's real apps, used by its agents on the installed pair
// (aweb-aeld.107, .113). The founder installs Tasks for the team by command.
// An ordinary agent opens a task. A permanent agent, started twice by ordinary
// commands, opens one on its first run and closes it on its second, as the
// same member. Folio is refused to it until the founder installs it, and its
// next run writes with it. The first run's grant is refused once that run has
// ended, and so is every agent once the founder has uninstalled the app.
//
// It runs where TestInstalledPairRunsAPermanentAgent does, with its inputs,
// in a test process of its own, and with a checkout of awebai/naapp at
// AWEB_NAAPP_SOURCE whose projects naapp/tasks and naapp/folio are synced
// (uv sync --frozen --no-dev).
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

	// Our apps are served at their own hosted origins, on this machine.
	address := hostAddress(t)
	servePort443(t, ctx)
	appListener, err := net.Listen("tcp4", net.JoinHostPort(address, "443"))
	if err != nil {
		t.Fatal(err)
	}
	origins := []string{realTasks.origin(), realFolio.origin()}
	server := bindFixtureTLS(t, address, realServerHost)
	j := startInstalledJourney(t, ctx, pair, home,
		"AW_COMMAND_SERVER_PUBLIC_ORIGIN="+server.origin,
		"AW_COMMAND_HOSTS="+encodedJSON(t, map[string]string{realServerHost: address, realTasks.host: address, realFolio.host: address}),
		"AWEB_APP_INTERNAL_ORIGINS="+encodedJSON(t, origins), "AWEB_APP_INTERNAL_CIDR="+address+"/32",
		"SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	backend, err := url.Parse(strings.TrimSuffix(j.w.stack.ServerListenerURL, "/api"))
	if err != nil {
		t.Fatal(err)
	}
	server.serve(t, httputil.NewSingleHostReverseProxy(backend))

	const soul = "oats.framework/aweb-agent"
	d := declarePermanentAgent(t, ctx, j.w, soul, j.run, "aweb.tasks")
	j.addThisMachine(t, ctx)
	step("a permanent agent declared and applied")
	apps := http.NewServeMux()
	for _, app := range []realApp{realTasks, realFolio} {
		apps.Handle(app.host+"/", app.start(t, ctx, j, d.team, source, server.origin, address))
	}
	(&fixtureTLS{listener: appListener}).serve(t, apps)

	// The founder installs apps. The standalone service knows its install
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
	install := func(app realApp, scopes string) {
		t.Helper()
		j.must(t, "install "+app.id+" for the team", j.run(t, "plugin", "install", app.origin(), "--team", d.teamID, "--grant-scope", scopes, "--json"), nil)
	}
	install(realTasks, "tasks.read,tasks.write,tasks.override")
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
	has := func(grant string, want ...any) {
		t.Helper()
		if got := installedAppsOf(t, permanent(grant, "plugin", "installed").stdout)["apps"].([]any); !slices.Equal(got, want) {
			t.Fatalf("the permanent agent's apps: %v, want %v", got, want)
		}
	}
	has(first, "tasks")
	opened := taskOf("the permanent agent opens a task", permanent(first, "tasks", "create", "--title", "Buy oats"))
	if opened.Status != "open" || opened.Creator.DIDAW != d.identity.StableID {
		t.Fatalf("the task that the first run opened: %+v", opened)
	}
	step("the permanent agent's first run opened a task")

	// refused wants the reason: a refusal's code, or, where it has none of its
	// own ("error"), its words.
	refused := func(what string, run awebRun, reason string) {
		t.Helper()
		var refusal cliErrorEnvelope
		if err := json.Unmarshal(run.stdout, &refusal); run.exit == 0 || err != nil ||
			refusal.Error.Code != reason && !(refusal.Error.Code == "error" && strings.Contains(refusal.Error.Message, reason)) {
			t.Fatalf("%s: exit %d, want %q\n%s%s", what, run.exit, reason, run.stdout, run.stderr)
		}
		step(what + ": refused, " + reason)
	}
	document := []string{"folio", "create", "--slug", "oats", "--title", "Oats", "--body", "Sown in March."}
	refused("an app that the team has not installed", permanent(first, document...), "app_tool_denied")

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
	refused("the ended run's grant", permanent(stale.Root, reads...), "grant_revoked")

	install(realFolio, "folio:read,folio:write")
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
	has(second, "folio", "tasks")
	j.must(t, "the second run writes a document", permanent(second, document...), nil)
	if shown := permanent(second, "folio", "show", "--slug", "oats"); shown.exit != 0 || !strings.Contains(string(shown.stdout), "Sown in March.") {
		t.Fatalf("the document: exit %d\n%s%s", shown.exit, shown.stdout, shown.stderr)
	}
	step("its second run wrote a document in Folio and read it")
	refused("the ended run's grant, during the second run", permanent(stale.Root, reads...), "grant_revoked")

	// The founder removes the app: no agent has it any more, a running one
	// neither. Until then both read the task.
	taskOf("the running permanent agent reads the task", permanent(second, reads...))
	taskOf("the ordinary agent reads the task", ordinary(reads...))
	j.must(t, "uninstall Tasks", j.run(t, "plugin", "uninstall", "tasks", "--team", d.teamID, "--json"), nil)
	refused("the running permanent agent after the uninstall", permanent(second, reads...), "app_installation_inactive")
	refused("the ordinary agent after the uninstall", ordinary(reads...), `unknown command "tasks"`)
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

// start runs the app from source as its image does, for team, whose service is
// at serverOrigin, and answers with what serves it.
func (a realApp) start(t *testing.T, ctx context.Context, j installedJourney, team, source, serverOrigin, address string) http.Handler {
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
	certificate := encodedJSON(t, world.admit(t, ctx, a.id+"-service", key))
	reserved, err := reserveFixturePort()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reserved.done)
	port := fmt.Sprint(reserved.Port)
	ca := filepath.Join(testRegistryTLSDirectory(t), "ca.pem")
	command := exec.Command("uv", append([]string{"run", "--offline", "--frozen", "--no-dev", "--project", filepath.Join(source, "naapp", a.id),
		"uvicorn", "--host", "127.0.0.1", "--port", port}, a.serve...)...)
	command.Dir = files
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real, "HTTPS_PROXY=", "SSL_CERT_FILE="+ca)
	for name, value := range map[string]string{
		"DATABASE_URL": stackDatabaseURL(stack.Database), "DB_SCHEMA": a.id + "_app",
		"APP_ID": a.id, "PUBLIC_ORIGIN": a.origin(),
		"AWID_REGISTRY_URL": stack.RegistryURL,
		"AWID_MEMBER_CREDENTIALS": encodedJSON(t, map[string]any{world.teamID: map[string]string{
			"signing_key_file": write("member.pem", "-----BEGIN ED25519 PRIVATE KEY-----\n"+base64.StdEncoding.EncodeToString(key.Seed())+"\n-----END ED25519 PRIVATE KEY-----\n"),
			"certificate_file": write("member-cert.json", certificate),
		}}),
		"APP_KEY_FILES": encodedJSON(t, map[string]string{
			a.id + ":emit-1":       write("emit", fmt.Sprintf("%x\n", newKey(t).Seed())),
			a.id + ":grant-read-1": write("grant-read", fmt.Sprintf("%x\n", newKey(t).Seed())),
		}),
		"APP_EVENTS_ORIGIN":            serverOrigin,
		"TEAM_SERVER_INTERNAL_ORIGINS": encodedJSON(t, []string{serverOrigin}),
		"HOOK_INTERNAL_DESTINATIONS":   "allowed", "HOOK_INTERNAL_CIDR": address + "/32", "HOOK_CA_FILE": ca,
	} {
		command.Env = append(command.Env, strings.ToUpper(a.id)+"_"+name+"="+value)
	}
	log, err := os.Create(filepath.Join(files, "app.log"))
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
			t.Logf("%s said:\n%s", a.id, said)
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
			t.Fatal(a.id + " ended before it served")
		case <-ctx.Done():
			t.Fatal(a.id + " never served")
		case <-time.After(50 * time.Millisecond):
		}
	}
	return httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "127.0.0.1:" + port})
}
